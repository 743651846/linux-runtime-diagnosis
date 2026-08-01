// SPDX-License-Identifier: MIT
/*
 * bpf_loader.c — BPF event collector
 * ==================================
 *
 * Loads and runs BPF programs (scheduler latency + syscall latency collectors),
 * reads collected events from BPF ring buffers, and reports them to kdiag.ko
 * via Netlink.
 *
 * Position in the overall system:
 *   BPF probes (kernel)
 *     │ triggered by tracepoints
 *     ▼
 *   ring buffer  ←── bpf_loader polls
 *     │
 *     ▼
 *   report_sched / report_syscall  ←── format conversion
 *     │
 *     ▼
 *   kdiag_event_report()  ←── Netlink report
 *     │
 *     ▼
 *   kdiag.ko → kdiagd (multicast) → rule matching → alerts
 *
 * BPF program files:
 *   - bpf/sched_latency.bpf.o: attached to sched_wakeup / sched_switch tracepoints
 *   - bpf/syscall_latency.bpf.o: attached to sys_enter / sys_exit tracepoints
 *
 * Usage:
 *   sudo ./bpf_loader [bpf_dir]
 */

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "bpf_loader.h"
#include "kdiag_uapi.h"
#include "netlink_client.h"

#define PROG_DIR  "../bpf"   /* default BPF .o file search directory */
#define MAX_LINKS 4          /* max tracepoints per BPF program */

/* global quit flag, set by SIGINT/SIGTERM, checked by the main loop */
static volatile sig_atomic_t quit;

/* ring buffer callback type for libbpf's ring_buffer__new */
typedef int (*ringbuf_cb)(void *, void *, size_t);

/*
 * event_ctx — per-BPF-program runtime context
 * ==========================================
 * Tracks send statistics for one BPF program, linked to the kdiag Netlink client.
 */
struct event_ctx {
	struct kdiag_client *client;   /* shared Netlink client pointer */
	int   stats_fd;                /* BPF stats map FD (for querying lost count) */
	const char *name;              /* event type name ("sched"/"syscall") for logging */
	uint32_t kind;                 /* event kind enum value */
	uint64_t sent;                 /* successfully sent event count */
	uint64_t failed;               /* failed send count */
	uint64_t last_lost;            /* last-queried BPF lost count (for dedup) */
};

/*
 * bpf_entry — complete state of one loaded BPF program
 * ====================================================
 * Contains BPF object, ring buffer, tracepoint links, and stats context.
 */
struct bpf_entry {
	const char       *file;              /* BPF .o file path */
	struct bpf_object *obj;              /* libbpf object handle */
	struct ring_buffer *rb;              /* ring buffer consumer */
	struct bpf_link   *links[MAX_LINKS]; /* BPF program attach links (one per tracepoint) */
	int   link_count;                    /* actual link count */
	struct event_ctx ctx;                /* stats and reporting context */
};

/* ================================================================
 * Signal handling
 * ================================================================ */

/*
 * on_signal — signal handler, sets quit flag for graceful shutdown
 * @sig: signal number (SIGINT or SIGTERM)
 */
static void on_signal(int sig)
{
	(void)sig;
	quit = 1;
}

/* ================================================================
 * BPF lost-count query
 * ================================================================ */

/*
 * read_lost — read cumulative lost-event count from BPF stats map
 * @ctx: event context (contains stats_fd and last_lost cache)
 * Returns: current total lost count
 *
 * stats map is a BPF_MAP_TYPE_ARRAY; key=0 stores the bump_lost() accumulator.
 */
static uint64_t read_lost(struct event_ctx *ctx)
{
	uint32_t key = 0;
	uint64_t value = ctx->last_lost;

	if (ctx->stats_fd >= 0 &&
	    bpf_map_lookup_elem(ctx->stats_fd, &key, &value) == 0)
		ctx->last_lost = value;

	return ctx->last_lost;
}

/* ================================================================
 * Ring buffer callbacks — format conversion + report
 * ================================================================ */

/*
 * report_sched — ring buffer callback for a scheduler latency event
 * @ctx:  event_ctx pointer (registered via ring_buffer__new)
 * @data: raw data from ring buffer (struct sched_event)
 * @size: data size
 * Returns: 0 (ring buffer callback convention)
 *
 * Flow:
 * 1. Validate data size
 * 2. Convert struct sched_event → struct kdiag_user_event
 * 3. Call kdiag_event_report() to report to kdiag.ko (fire-and-forget)
 * 4. Print JSON log to stdout
 *
 * No ACK wait: BPF can produce thousands of events per second;
 * waiting for ACK on each one would throttle collection.
 */
static int report_sched(void *ctx, void *data, size_t size)
{
	struct event_ctx *ectx = ctx;
	const struct sched_event *e = data;
	struct kdiag_user_event event = {};

	if (size < sizeof(*e))
		return 0;

	/* format conversion: sched_event → kdiag_user_event */
	event.pid      = e->pid;
	event.kind     = ectx->kind;
	event.value_ns = e->delta_ns;
	event.lost     = read_lost(ectx);
	snprintf(event.comm, sizeof(event.comm), "%s", e->comm);
	snprintf(event.message, sizeof(event.message),
	         "prev_pid=%u prev_comm=%s delta_ns=%llu",
	         e->prev_pid, e->prev_comm, (unsigned long long)e->delta_ns);

	/* report to kdiag.ko (fire-and-forget mode) */
	if (kdiag_event_report(ectx->client, &event, 0) == 0) {
		ectx->sent++;
		printf("{\"source\":\"bpf_loader\",\"kind\":\"%s\",\"pid\":%u,"
		       "\"value_ns\":%llu,\"lost\":%llu}\n",
		       ectx->name, event.pid, (unsigned long long)event.value_ns,
		       (unsigned long long)event.lost);
	} else {
		ectx->failed++;
	}

	return 0;
}

/*
 * report_syscall — ring buffer callback for a syscall latency event
 * @ctx:  event_ctx pointer
 * @data: raw data (struct syscall_event)
 * @size: data size
 * Returns: 0
 *
 * Same flow as report_sched but sourced from syscall_event.
 */
static int report_syscall(void *ctx, void *data, size_t size)
{
	struct event_ctx *ectx = ctx;
	const struct syscall_event *e = data;
	struct kdiag_user_event event = {};

	if (size < sizeof(*e))
		return 0;

	/* format conversion: syscall_event → kdiag_user_event */
	event.pid      = e->tgid;     /* use tgid as process identifier (PID) */
	event.kind     = ectx->kind;
	event.value_ns = e->delta_ns;
	event.lost     = read_lost(ectx);
	snprintf(event.comm, sizeof(event.comm), "%s", e->comm);
	snprintf(event.message, sizeof(event.message),
	         "tgid=%u syscall=%llu delta_ns=%llu",
	         e->tgid, (unsigned long long)e->id,
	         (unsigned long long)e->delta_ns);

	/* report to kdiag.ko */
	if (kdiag_event_report(ectx->client, &event, 0) == 0) {
		ectx->sent++;
		printf("{\"source\":\"bpf_loader\",\"kind\":\"%s\",\"pid\":%u,"
		       "\"value_ns\":%llu,\"lost\":%llu}\n",
		       ectx->name, event.pid, (unsigned long long)event.value_ns,
		       (unsigned long long)event.lost);
	} else {
		ectx->failed++;
	}

	return 0;
}

/* ================================================================
 * BPF program loading and management
 * ================================================================ */

/*
 * setup_ring_buffer — create a ring buffer consumer
 * @obj:    loaded BPF object
 * @ctx:    context pointer passed to the callback
 * @cb:     callback function (report_sched or report_syscall)
 * @out_rb: output, created ring_buffer handle
 * Returns: 0 on success, <0 on error
 *
 * Finds the map named "events" (ring buffer type) in the BPF object,
 * then creates a consumer via libbpf's ring_buffer__new().
 */
static int setup_ring_buffer(struct bpf_object *obj, void *ctx,
                             ringbuf_cb cb, struct ring_buffer **out_rb)
{
	struct bpf_map *map = bpf_object__find_map_by_name(obj, "events");
	int fd;

	if (!map)
		return -ENOENT;

	fd = bpf_map__fd(map);
	if (fd < 0)
		return -EINVAL;

	*out_rb = ring_buffer__new(fd, cb, ctx, NULL);
	return *out_rb ? 0 : -errno;
}

/*
 * load_and_attach — load and attach one BPF program
 * @path:   BPF .o file path
 * @name:   program name ("sched"/"syscall")
 * @kind:   event kind
 * @cb:     ring buffer callback
 * @client: kdiag Netlink client
 * @entry:  output, filled with loaded BPF program state
 * Returns: 0 on success, <0 on error
 *
 * Flow:
 * 1. Initialise entry struct
 * 2. bpf_object__open_file(): open .o file, parse BPF programs and maps
 * 3. bpf_object__load(): load into kernel (via bpf() syscall)
 * 4. Iterate all BPF programs, bpf_program__attach() to tracepoints
 * 5. Find stats map (lost count)
 * 6. setup_ring_buffer() create ring buffer consumer
 *
 * On failure, auto-cleans allocated resources (goto fail pattern).
 */
static int load_and_attach(const char *path, const char *name,
                           uint32_t kind, ringbuf_cb cb,
                           struct kdiag_client *client,
                           struct bpf_entry *entry)
{
	struct bpf_program *prog;
	int ret;

	/* ① Initialise entry */
	memset(entry, 0, sizeof(*entry));
	entry->file          = path;
	entry->ctx.client    = client;
	entry->ctx.kind      = kind;
	entry->ctx.name      = name;
	entry->ctx.stats_fd  = -1;

	/* ② Open BPF object file (parse but don't load into kernel) */
	entry->obj = bpf_object__open_file(path, NULL);
	if (!entry->obj)
		return -errno;

	/* ③ Load BPF programs into kernel (validate & JIT compile) */
	ret = bpf_object__load(entry->obj);
	if (ret)
		goto fail;

	/* ④ Iterate all programs, attach to tracepoints */
	bpf_object__for_each_program(prog, entry->obj) {
		struct bpf_link *link = bpf_program__attach(prog);

		if (!link) {
			ret = -errno;
			goto fail;
		}
		if (entry->link_count >= MAX_LINKS) {
			bpf_link__destroy(link);
			ret = -ENOSPC;
			goto fail;
		}
		entry->links[entry->link_count++] = link;
	}

	/* ⑤ Find stats map (optional, for reading lost count) */
	{
		struct bpf_map *stats = bpf_object__find_map_by_name(entry->obj, "stats");

		if (stats)
			entry->ctx.stats_fd = bpf_map__fd(stats);
	}

	/* ⑥ Create ring buffer consumer */
	ret = setup_ring_buffer(entry->obj, &entry->ctx, cb, &entry->rb);
	if (ret)
		goto fail;

	return 0;

fail:
	/* clean up in reverse allocation order */
	if (entry->rb) {
		ring_buffer__free(entry->rb);
		entry->rb = NULL;
	}
	for (int i = 0; i < entry->link_count; i++) {
		bpf_link__destroy(entry->links[i]);
		entry->links[i] = NULL;
	}
	entry->link_count = 0;
	if (entry->obj) {
		bpf_object__close(entry->obj);
		entry->obj = NULL;
	}
	return ret;
}

/*
 * cleanup_entry — release all resources of one BPF program
 * @entry: BPF program state to clean up
 *
 * Frees ring buffer, detaches tracepoint links, closes BPF object.
 */
static void cleanup_entry(struct bpf_entry *entry)
{
	if (entry->rb) {
		ring_buffer__free(entry->rb);
		entry->rb = NULL;
	}
	for (int i = 0; i < entry->link_count; i++) {
		bpf_link__destroy(entry->links[i]);
		entry->links[i] = NULL;
	}
	entry->link_count = 0;
	if (entry->obj) {
		bpf_object__close(entry->obj);
		entry->obj = NULL;
	}
}

/* ================================================================
 * main
 * ================================================================ */

/*
 * main — BPF collector entry point
 * =================================
 *
 * Flow:
 * 1. Register signal handlers (SIGINT/SIGTERM for graceful shutdown)
 * 2. kdiag_client_open() — open Netlink connection to kdiag.ko
 * 3. Iterate predefined BPF program list, load_and_attach() each
 * 4. Main loop: poll ring buffers; callbacks fire on new data
 * 5. On quit signal, print summary stats, clean up all resources
 *
 * Returns: 0 = normal exit, 1 = initialisation failure
 */
int main(int argc, char *argv[])
{
	const char *dir = argc > 1 ? argv[1] : PROG_DIR;
	struct kdiag_client client;
	struct bpf_entry entries[2] = {};
	int loaded = 0;
	int ret;

	/* predefined BPF program list (extensible) */
	struct {
		const char *file;   /* .o file name (relative to dir) */
		const char *name;   /* display name */
		uint32_t    kind;   /* event kind */
		ringbuf_cb  cb;     /* ring buffer callback */
	} progs[] = {
		{ "sched_latency.bpf.o",   "sched",   KDIAG_KIND_SCHED,   report_sched },
		{ "syscall_latency.bpf.o", "syscall", KDIAG_KIND_SYSCALL, report_syscall },
	};

	/* ① Register signal handlers: Ctrl-C or kill triggers graceful exit */
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	/* ② Open kdiag connection */
	ret = kdiag_client_open(&client);
	if (ret) {
		fprintf(stderr, "open kdiag netlink failed: %d\n", ret);
		return 1;
	}

	/* ③ Load BPF programs */
	for (int i = 0; i < (int)(sizeof(progs) / sizeof(progs[0])); i++) {
		char path[512];

		snprintf(path, sizeof(path), "%s/%s", dir, progs[i].file);
		/* check file existence first */
		if (access(path, R_OK) != 0) {
			fprintf(stderr, "skip %s: %s\n", path, strerror(errno));
			continue;
		}

		if (load_and_attach(path, progs[i].name, progs[i].kind,
		                    progs[i].cb, &client, &entries[loaded]) == 0) {
			loaded++;
		} else {
			fprintf(stderr, "load failed: %s\n", path);
		}
	}

	if (!loaded) {
		fprintf(stderr, "no BPF programs loaded\n");
		kdiag_client_close(&client);
		return 1;
	}

	printf("%d BPF program(s) active, forwarding events into kdiag.ko\n",
	       loaded);

	/* ④ Main loop: poll ring buffers */
	while (!quit) {
		int did_work = 0;

		for (int i = 0; i < loaded; i++) {
			if (!entries[i].rb)
				continue;
			ret = ring_buffer__consume(entries[i].rb);
			if (ret < 0) {
				fprintf(stderr, "ring_buffer__consume(%s): %d\n",
				        entries[i].ctx.name, ret);
			} else if (ret > 0) {
				did_work = 1;  /* at least one event processed */
			}
		}

		/* if no new events, sleep 10ms to avoid busy-spinning */
		if (!did_work)
			usleep(10000);
	}

	/* ⑤ Exit: print summary stats, clean up resources */
	for (int i = 0; i < loaded; i++) {
		printf("summary %s sent=%llu failed=%llu lost=%llu\n",
		       entries[i].ctx.name,
		       (unsigned long long)entries[i].ctx.sent,
		       (unsigned long long)entries[i].ctx.failed,
		       (unsigned long long)entries[i].ctx.last_lost);
		cleanup_entry(&entries[i]);
	}

	kdiag_client_close(&client);
	return 0;
}
