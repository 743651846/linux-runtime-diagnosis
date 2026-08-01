// SPDX-License-Identifier: MIT
/*
 * kdiagd.c — kdiag user-space daemon
 * ==================================
 *
 * This is the "brain" of the kdiag system:
 * 1. Load alert rules from a JSON config file
 * 2. Receive real-time events from kdiag.ko via Netlink multicast
 * 3. Match events against rules using a sliding-window algorithm
 * 4. Generate JSON alerts and write them to a log file when rules fire
 *
 * Position in the overall system:
 *   bpf_loader → kdiag.ko (multicast) → kdiagd (rule matching) → alert log
 *
 * Key architectural simplification: rule matching is NOT done in the kernel;
 * it's done here in user-space.  Benefit: fixing a rule only requires editing
 * a config file — no need to recompile or reload the kernel module.
 *
 * Usage:
 *   ./kdiagd [config.json]
 *
 * Config file format:
 *   {
 *     "log_path": "events.jsonl",
 *     "rules": [
 *       {
 *         "name": "high-syscall-latency",
 *         "kind": "syscall",
 *         "pid": 0,
 *         "threshold_ns": 100000,
 *         "threshold_count": 5,
 *         "window_ms": 1000
 *       }
 *     ]
 *   }
 */

#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include "netlink_client.h"

#define DEFAULT_CONFIG    "config/kdiagd.json"  /* default config file path */
#define MAX_RULES         32                     /* max rules */
#define MAX_THRESHOLD_COUNT 1024                 /* max sliding-window capacity */

/* ---- Rule struct ---- */
/*
 * rule — one alert rule
 * =====================
 * Each rule defines: "when N events exceed a latency threshold within
 * a time window, fire an alert."
 *
 * Sliding window uses a ring buffer:
 *   hits_ms[]: stores timestamps (ms) of the last threshold_count hits
 *   hit_pos:   next write position (ring buffer write pointer)
 *   hit_seen:  number of hits recorded so far (grows to threshold_count, then stable)
 */
struct rule {
	char     name[64];                 /* rule name (used in alert log) */
	uint32_t kind;                     /* event kind to match (syscall/sched) */
	uint32_t pid;                      /* process PID to match (0 = any) */
	uint64_t threshold_ns;             /* latency threshold (ns); values below this are ignored */
	uint32_t threshold_count;          /* how many hits in the window trigger an alert */
	uint32_t window_ms;                /* sliding window size (ms) */
	uint64_t *hits_ms;                 /* hit timestamp ring buffer */
	uint32_t hit_pos;                  /* ring buffer write pointer */
	uint32_t hit_seen;                 /* number of hits recorded */
	uint64_t alerts;                   /* cumulative alert count for this rule */
};

/* ---- Daemon config ---- */
/*
 * daemon_config — complete config parsed from the JSON file
 * =========================================================
 */
struct daemon_config {
	char      log_path[256];           /* alert log file path */
	struct    rule rules[MAX_RULES];   /* rule array */
	int       rule_count;              /* number of rules actually loaded */
};

/* ---- Daemon run stats ---- */
/*
 * daemon_stats — lifetime summary stats for the daemon
 * ====================================================
 * by_kind[] is indexed by kdiag_kind enum values.
 * lost_by_kind[] tracks max BPF lost count per event kind (deduplicated).
 */
struct daemon_stats {
	uint64_t events_seen;              /* total events received */
	uint64_t alerts;                   /* total alerts fired */
	uint64_t by_kind[3];               /* per-kind count: by_kind[1]=syscall, by_kind[2]=sched */
	uint64_t lost_by_kind[3];          /* per-kind BPF lost count (max, deduplicated) */
};

/* global quit flag */
static volatile sig_atomic_t quit;

/* ================================================================
 * Basic utilities
 * ================================================================ */

/*
 * on_signal — signal handler
 */
static void on_signal(int sig)
{
	(void)sig;
	quit = 1;
}

/*
 * now_mono_ms — current monotonic clock in milliseconds
 * Returns: monotonically increasing millisecond count (unaffected by system time adjustments)
 *
 * Used for sliding-window timing.  CLOCK_MONOTONIC guarantees no
 * "rewind" from NTP corrections.
 */
static uint64_t now_mono_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + ts.tv_nsec / 1000000ULL;
}

/*
 * now_epoch_ms — current Unix epoch time in milliseconds
 * Returns: milliseconds since 1970-01-01
 *
 * Used for human-readable timestamps in alert logs.  CLOCK_REALTIME
 * may be affected by system time adjustments.
 */
static uint64_t now_epoch_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + ts.tv_nsec / 1000000ULL;
}

/* ================================================================
 * JSON config file parsing
 * ================================================================
 *
 * Uses simple string parsing — no third-party JSON library.
 * The supported format is limited but sufficient for kdiagd configs.
 */

/*
 * read_text_file — read entire file contents into memory
 * @path: file path
 * Returns: dynamically allocated null-terminated string (caller frees), NULL on failure
 */
static char *read_text_file(const char *path)
{
	FILE *fp = fopen(path, "rb");
	long len;
	char *data;

	if (!fp)
		return NULL;

	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return NULL;
	}
	len = ftell(fp);
	if (len < 0) {
		fclose(fp);
		return NULL;
	}
	rewind(fp);

	data = calloc(1, (size_t)len + 1);
	if (!data) {
		fclose(fp);
		return NULL;
	}

	if (fread(data, 1, (size_t)len, fp) != (size_t)len) {
		free(data);
		fclose(fp);
		return NULL;
	}

	fclose(fp);
	return data;
}

/*
 * json_value_pos — locate the start of a key's value in a JSON string
 * @json: JSON string
 * @key:  key name to find
 * Returns: pointer to start of value string, NULL on failure
 *
 * Simple implementation: find "\"key\"" then skip colon and whitespace.
 * Does NOT support deep search in nested objects or arrays.
 */
static const char *json_value_pos(const char *json, const char *key)
{
	char needle[96];
	const char *p;

	snprintf(needle, sizeof(needle), "\"%s\"", key);
	p = strstr(json, needle);
	if (!p)
		return NULL;

	p = strchr(p + strlen(needle), ':');
	if (!p)
		return NULL;

	p++;
	while (*p && isspace((unsigned char)*p))
		p++;
	return p;
}

/*
 * json_get_string — parse a JSON string value
 * @json:    JSON string
 * @key:     key name
 * @out:     output buffer
 * @out_len: output buffer size
 * Returns: 0 on success, -1 on failure
 *
 * Only supports simple double-quoted strings; handles \\ escapes.
 */
static int json_get_string(const char *json, const char *key,
                           char *out, size_t out_len)
{
	const char *p = json_value_pos(json, key);
	size_t n = 0;

	if (!p || *p != '"' || !out || !out_len)
		return -1;

	p++;
	while (*p && *p != '"' && n + 1 < out_len) {
		if (*p == '\\' && p[1])
			p++;
		out[n++] = *p++;
	}
	out[n] = '\0';
	return *p == '"' ? 0 : -1;
}

/*
 * json_get_u64 — parse a JSON unsigned integer value
 * @json: JSON string
 * @key:  key name
 * @out:  output
 * Returns: 0 on success, -1 on failure
 */
static int json_get_u64(const char *json, const char *key, uint64_t *out)
{
	const char *p = json_value_pos(json, key);
	char *end = NULL;
	unsigned long long value;

	if (!p || !out)
		return -1;

	errno = 0;
	value = strtoull(p, &end, 0);
	if (errno || end == p)
		return -1;

	*out = (uint64_t)value;
	return 0;
}

/*
 * parse_kind_field — parse the "kind" field in a rule
 * @obj:  rule JSON object
 * @kind: output
 * Returns: 0 on success, <0 on failure
 *
 * The kind field may be a string ("syscall"/"sched") or a number (1/2).
 */
static int parse_kind_field(const char *obj, uint32_t *kind)
{
	char text[32];
	uint64_t value;

	if (json_get_string(obj, "kind", text, sizeof(text)) == 0)
		return kdiag_parse_kind(text, kind);

	if (json_get_u64(obj, "kind", &value) == 0) {
		if (value == KDIAG_KIND_SYSCALL || value == KDIAG_KIND_SCHED) {
			*kind = (uint32_t)value;
			return 0;
		}
	}

	return -EINVAL;
}

/* ================================================================
 * Config lifecycle management
 * ================================================================ */

/*
 * free_config — free dynamically allocated memory in config
 * @cfg: config struct
 */
static void free_config(struct daemon_config *cfg)
{
	for (int i = 0; i < cfg->rule_count; i++) {
		free(cfg->rules[i].hits_ms);
		cfg->rules[i].hits_ms = NULL;
	}
}

/*
 * load_config — load config from a JSON file
 * @path: config file path
 * @cfg:  output
 * Returns: 0 on success, <0 on error
 *
 * Parse flow:
 * 1. Read entire JSON file
 * 2. Extract log_path
 * 3. Locate the "rules" array
 * 4. Parse each rule object ({ name, kind, pid, threshold_ns, threshold_count, window_ms })
 * 5. Allocate sliding-window ring buffer for each rule
 * 6. Verify at least one rule exists
 */
static int load_config(const char *path, struct daemon_config *cfg)
{
	char *json = read_text_file(path);
	const char *rules, *arr, *end, *p;

	/* ① Set defaults */
	memset(cfg, 0, sizeof(*cfg));
	snprintf(cfg->log_path, sizeof(cfg->log_path), "kdiag-events.jsonl");

	if (!json) {
		fprintf(stderr, "cannot read config: %s\n", path);
		return -ENOENT;
	}

	/* ② Extract log_path */
	json_get_string(json, "log_path", cfg->log_path, sizeof(cfg->log_path));

	/* ③ Locate rules array */
	rules = strstr(json, "\"rules\"");
	arr   = rules ? strchr(rules, '[') : NULL;
	end   = arr ? strchr(arr, ']') : NULL;
	if (!rules || !arr || !end) {
		fprintf(stderr, "config must contain a rules array\n");
		free(json);
		return -EINVAL;
	}

	/* ④ Parse each rule object */
	p = arr;
	while ((p = strchr(p, '{')) && p < end) {
		const char *q = strchr(p, '}');
		size_t len;
		char *obj;
		struct rule *r;
		uint64_t tmp;

		if (!q || q > end)
			break;
		if (cfg->rule_count >= MAX_RULES) {
			fprintf(stderr, "too many rules, max=%d\n", MAX_RULES);
			free(json);
			return -ENOSPC;
		}

		/* extract single rule object as a JSON substring */
		len = (size_t)(q - p + 1);
		obj = calloc(1, len + 1);
		if (!obj) {
			free(json);
			return -ENOMEM;
		}
		memcpy(obj, p, len);

		r = &cfg->rules[cfg->rule_count];

		/* rule name (optional, default "rule-N") */
		snprintf(r->name, sizeof(r->name), "rule-%d", cfg->rule_count + 1);
		json_get_string(obj, "name", r->name, sizeof(r->name));

		/* required fields: kind + threshold_ns */
		if (parse_kind_field(obj, &r->kind) != 0 ||
		    json_get_u64(obj, "threshold_ns", &r->threshold_ns) != 0) {
			fprintf(stderr, "invalid rule near: %s\n", obj);
			free(obj);
			free(json);
			return -EINVAL;
		}

		/* optional: pid (default 0 = match all processes) */
		r->pid = 0;
		if (json_get_u64(obj, "pid", &tmp) == 0)
			r->pid = (uint32_t)tmp;

		/* optional: threshold_count (default 1 = single hit triggers alert) */
		r->threshold_count = 1;
		if (json_get_u64(obj, "threshold_count", &tmp) == 0)
			r->threshold_count = (uint32_t)tmp;
		if (r->threshold_count == 0)
			r->threshold_count = 1;
		if (r->threshold_count > MAX_THRESHOLD_COUNT) {
			fprintf(stderr, "threshold_count too large in rule %s\n", r->name);
			free(obj);
			free(json);
			return -EINVAL;
		}

		/* optional: window_ms (default 1000 ms) */
		r->window_ms = 1000;
		if (json_get_u64(obj, "window_ms", &tmp) == 0)
			r->window_ms = (uint32_t)tmp;
		if (r->window_ms == 0)
			r->window_ms = 1000;

		/* ⑤ Allocate sliding-window ring buffer */
		r->hits_ms = calloc(r->threshold_count, sizeof(*r->hits_ms));
		if (!r->hits_ms) {
			free(obj);
			free(json);
			return -ENOMEM;
		}

		cfg->rule_count++;
		free(obj);
		p = q + 1;
	}

	free(json);

	/* ⑥ Verify at least one rule */
	if (!cfg->rule_count) {
		fprintf(stderr, "config has no rules\n");
		return -EINVAL;
	}

	return 0;
}

/* ================================================================
 * JSON output helpers
 * ================================================================ */

/*
 * json_string — safely output a JSON-escaped string
 * @out: output stream
 * @s:   raw string
 *
 * Handles escaping of double quotes, backslashes, newlines, etc.
 */
static void json_string(FILE *out, const char *s)
{
	fputc('"', out);
	for (; s && *s; s++) {
		unsigned char c = (unsigned char)*s;

		if (c == '"' || c == '\\')
			fprintf(out, "\\%c", c);
		else if (c == '\n')
			fputs("\\n", out);
		else if (c == '\r')
			fputs("\\r", out);
		else if (c == '\t')
			fputs("\\t", out);
		else if (c < 0x20)
			fprintf(out, "\\u%04x", c);
		else
			fputc(c, out);
	}
	fputc('"', out);
}

/* ================================================================
 * Sliding-window rule matching engine
 * ================================================================ */

/*
 * rule_window_hits — count how many hits fall within the sliding window
 * @r:      rule
 * @now_ms: current time (ms)
 * Returns: number of hits within the window
 *
 * Iterates the ring buffer; a hit is in-window if
 * now_ms - timestamp <= window_ms.
 */
static uint32_t rule_window_hits(struct rule *r, uint64_t now_ms)
{
	uint32_t count = 0;

	for (uint32_t i = 0; i < r->hit_seen; i++) {
		uint64_t ts = r->hits_ms[i];

		if (ts && now_ms >= ts && now_ms - ts <= r->window_ms)
			count++;
	}

	return count;
}

/*
 * rule_observe — feed one event into the rule matching engine
 * @r:           rule
 * @event:       received event
 * @now_ms:      current monotonic time (ms)
 * @window_hits: output, receives the number of hits in the window
 * Returns: 1 = alert fired, 0 = no alert
 *
 * Matching flow:
 * 1. Check kind match (different event types skip immediately)
 * 2. Check pid match (pid=0 means match any process)
 * 3. Check value_ns reaches threshold (too small → skip)
 * 4. Record this hit's timestamp in the ring buffer
 * 5. Count hits within the window
 * 6. If threshold_count reached, fire alert
 */
static int rule_observe(struct rule *r, const struct kdiag_user_event *event,
                        uint64_t now_ms, uint32_t *window_hits)
{
	/* ① Event kind filter */
	if (r->kind != event->kind)
		return 0;

	/* ② Process PID filter (0 = any process) */
	if (r->pid && r->pid != event->pid)
		return 0;

	/* ③ Latency threshold filter */
	if (event->value_ns < r->threshold_ns)
		return 0;

	/* ④ Record this hit (ring buffer write) */
	r->hits_ms[r->hit_pos] = now_ms;
	r->hit_pos = (r->hit_pos + 1) % r->threshold_count;
	if (r->hit_seen < r->threshold_count)
		r->hit_seen++;

	/* ⑤ Count in-window hits */
	*window_hits = rule_window_hits(r, now_ms);

	/* ⑥ Determine if alert fires */
	return *window_hits >= r->threshold_count;
}

/* ================================================================
 * Log output
 * ================================================================ */

/*
 * write_alert — write an alert as JSON to the log file
 * @log:         log file handle
 * @r:           rule that fired
 * @event:       triggering event
 * @window_hits: number of hits in the window
 *
 * fflush after each write ensures alerts are not lost (even if killed).
 */
static void write_alert(FILE *log, const struct rule *r,
                        const struct kdiag_user_event *event,
                        uint32_t window_hits)
{
	fprintf(log, "{\"type\":\"alert\",\"ts_ms\":%llu,\"rule\":",
	        (unsigned long long)now_epoch_ms());
	json_string(log, r->name);
	fprintf(log, ",\"kind\":\"%s\",\"pid\":%u,\"comm\":",
	        kdiag_kind_name(event->kind), event->pid);
	json_string(log, event->comm);
	fprintf(log,
	        ",\"value_ns\":%llu,\"threshold_ns\":%llu,"
	        "\"threshold_count\":%u,\"window_ms\":%u,"
	        "\"window_hits\":%u,\"bpf_lost\":%llu}\n",
	        (unsigned long long)event->value_ns,
	        (unsigned long long)r->threshold_ns,
	        r->threshold_count, r->window_ms, window_hits,
	        (unsigned long long)event->lost);
	fflush(log);
}

/*
 * write_summary — write summary stats on exit
 * @log:   log file handle
 * @stats: stats info
 */
static void write_summary(FILE *log, const struct daemon_stats *stats)
{
	uint64_t lost = stats->lost_by_kind[KDIAG_KIND_SYSCALL] +
	                stats->lost_by_kind[KDIAG_KIND_SCHED];

	fprintf(log,
	        "{\"type\":\"summary\",\"ts_ms\":%llu,"
	        "\"events_seen\":%llu,\"alerts\":%llu,"
	        "\"syscall_events\":%llu,\"sched_events\":%llu,"
	        "\"bpf_lost\":%llu}\n",
	        (unsigned long long)now_epoch_ms(),
	        (unsigned long long)stats->events_seen,
	        (unsigned long long)stats->alerts,
	        (unsigned long long)stats->by_kind[KDIAG_KIND_SYSCALL],
	        (unsigned long long)stats->by_kind[KDIAG_KIND_SCHED],
	        (unsigned long long)lost);
	fflush(log);
}

/*
 * print_rules — print all loaded rules at startup
 * @cfg: config
 */
static void print_rules(const struct daemon_config *cfg)
{
	printf("loaded %d rule(s), log=%s\n", cfg->rule_count, cfg->log_path);
	for (int i = 0; i < cfg->rule_count; i++) {
		const struct rule *r = &cfg->rules[i];

		printf("  %s: kind=%s pid=%u threshold_ns=%llu count=%u window_ms=%u\n",
		       r->name, kdiag_kind_name(r->kind), r->pid,
		       (unsigned long long)r->threshold_ns,
		       r->threshold_count, r->window_ms);
	}
}

/* ================================================================
 * main
 * ================================================================ */

/*
 * main — daemon entry point
 * =========================
 *
 * Flow:
 * 1. Register signal handlers (SIGINT/SIGTERM for graceful shutdown)
 * 2. load_config() — load alert rules from JSON file
 * 3. Open alert log file
 * 4. kdiag_client_open() — establish connection to kdiag.ko
 * 5. kdiag_client_join_events() — join multicast group, start receiving events
 * 6. Set recv timeout (1 second) so the main loop can periodically check quit
 * 7. Main loop:
 *    a) kdiag_recv_event() receive event
 *    b) Update stats counters
 *    c) Iterate all rules, match via rule_observe()
 *    d) On match → write_alert()
 * 8. On exit, write summary log and clean up resources
 */
int main(int argc, char **argv)
{
	const char *config_path = argc > 1 ? argv[1] : DEFAULT_CONFIG;
	struct daemon_config cfg;
	struct daemon_stats stats = {};
	struct kdiag_client client;
	struct timeval timeout = { .tv_sec = 1, .tv_usec = 0 };
	FILE *log;
	int ret;

	/* ① Register signal handlers */
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	/* ② Load config */
	ret = load_config(config_path, &cfg);
	if (ret) {
		free_config(&cfg);
		return 1;
	}

	/* ③ Open alert log */
	log = fopen(cfg.log_path, "a");
	if (!log) {
		fprintf(stderr, "cannot open log: %s\n", cfg.log_path);
		free_config(&cfg);
		return 1;
	}

	/* ④ Open Netlink connection */
	ret = kdiag_client_open(&client);
	if (ret) {
		fprintf(stderr, "open kdiag failed: %d (is kdiag.ko loaded?)\n", ret);
		fclose(log);
		free_config(&cfg);
		return 1;
	}

	/* ⑤ Join multicast group, subscribe to real-time event stream */
	ret = kdiag_client_join_events(&client);
	if (ret) {
		fprintf(stderr, "join multicast group failed: %d\n", ret);
		kdiag_client_close(&client);
		fclose(log);
		free_config(&cfg);
		return 1;
	}

	/* ⑥ Set recv timeout to 1 second (main loop must periodically check quit flag) */
	setsockopt(client.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

	print_rules(&cfg);
	printf("listening for kdiag events; press Ctrl-C to stop\n");

	/* ⑦ Main loop: receive events → rule matching → alerts */
	while (!quit) {
		struct kdiag_user_event event;

		ret = kdiag_recv_event(&client, &event);

		/* timeout or interrupt: not an error, just check quit flag next round */
		if (ret == -EAGAIN || ret == -EWOULDBLOCK || ret == -EINTR)
			continue;
		if (ret < 0) {
			fprintf(stderr, "receive event failed: %d\n", ret);
			break;
		}
		if (ret == 0)  /* no valid event */
			continue;

		/* global stats */
		stats.events_seen++;
		if (event.kind <= KDIAG_KIND_SCHED)
			stats.by_kind[event.kind]++;

		/* track BPF-side lost count (take max, deduplicated) */
		if (event.kind <= KDIAG_KIND_SCHED &&
		    event.lost > stats.lost_by_kind[event.kind])
			stats.lost_by_kind[event.kind] = event.lost;

		/* iterate all rules, match each */
		for (int i = 0; i < cfg.rule_count; i++) {
			uint32_t window_hits = 0;

			/* skip if rule doesn't match */
			if (!rule_observe(&cfg.rules[i], &event, now_mono_ms(),
			                  &window_hits))
				continue;

			/* alert fired! */
			cfg.rules[i].alerts++;
			stats.alerts++;
			write_alert(log, &cfg.rules[i], &event, window_hits);
			printf("alert rule=%s kind=%s pid=%u value_ns=%llu\n",
			       cfg.rules[i].name, kdiag_kind_name(event.kind), event.pid,
			       (unsigned long long)event.value_ns);
		}
	}

	/* ⑧ Exit: write summary, clean up */
	write_summary(log, &stats);
	printf("stopped: events=%llu alerts=%llu\n",
	       (unsigned long long)stats.events_seen,
	       (unsigned long long)stats.alerts);

	kdiag_client_close(&client);
	fclose(log);
	free_config(&cfg);
	return 0;
}
