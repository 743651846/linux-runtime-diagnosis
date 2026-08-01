// SPDX-License-Identifier: GPL-2.0
/*
 * syscall_latency.bpf.c — BPF syscall latency collector
 * =====================================================
 *
 * Measures syscall latency by attaching to kernel tracepoints.
 * Syscall latency = sys_exit timestamp - sys_enter timestamp.
 *
 * Attach points:
 * - tracepoint/raw_syscalls/sys_enter:  record syscall entry timestamp
 * - tracepoint/raw_syscalls/sys_exit:   compute latency and emit event
 *
 * Why raw_syscalls?
 * raw_syscalls are "raw" syscall tracepoints that fire before dispatch,
 * covering all syscall types — more general than attaching to a single syscall.
 *
 * Output:
 * - "events" ring buffer: passes syscall_event to user-space bpf_loader.
 *
 * Build:
 *   clang -target bpf -g -O2 -Wall -c syscall_latency.bpf.c -o syscall_latency.bpf.o
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

#define TASK_COMM_LEN 16

/*
 * syscall_event — syscall latency event struct
 * ============================================
 * Filled and submitted to ring buffer on every syscall exit.
 */
struct syscall_event {
	__u32 pid;                   /* thread ID (TID) */
	__u32 tgid;                  /* thread-group ID (process PID) */
	__u64 id;                    /* syscall number */
	__u64 delta_ns;              /* syscall duration (ns) */
	char  comm[TASK_COMM_LEN];   /* process name */
};

/* ---- BPF Maps ---- */

/*
 * events — Ring Buffer Map
 * ========================
 * Main data channel; BPF writes → user-space bpf_loader reads.
 * 16 MB ring buffer.
 */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

/*
 * stats — Stats Map
 * =================
 * key=0: cumulative lost-event count
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

/*
 * enter_ts — Syscall Entry Timestamp Map (Hash type)
 * ==================================================
 * key   = tid (lower 32 bits of bpf_get_current_pid_tgid())
 * value = nanosecond timestamp at syscall entry
 *
 * sys_enter:  write tid → timestamp
 * sys_exit:   read & delete tid → timestamp, compute delta_ns
 *
 * Uses tid (not pid) as key because different threads of the same
 * process may execute syscalls concurrently.
 * max_entries = 32768 (larger than sched because syscalls are more frequent).
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32768);
	__type(key, __u64);    /* thread ID (TID) */
	__type(value, __u64);  /* entry timestamp (ns) */
} enter_ts SEC(".maps");

/*
 * bump_lost — increment lost-event counter
 */
static __always_inline void bump_lost(void)
{
	__u32 key = 0;
	__u64 *lost = bpf_map_lookup_elem(&stats, &key);

	if (lost)
		__sync_fetch_and_add(lost, 1);
}

/*
 * sys_enter — syscall entry tracepoint handler
 * ============================================
 * Attach point: tracepoint/raw_syscalls/sys_enter
 *
 * Fires when a process enters a syscall.
 * Records current TID and nanosecond timestamp into enter_ts map.
 *
 * bpf_get_current_pid_tgid(): lower 32 bits = TID, upper 32 bits = TGID (PID).
 */
SEC("tracepoint/raw_syscalls/sys_enter")
int sys_enter(struct trace_event_raw_sys_enter *ctx)
{
	__u64 tid = bpf_get_current_pid_tgid();   /* lower32=TID, upper32=TGID */
	__u64 now = bpf_ktime_get_ns();           /* current ns timestamp */

	(void)ctx;  /* ctx carries syscall number and args; not used here */

	/* record "which thread entered a syscall at what time" */
	bpf_map_update_elem(&enter_ts, &tid, &now, BPF_ANY);
	return 0;
}

/*
 * sys_exit — syscall exit tracepoint handler
 * ==========================================
 * Attach point: tracepoint/raw_syscalls/sys_exit
 *
 * Fires when a process exits a syscall.
 *
 * Flow:
 * 1. Get current thread ID
 * 2. Look up entry timestamp in enter_ts map
 * 3. If no record (possibly missed), bail out
 * 4. Reserve space in ring buffer
 * 5. Compute latency = exit_time - entry_time
 * 6. Fill event fields (pid/tgid/syscall_nr/latency/comm)
 * 7. Submit to ring buffer and clean up enter_ts entry
 */
SEC("tracepoint/raw_syscalls/sys_exit")
int sys_exit(struct trace_event_raw_sys_exit *ctx)
{
	__u64 tid = bpf_get_current_pid_tgid();
	__u64 *start = bpf_map_lookup_elem(&enter_ts, &tid);
	struct syscall_event *e;

	/* no entry record (possibly dropped due to ring buffer full) */
	if (!start)
		return 0;

	/* reserve space from ring buffer */
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		/* ring buffer full */
		bump_lost();
		bpf_map_delete_elem(&enter_ts, &tid);
		return 0;
	}

	/* Fill event data.
	 * tid lower 32 bits = thread ID, upper 32 bits = TGID (user-visible PID).
	 * ctx->id = syscall number (e.g. open=2, read=0, write=1).
	 */
	e->pid      = (__u32)tid;                                  /* thread ID */
	e->tgid     = tid >> 32;                                   /* TGID (PID) */
	e->id       = ctx->id;                                     /* syscall number */
	e->delta_ns = bpf_ktime_get_ns() - *start;                 /* syscall duration */

	/* get current process name (max 16 bytes) */
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	/* clean up record and submit event */
	bpf_map_delete_elem(&enter_ts, &tid);
	bpf_ringbuf_submit(e, 0);
	return 0;
}
