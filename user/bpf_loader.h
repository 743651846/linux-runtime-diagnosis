/* SPDX-License-Identifier: MIT */
#ifndef BPF_LOADER_H
#define BPF_LOADER_H
/*
 * bpf_loader.h — BPF event collector header
 * =========================================
 *
 * Defines the raw event structs collected by BPF programs.
 * Kept in sync with bpf/sched_latency.bpf.c and bpf/syscall_latency.bpf.c.
 *
 * Difference from kdiag_user_event:
 * - bpf_loader.h's sched_event/syscall_event: raw data collected by BPF
 * - netlink_client.h's kdiag_user_event: report format sent to kdiag.ko
 * - bpf_loader.c's report_sched/report_syscall: convert the former to the latter
 */

#include <stdint.h>

#define TASK_COMM_LEN 16  /* max process name length (matches kernel TASK_COMM_LEN) */

/*
 * sched_event — BPF scheduler latency event (from sched_latency.bpf.c ringbuf)
 * ============================================================================
 * Captures the delay between a process being woken up and actually starting execution.
 */
struct sched_event {
	uint32_t pid;                   /* scheduled process PID */
	uint32_t prev_pid;              /* preempted previous process PID */
	uint64_t ts_ns;                 /* sched_switch timestamp (ns) */
	uint64_t delta_ns;              /* scheduler latency = run_time - wakeup_time */
	char     comm[TASK_COMM_LEN];   /* scheduled process name */
	char     prev_comm[TASK_COMM_LEN]; /* previous process name */
};

/*
 * syscall_event — BPF syscall latency event (from syscall_latency.bpf.c ringbuf)
 * ==============================================================================
 * Records the duration of a syscall from entry to exit.
 */
struct syscall_event {
	uint32_t pid;                   /* thread ID (TID) */
	uint32_t tgid;                  /* thread-group ID (PID / process ID) */
	uint64_t id;                    /* syscall number */
	uint64_t delta_ns;              /* syscall duration (ns) */
	char     comm[TASK_COMM_LEN];   /* process name */
};

#endif
