// SPDX-License-Identifier: GPL-2.0
/*
 * sched_latency.bpf.c —— BPF 调度延迟采集程序
 * ============================================
 *
 * 【用途】
 * 通过挂载到内核 tracepoint 来测量 Linux 调度延迟。
 * 调度延迟 = 进程被唤醒到实际开始运行的时间差。
 *
 * 【挂载点】
 * - tracepoint/sched/sched_wakeup:  记录进程被唤醒的时间
 * - tracepoint/sched/sched_switch:  计算调度延迟并输出事件
 *
 * 【输出】
 * 通过 "events" ring buffer 将 sched_event 传递给用户态 bpf_loader。
 *
 * 【编译方式】
 * clang -target bpf -g -O2 -Wall -c sched_latency.bpf.c -o sched_latency.bpf.o
 */

#include "vmlinux.h"            /* 内核类型定义（由 bpftool 从 BTF 生成） */
#include <bpf/bpf_helpers.h>    /* BPF 辅助宏和函数声明 */
#include <bpf/bpf_tracing.h>    /* BPF tracepoint 相关宏 */

/* 许可证声明（BPF 程序要求） */
char LICENSE[] SEC("license") = "GPL";

#define TASK_COMM_LEN 16  /* 进程名最大长度 */

/*
 * sched_event —— 调度延迟事件结构体
 * ==================================
 * 每次进程切换时，如果该进程曾被 wakeup 记录，则填充此结构并提交到 ring buffer。
 */
struct sched_event {
	__u32 pid;                   /* 被调度的进程 PID */
	__u32 prev_pid;              /* 被切换掉的进程 PID */
	__u64 ts_ns;                 /* 调度发生的时间戳（纳秒） */
	__u64 delta_ns;              /* 调度延迟 = sched_switch时间 - sched_wakeup时间 */
	char  comm[TASK_COMM_LEN];   /* 被调度进程名称 */
	char  prev_comm[TASK_COMM_LEN]; /* 前一个进程名称 */
};

/* ---- BPF Maps ---- */

/*
 * events —— Ring Buffer Map
 * =========================
 * BPF 程序和用户态之间的主要数据通道。
 * BPF 端通过 bpf_ringbuf_reserve/submit 写入事件，
 * 用户态 bpf_loader 通过 ring_buffer__consume 读取。
 *
 * max_entries = 1 << 24 = 16MB，足够缓冲大量事件。
 */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

/*
 * stats —— 统计 Map (Array 类型)
 * ===============================
 * key=0 处存储 BPF 环形缓冲区满导致的丢失事件累计值。
 * 每当 ringbuf_reserve 失败时，bump_lost() 递增此值。
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

/*
 * wakeup_ts —— 唤醒时间戳 Map (Hash 类型)
 * ========================================
 * 用于记录进程被唤醒的时刻（key=pid, value=唤醒时的纳秒时间戳）。
 *
 * sched_wakeup:  写入 pid → timestamp
 * sched_switch:  读取并删除 pid → timestamp，计算 delta_ns
 *
 * max_entries = 16384，足够跟踪大量并发进程。
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);    /* 进程 PID */
	__type(value, __u64);  /* 唤醒时间戳（纳秒） */
} wakeup_ts SEC(".maps");

/*
 * bump_lost —— 递增丢失事件计数器
 * ================================
 * 当 ring buffer 已满无法 reserve 空间时调用。
 * 使用 __sync_fetch_and_add 保证原子性（可能多个 CPU 同时触发）。
 */
static __always_inline void bump_lost(void)
{
	__u32 key = 0;
	__u64 *lost = bpf_map_lookup_elem(&stats, &key);

	if (lost)
		__sync_fetch_and_add(lost, 1);
}

/*
 * trace_sched_wakeup —— 进程唤醒 tracepoint 处理函数
 * ====================================================
 * 挂载点: tracepoint/sched/sched_wakeup
 *
 * 每次内核唤醒一个进程时触发。
 * 记录该进程的当前时间戳到 wakeup_ts map 中，
 * 供后续 sched_switch 计算延迟。
 */
SEC("tracepoint/sched/sched_wakeup")
int trace_sched_wakeup(struct trace_event_raw_sched_wakeup *ctx)
{
	__u32 pid = ctx->pid;             /* 被唤醒的进程 PID */
	__u64 now = bpf_ktime_get_ns();   /* 当前时间（纳秒） */

	/* 记录唤醒时间戳，BPF_ANY = 覆盖或新建 */
	bpf_map_update_elem(&wakeup_ts, &pid, &now, BPF_ANY);
	return 0;
}

/*
 * trace_sched_switch —— 进程切换 tracepoint 处理函数
 * ====================================================
 * 挂载点: tracepoint/sched/sched_switch
 *
 * 每次内核切换进程时触发。
 *
 * 【处理流程】
 * 1. 获取即将运行的进程的 PID (next_pid)
 * 2. 在 wakeup_ts map 中查找该进程的唤醒时间戳
 * 3. 如果没有记录（不是被 wakeup 唤醒的），直接返回
 * 4. 从 ring buffer 中 reserve 一块空间
 * 5. 计算延迟 = 当前时间 - 唤醒时间
 * 6. 填充事件字段并 submit 到 ring buffer
 * 7. 清理 wakeup_ts 中的记录（避免内存泄漏）
 */
SEC("tracepoint/sched/sched_switch")
int trace_sched_switch(struct trace_event_raw_sched_switch *ctx)
{
	__u32 next_pid = ctx->next_pid;     /* 即将运行的进程 PID */
	__u64 now = bpf_ktime_get_ns();     /* 当前时间（纳秒） */
	__u64 *start = bpf_map_lookup_elem(&wakeup_ts, &next_pid);
	struct sched_event *e;

	/* 如果这个进程没有 wakeup 记录，跳过 */
	if (!start)
		return 0;

	/* 从 ring buffer 中预留一块空间 */
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		/* ring buffer 满了，记录丢失并清理 map */
		bump_lost();
		bpf_map_delete_elem(&wakeup_ts, &next_pid);
		return 0;
	}

	/* 填充事件数据 */
	e->pid       = next_pid;                               /* 被调度进程 */
	e->prev_pid  = ctx->prev_pid;                          /* 被切换掉的进程 */
	e->ts_ns     = now;                                    /* 调度发生时间 */
	e->delta_ns  = now - *start;                           /* 调度延迟 */
	__builtin_memcpy(e->comm, ctx->next_comm, TASK_COMM_LEN);      /* 进程名 */
	__builtin_memcpy(e->prev_comm, ctx->prev_comm, TASK_COMM_LEN); /* 前进程名 */

	/* 清理 wakeup 记录并提交事件到 ring buffer */
	bpf_map_delete_elem(&wakeup_ts, &next_pid);
	bpf_ringbuf_submit(e, 0);
	return 0;
}
