// SPDX-License-Identifier: GPL-2.0
/*
 * syscall_latency.bpf.c —— BPF 系统调用延迟采集程序
 * ==================================================
 *
 * 【用途】
 * 通过挂载到内核 tracepoint 来测量系统调用延迟。
 * 系统调用延迟 = sys_exit 时间 - sys_enter 时间。
 *
 * 【挂载点】
 * - tracepoint/raw_syscalls/sys_enter:  记录系统调用进入时间
 * - tracepoint/raw_syscalls/sys_exit:   计算延迟并输出事件
 *
 * 【为什么用 raw_syscalls？】
 * raw_syscalls 是"原始"系统调用 tracepoint，在进入/退出系统调用分发前触发，
 * 覆盖所有系统调用类型，比单独挂某一个 syscall 更通用。
 *
 * 【输出】
 * 通过 "events" ring buffer 将 syscall_event 传递给用户态 bpf_loader。
 *
 * 【编译方式】
 * clang -target bpf -g -O2 -Wall -c syscall_latency.bpf.c -o syscall_latency.bpf.o
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

#define TASK_COMM_LEN 16

/*
 * syscall_event —— 系统调用延迟事件结构体
 * ========================================
 * 每次系统调用退出时填充并提交到 ring buffer。
 */
struct syscall_event {
	__u32 pid;                   /* 线程 ID (TID) */
	__u32 tgid;                  /* 线程组 ID (即进程 PID) */
	__u64 id;                    /* 系统调用号 */
	__u64 delta_ns;              /* 系统调用耗时（纳秒） */
	char  comm[TASK_COMM_LEN];   /* 进程名称 */
};

/* ---- BPF Maps ---- */

/*
 * events —— Ring Buffer Map
 * =========================
 * 主要数据通道，BPF 写入 → 用户态 bpf_loader 读取。
 * 16MB 环形缓冲区。
 */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

/*
 * stats —— 统计 Map
 * =================
 * key=0: 累计丢失事件数
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

/*
 * enter_ts —— 系统调用进入时间戳 Map (Hash 类型)
 * ================================================
 * key = tid (bpf_get_current_pid_tgid() 的低 32 位)
 * value = 系统调用进入时的纳秒时间戳
 *
 * sys_enter: 写入 tid → timestamp
 * sys_exit:  读取并删除 tid → timestamp，计算 delta_ns
 *
 * 使用 tid 而非 pid 作为 key，因为同一个进程的不同线程可能并发执行系统调用。
 * max_entries = 32768（比调度延迟更多，因为系统调用更频繁）。
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32768);
	__type(key, __u64);    /* 线程 ID (TID) */
	__type(value, __u64);  /* 进入时间戳（纳秒） */
} enter_ts SEC(".maps");

/*
 * bump_lost —— 递增丢失事件计数器
 */
static __always_inline void bump_lost(void)
{
	__u32 key = 0;
	__u64 *lost = bpf_map_lookup_elem(&stats, &key);

	if (lost)
		__sync_fetch_and_add(lost, 1);
}

/*
 * sys_enter —— 系统调用进入 tracepoint 处理函数
 * ==============================================
 * 挂载点: tracepoint/raw_syscalls/sys_enter
 *
 * 每次进程进入系统调用时触发。
 * 记录当前线程 ID 和纳秒时间戳到 enter_ts map。
 *
 * bpf_get_current_pid_tgid() 的低 32 位是 TID，高 32 位是 TGID(PID)。
 */
SEC("tracepoint/raw_syscalls/sys_enter")
int sys_enter(struct trace_event_raw_sys_enter *ctx)
{
	__u64 tid = bpf_get_current_pid_tgid();   /* 低32位=TID, 高32位=TGID */
	__u64 now = bpf_ktime_get_ns();           /* 当前纳秒时间戳 */

	(void)ctx;  /* sys_enter 的 ctx 中包含系统调用号和参数，此处暂不使用 */

	/* 记录"哪个线程在什么时候进入了系统调用" */
	bpf_map_update_elem(&enter_ts, &tid, &now, BPF_ANY);
	return 0;
}

/*
 * sys_exit —— 系统调用退出 tracepoint 处理函数
 * =============================================
 * 挂载点: tracepoint/raw_syscalls/sys_exit
 *
 * 每次进程退出系统调用时触发。
 *
 * 【处理流程】
 * 1. 获取当前线程 ID
 * 2. 在 enter_ts map 中查找该线程的进入时间戳
 * 3. 如果没有记录（可能是漏掉了），直接返回
 * 4. 从 ring buffer 中 reserve 空间
 * 5. 计算延迟 = 退出时间 - 进入时间
 * 6. 填充事件字段（pid/tgid/系统调用号/延迟/进程名）
 * 7. 提交到 ring buffer 并清理 enter_ts 记录
 */
SEC("tracepoint/raw_syscalls/sys_exit")
int sys_exit(struct trace_event_raw_sys_exit *ctx)
{
	__u64 tid = bpf_get_current_pid_tgid();
	__u64 *start = bpf_map_lookup_elem(&enter_ts, &tid);
	struct syscall_event *e;

	/* 找不到进入记录（可能是 ring buffer 满导致之前丢失） */
	if (!start)
		return 0;

	/* 从 ring buffer 预留空间 */
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		/* ring buffer 满了 */
		bump_lost();
		bpf_map_delete_elem(&enter_ts, &tid);
		return 0;
	}

	/* 填充事件数据
	 * tid 的低 32 位是线程 ID，高 32 位是线程组 ID（即用户态看到的 PID）
	 * ctx->id 是系统调用号（如 open=2, read=0, write=1 等）
	 */
	e->pid      = (__u32)tid;                                  /* 线程 ID */
	e->tgid     = tid >> 32;                                   /* 线程组 ID (PID) */
	e->id       = ctx->id;                                     /* 系统调用号 */
	e->delta_ns = bpf_ktime_get_ns() - *start;                 /* 系统调用耗时 */

	/* 获取当前进程名（最多 16 字节） */
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	/* 清理记录并提交事件 */
	bpf_map_delete_elem(&enter_ts, &tid);
	bpf_ringbuf_submit(e, 0);
	return 0;
}
