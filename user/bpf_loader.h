/* SPDX-License-Identifier: MIT */
#ifndef BPF_LOADER_H
#define BPF_LOADER_H
/*
 * bpf_loader.h —— BPF 事件采集器头文件
 * ====================================
 *
 * 【用途】
 * 定义 BPF 程序中采集到的原始事件结构体。
 * 这些结构体与 bpf/sched_latency.bpf.c 和 bpf/syscall_latency.bpf.c 中的定义保持一致。
 *
 * 【与 kdiag_user_event 的区别】
 * - bpf_loader.h 的 sched_event/syscall_event: BPF 端采集的"原始数据"
 * - netlink_client.h 的 kdiag_user_event: 发送给 kdiag.ko 的"上报格式"
 * - bpf_loader.c 的 report_sched/report_syscall: 负责将前者转换为后者
 */

#include <stdint.h>

#define TASK_COMM_LEN 16  /* 进程名最大长度（与内核 TASK_COMM_LEN 一致） */

/*
 * sched_event —— BPF 调度延迟事件（来自 sched_latency.bpf.c 的 ringbuf）
 * ==========================================================================
 * 当进程被唤醒到实际开始执行的延迟被记录在这个结构体中。
 */
struct sched_event {
	uint32_t pid;                   /* 被调度的进程 PID */
	uint32_t prev_pid;              /* 被切换掉的前一个进程 PID */
	uint64_t ts_ns;                 /* 调度发生的时间戳（纳秒） */
	uint64_t delta_ns;              /* 调度延迟：实际运行时间 - 被唤醒时间 */
	char     comm[TASK_COMM_LEN];   /* 被调度进程的名称 */
	char     prev_comm[TASK_COMM_LEN]; /* 前一个进程的名称 */
};

/*
 * syscall_event —— BPF 系统调用延迟事件（来自 syscall_latency.bpf.c 的 ringbuf）
 * ================================================================================
 * 记录一次系统调用从进入到退出的耗时。
 */
struct syscall_event {
	uint32_t pid;                   /* 线程 ID (TID) */
	uint32_t tgid;                  /* 线程组 ID (PID/进程ID) */
	uint64_t id;                    /* 系统调用号 */
	uint64_t delta_ns;              /* 系统调用耗时（纳秒） */
	char     comm[TASK_COMM_LEN];   /* 进程名称 */
};

#endif
