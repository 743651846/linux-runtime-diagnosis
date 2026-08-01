// SPDX-License-Identifier: GPL-2.0
/*
 * kdiag_agent.c —— 内核模块入口与出口
 * ====================================
 *
 * 【本文件职责】
 * 这是 kdiag.ko 内核模块的"大门"：
 * 1. kdiag_init():  模块加载时调用，注册 Netlink 协议族，可选自检
 * 2. kdiag_exit():  模块卸载时调用，注销 Netlink 协议族
 *
 * 【insmod/modprobe 与 rmmod 的关系】
 *   insmod kdiag.ko  → 内核调用 kdiag_init()
 *   rmmod kdiag      → 内核调用 kdiag_exit()
 *
 * 【模块参数】
 *   selftest_emit=1  → 加载后立即发送一条测试事件，验证通断
 *   用法: sudo insmod kdiag.ko selftest_emit=1
 */

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include "kdiag.h"

/* ---- 模块参数 ---- */
/*
 * selftest_emit —— 模块加载参数
 * 设为非零时，模块加载后会立即构造并发送一条测试事件。
 * 用于验证 bpf_loader → kdiag.ko → kdiagd 整个链路是否通畅。
 *
 * 权限 0644 = 属主可读写，其他用户只读（可在 /sys/module/kdiag/parameters/ 查看）
 */
static int selftest_emit;
module_param(selftest_emit, int, 0644);
MODULE_PARM_DESC(selftest_emit, "加载模块后发送一条示例事件 (emit one sample event after module load)");

/* ---- 模块初始化函数 ---- */
/*
 * kdiag_init —— 模块加载入口
 * ===========================
 * 由内核在 insmod/modprobe 时自动调用（通过 module_init 宏注册）。
 *
 * 【执行流程】
 * 1. 打印加载日志
 * 2. 调用 kdiag_netlink_init() 向内核 Netlink 子系统注册 "kdiag" 协议族
 * 3. 如果 selftest_emit 参数非零，构造一条 sched 类型的测试事件并发送
 * 4. 打印加载完成日志
 *
 * 返回值: 0=加载成功, <0=加载失败（模块不会被加载）
 *
 * __init 宏: 表示此函数只在初始化阶段使用，之后内核可回收其内存。
 */
static int __init kdiag_init(void)
{
	int ret;

	pr_info("kdiag: loading event bridge\n");

	/* ① 注册 Netlink 协议族 —— 这是模块的核心动作 */
	ret = kdiag_netlink_init();
	if (ret)
		return ret;  /* 注册失败，模块加载失败 */

	/* ② 可选自检：发送一条测试事件 */
	if (selftest_emit) {
		/*
		 * 构造一条 sched 类型的测试事件。
		 * current 是内核宏，总是指向当前正在执行的进程的 task_struct。
		 */
		struct kdiag_event event = {
			.pid      = current->pid,         /* 当前进程 PID */
			.kind     = KDIAG_KIND_SCHED,     /* 事件类型：调度 */
			.value_ns = 123456789ULL,          /* 一个固定的测试值 */
			.lost     = 0,                    /* 无丢失 */
		};

		strscpy(event.comm, current->comm, sizeof(event.comm));
		strscpy(event.message, "kdiag selftest event", sizeof(event.message));
		kdiag_event_emit(&event);
	}

	pr_info("kdiag: loaded\n");
	return 0;
}

/* ---- 模块卸载函数 ---- */
/*
 * kdiag_exit —— 模块卸载入口
 * ===========================
 * 由内核在 rmmod 时自动调用（通过 module_exit 宏注册）。
 *
 * 【执行流程】
 * 1. 调用 kdiag_netlink_exit() 从内核注销 "kdiag" 协议族
 * 2. 打印卸载日志
 *
 * __exit 宏: 表示此函数只在卸载时使用（若模块编译进内核则会被丢弃）。
 */
static void __exit kdiag_exit(void)
{
	kdiag_netlink_exit();
	pr_info("kdiag: unloaded\n");
}

/* ---- 注册入口/出口到内核 ---- */
/*
 * module_init / module_exit —— 告诉内核"加载/卸载时调哪个函数"
 *
 * 每个内核模块必须指定这两个宏。
 * 内核会把函数指针记录在模块的元数据中，
 * insmod 时调 module_init 指定的函数，rmmod 时调 module_exit 指定的函数。
 */
module_init(kdiag_init);
module_exit(kdiag_exit);

/* ---- 模块元信息 ---- */
MODULE_LICENSE("GPL");                                        /* 许可证：GPL（使用内核 API 必须） */
MODULE_AUTHOR("linux-runtime-diagnosis");                     /* 作者 */
MODULE_DESCRIPTION("Small Generic Netlink bridge for kdiag events"); /* 模块描述 */
