/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KDIAG_H
#define KDIAG_H

/*
 * kdiag 内核模块主头文件
 * ======================
 * 定义内核模块与用户态程序之间共享的常量、枚举和数据结构。
 * 用户态通过 kdiag_uapi.h 获取相同的定义（保持内核/用户态协议一致）。
 *
 * 架构设计思路：
 *   bpf_loader -> KDIAG_CMD_EVENT_REPORT -> kdiag.ko  (事件采集)
 *   kdiag.ko   -> KDIAG_CMD_EVENT_EMIT   -> kdiagd    (多播转发)
 *
 * 规则匹配逻辑完全放在用户态 kdiagd 中，内核模块只做：
 *   校验 → 提取 → 转发（不判断规则、不匹配阈值）
 */

#include <linux/types.h>

/* ---- Netlink 协议族基本信息 ---- */
#define KDIAG_GENL_NAME    "kdiag"   /* 通用 Netlink 协议族名称，用户态按此名查找 */
#define KDIAG_GENL_VERSION 1         /* 协议版本号 */
#define KDIAG_MCGRP_EVENTS "events"  /* 多播组名称，kdiagd 订阅此组接收事件 */

/* ---- 字符串字段最大长度 ---- */
#define KDIAG_COMM_LEN 16  /* 进程名最大长度 (TASK_COMM_LEN) */
#define KDIAG_MSG_LEN  96  /* 附带消息最大长度 */

/*
 * kdiag 命令号枚举
 * ================
 * 每条 Netlink 消息在 genlmsghdr.cmd 中携带一个命令号，
 * 内核根据命令号查找对应的 genl_ops 回调函数。
 */
enum kdiag_cmd {
	KDIAG_CMD_UNSPEC,         /* 0: 未指定（占位，Netlink 协议要求） */
	KDIAG_CMD_EVENT_REPORT,   /* 1: 用户态 -> 内核：上报一条采集事件 */
	KDIAG_CMD_STAT_GET,       /* 2: 用户态 -> 内核：查询桥接计数器 */
	KDIAG_CMD_EVENT_EMIT,     /* 3: 内核 -> 用户态：多播推送一条事件 */
	__KDIAG_CMD_MAX,          /* 内部使用：命令总数标记 */
};
#define KDIAG_CMD_MAX (__KDIAG_CMD_MAX - 1)

/*
 * kdiag 属性号枚举
 * ================
 * 每条命令可以携带多个属性（nlattr），属性号用于标识"这是哪个字段"。
 * 用户态用 addattr 拼装属性，内核用 nla_policy 校验格式。
 *
 * 属性分为两类：
 *   a) 用户发给内核的：PID, KIND, VALUE_NS, COMM, MESSAGE, LOST
 *   b) 内核回复给用户的：EVENT_COUNT, DROP_COUNT（不在 policy 中校验）
 */
enum kdiag_attr {
	KDIAG_ATTR_UNSPEC,        /* 0: 未指定（占位） */
	KDIAG_ATTR_PID,           /* u32: 触发事件的进程 PID */
	KDIAG_ATTR_KIND,          /* u32: 事件类型，取值为 kdiag_kind 枚举 */
	KDIAG_ATTR_VALUE_NS,      /* u64: 延迟值，单位纳秒 */
	KDIAG_ATTR_COMM,          /* 字符串: 进程名（最长 16 字节） */
	KDIAG_ATTR_MESSAGE,       /* 字符串: 可选的描述信息（最长 96 字节） */
	KDIAG_ATTR_LOST,          /* u64: BPF 环形缓冲区累计丢失事件数 */
	KDIAG_ATTR_EVENT_COUNT,   /* u64: kdiag.ko 已接收/发送的事件总数 */
	KDIAG_ATTR_DROP_COUNT,    /* u64: 多播发送失败/无监听者的次数 */
	__KDIAG_ATTR_MAX,         /* 内部使用：属性总数标记 */
};
#define KDIAG_ATTR_MAX (__KDIAG_ATTR_MAX - 1)

/*
 * 事件类型枚举
 * ============
 * 目前支持两种延迟采集类型：
 */
enum kdiag_kind {
	KDIAG_KIND_SYSCALL = 1,  /* 系统调用延迟 */
	KDIAG_KIND_SCHED   = 2,  /* 调度延迟 */
};

/*
 * 内核侧事件结构体
 * ================
 * 在命令处理函数中用于暂存从 Netlink 消息中提取的各字段，
 * 然后传递给 kdiag_event_emit() 进行多播。
 */
struct kdiag_event {
	u32    pid;                     /* 进程 PID */
	u32    kind;                    /* 事件类型 (KDIAG_KIND_SYSCALL 或 KDIAG_KIND_SCHED) */
	u64    value_ns;                /* 延迟值（纳秒） */
	u64    lost;                    /* BPF 端累计丢失事件数 */
	char   comm[KDIAG_COMM_LEN];   /* 进程名 */
	char   message[KDIAG_MSG_LEN]; /* 附加描述信息 */
};

/* ---- 函数声明 ---- */

/*
 * kdiag_event_emit —— 将事件通过 Netlink 多播发送给所有订阅者
 * @event: 指向已填充好的事件结构体（不能为 NULL）
 * 返回值: 0=成功, <0=错误码(-EINVAL/-ENOMEM/-EMSGSIZE)
 */
int kdiag_event_emit(const struct kdiag_event *event);

/*
 * kdiag_stats_snapshot —— 读取当前原子计数器的快照
 * @event_count: 输出参数，接收已发送事件总数（可为 NULL）
 * @drop_count:  输出参数，接收多播丢弃总数（可为 NULL）
 */
void kdiag_stats_snapshot(u64 *event_count, u64 *drop_count);

/*
 * kdiag_netlink_init —— 向内核注册 "kdiag" Netlink 协议族
 * 由模块加载时调用（kdiag_init 中调用）。
 * 返回值: 0=成功, <0=注册失败
 */
int kdiag_netlink_init(void);

/*
 * kdiag_netlink_exit —— 从内核注销 "kdiag" Netlink 协议族
 * 由模块卸载时调用（kdiag_exit 中调用）。
 */
void kdiag_netlink_exit(void);

#endif
