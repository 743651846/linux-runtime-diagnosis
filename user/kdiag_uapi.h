/* SPDX-License-Identifier: MIT */
#ifndef KDIAG_UAPI_H
#define KDIAG_UAPI_H
/*
 * kdiag_uapi.h —— 用户态 API 头文件
 * =================================
 *
 * 【用途】
 * 定义用户态程序与内核 kdiag.ko 之间通信所需的常量、枚举。
 * 此文件与 kernel/kdiag.h 保持同步，确保用户态和内核态使用相同的协议定义。
 *
 * 【为什么不直接用 kernel/kdiag.h？】
 * 内核头文件包含 Linux 内核特有的类型和宏（如 u32），不能直接在用户态编译。
 * 因此用户态用标准 C 类型（如 uint32_t）重写了相同的结构。
 */

/* ---- Netlink 协议族基本信息（与内核保持一致） ---- */
#define KDIAG_GENL_NAME    "kdiag"   /* 协议族名称，用于 resolve_family_id() */
#define KDIAG_GENL_VERSION 1         /* 协议版本号 */
#define KDIAG_MCGRP_EVENTS "events"  /* 多播组名称，用于加入多播组 */

/* ---- 字符串字段最大长度 ---- */
#define KDIAG_COMM_LEN 16  /* 进程名最大长度 */
#define KDIAG_MSG_LEN  96  /* 附加消息最大长度 */

/*
 * kdiag 命令号枚举（与内核 kdiag.h 保持同步）
 * =============================================
 */
enum kdiag_cmd {
	KDIAG_CMD_UNSPEC,         /* 0: 未指定 */
	KDIAG_CMD_EVENT_REPORT,   /* 1: 用户态→内核：上报采集事件 */
	KDIAG_CMD_STAT_GET,       /* 2: 用户态→内核：查询计数器 */
	KDIAG_CMD_EVENT_EMIT,     /* 3: 内核→用户态：多播推送事件 */
	__KDIAG_CMD_MAX,
};
#define KDIAG_CMD_MAX (__KDIAG_CMD_MAX - 1)

/*
 * kdiag 属性号枚举（与内核 kdiag.h 保持同步）
 * =============================================
 * 每个属性号对应 Netlink 消息中的一个 nla_type 字段。
 */
enum kdiag_attr {
	KDIAG_ATTR_UNSPEC,        /* 0: 未指定 */
	KDIAG_ATTR_PID,           /* u32: 进程 PID */
	KDIAG_ATTR_KIND,          /* u32: 事件类型 */
	KDIAG_ATTR_VALUE_NS,      /* u64: 延迟值（纳秒） */
	KDIAG_ATTR_COMM,          /* 字符串: 进程名 */
	KDIAG_ATTR_MESSAGE,       /* 字符串: 描述信息 */
	KDIAG_ATTR_LOST,          /* u64: BPF 丢失事件计数 */
	KDIAG_ATTR_EVENT_COUNT,   /* u64: 内核已处理事件总数（只出现在回复中） */
	KDIAG_ATTR_DROP_COUNT,    /* u64: 内核多播丢弃次数（只出现在回复中） */
	__KDIAG_ATTR_MAX,
};
#define KDIAG_ATTR_MAX (__KDIAG_ATTR_MAX - 1)

/*
 * 事件类型枚举（与内核 kdiag.h 保持同步）
 * =======================================
 */
enum kdiag_kind {
	KDIAG_KIND_SYSCALL = 1,  /* 系统调用延迟事件 */
	KDIAG_KIND_SCHED   = 2,  /* 调度延迟事件 */
};

#endif
