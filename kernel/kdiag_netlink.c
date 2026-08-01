// SPDX-License-Identifier: GPL-2.0
/*
 * kdiag_netlink.c —— Netlink 协议族注册与命令处理
 * ===============================================
 *
 * 【本文件职责】
 * 1. 定义 "kdiag" 协议族及其注册/注销
 * 2. 定义属性校验策略 (nla_policy)
 * 3. 实现两个命令处理函数：
 *    - kdiag_cmd_event_report(): 接收用户态事件 → 校验 → 多播转发
 *    - kdiag_cmd_stat_get():     查询桥接计数器 → 单播回复
 *
 * 【工作原理】
 * 内核不为 Netlink 消息做"监听"，而是做"回调注册"：
 *   用户态 sendto() 发送消息
 *     → 内核 Netlink 子系统读取 nlmsg_type（family_id）
 *     → 查找对应 genl_family（kdiag_genl_family）
 *     → 遍历 ops 表（kdiag_ops[]），匹配 cmd
 *     → 用 policy（kdiag_policy）自动校验属性格式
 *     → 调用 .doit 回调函数
 *
 * 类比：公司总机系统 —— 你拨总机号 (NETLINK_GENERIC)，
 * 说找 "kdiag" (family name)，总机查表找到分机注册表，
 * 根据你拨的命令号 (cmd) 转到对应处理人 (.doit 函数)。
 */

#include <linux/errno.h>
#include <linux/module.h>
#include <net/genetlink.h>
#include "kdiag.h"

/* ---- 全局变量：协议族结构体 ---- */
/*
 * kdiag_genl_family 是模块的"身份证"。
 * 声明于此（定义在文件末尾），在 kdiag_netlink_init() 中注册到内核。
 *
 * kdiag_event.c 和 kdiag_agent.c 通过 extern 引用它。
 */
struct genl_family kdiag_genl_family;

/* ---- 属性校验策略 ---- */
/*
 * kdiag_policy —— netlink 属性校验规则表
 * =======================================
 * 内核 Netlink 子系统在调用 .doit 回调之前，会用这张表自动校验
 * 用户态发来的属性格式。类型不对的直接拒绝（省去每个 handler 自己写校验）。
 *
 * 注意：KDIAG_ATTR_EVENT_COUNT 和 KDIAG_ATTR_DROP_COUNT 不在此表中，
 * 因为它们只出现在内核→用户态的回复中，不会由用户发来。
 */
static const struct nla_policy kdiag_policy[KDIAG_ATTR_MAX + 1] = {
	[KDIAG_ATTR_PID]      = { .type = NLA_U32 },                          /* PID：32 位无符号整数 */
	[KDIAG_ATTR_KIND]     = { .type = NLA_U32 },                          /* 事件类型：32 位无符号整数 */
	[KDIAG_ATTR_VALUE_NS] = { .type = NLA_U64 },                          /* 延迟值：64 位无符号整数 */
	[KDIAG_ATTR_COMM]     = { .type = NLA_NUL_STRING, .len = KDIAG_COMM_LEN }, /* 进程名：定长字符串 */
	[KDIAG_ATTR_MESSAGE]  = { .type = NLA_NUL_STRING, .len = KDIAG_MSG_LEN },  /* 描述信息：定长字符串 */
	[KDIAG_ATTR_LOST]     = { .type = NLA_U64 },                          /* 丢失计数：64 位无符号整数 */
};

/* ---- 多播组定义 ---- */
/*
 * kdiag_mcgrps —— 本协议族提供的多播组列表
 * =========================================
 * 目前只有一个 "events" 组。用户态通过：
 * 1. 查询 family 信息拿到多播组 ID
 * 2. setsockopt(NETLINK_ADD_MEMBERSHIP) 加入该组
 * 3. 之后 recv() 就能收到该组的广播消息
 */
static struct genl_multicast_group kdiag_mcgrps[] = {
	{ .name = KDIAG_MCGRP_EVENTS },  /* "events" 多播组 */
};

/* ---- 辅助函数 ---- */

/*
 * kdiag_kind_valid —— 校验事件类型是否合法
 * @kind: 用户态传入的事件类型值
 * 返回值: true=合法, false=非法
 *
 * 目前只接受 syscall(1) 和 sched(2) 两种类型。
 */
static bool kdiag_kind_valid(u32 kind)
{
	return kind == KDIAG_KIND_SYSCALL || kind == KDIAG_KIND_SCHED;
}

/* ---- 命令处理函数 ---- */

/*
 * kdiag_cmd_event_report —— 处理 KDIAG_CMD_EVENT_REPORT 命令
 * @skb:  内核网络缓冲区，包含用户态发来的原始消息
 * @info: 内核 Netlink 框架解析后的结构化信息（属性列表等）
 * 返回值: 0=成功, <0=错误码
 *
 * 【处理流程】
 * 1. 校验必填属性 (KIND, VALUE_NS) 是否存在
 * 2. 校验 kind 值是否合法
 * 3. 提取各个属性（必填的直接读，可选用 if 判断是否存在）
 * 4. 调用 kdiag_event_emit() 多播给所有订阅者
 *
 * 【设计要点】
 * 本函数只做校验和提取——不判断规则、不匹配阈值。
 * 那些逻辑全部在用户态 kdiagd 中完成。这是简化架构的核心设计。
 */
static int kdiag_cmd_event_report(struct sk_buff *skb, struct genl_info *info)
{
	struct kdiag_event event = {};

	/* ① 校验必填属性：KIND 和 VALUE_NS 缺一不可 */
	if (!info->attrs[KDIAG_ATTR_KIND] ||
	    !info->attrs[KDIAG_ATTR_VALUE_NS])
		return -EINVAL;

	/* ② 提取并校验事件类型 */
	event.kind = nla_get_u32(info->attrs[KDIAG_ATTR_KIND]);
	if (!kdiag_kind_valid(event.kind))
		return -EINVAL;

	/* ③ 提取各属性 */
	event.value_ns = nla_get_u64(info->attrs[KDIAG_ATTR_VALUE_NS]);

	/* 可选属性：如果用户态没传，保持 0 即可 */
	if (info->attrs[KDIAG_ATTR_PID])
		event.pid = nla_get_u32(info->attrs[KDIAG_ATTR_PID]);
	if (info->attrs[KDIAG_ATTR_LOST])
		event.lost = nla_get_u64(info->attrs[KDIAG_ATTR_LOST]);

	/* 字符串属性：提供默认值 */
	if (info->attrs[KDIAG_ATTR_COMM])
		strscpy(event.comm, nla_data(info->attrs[KDIAG_ATTR_COMM]),
		        sizeof(event.comm));
	else
		strscpy(event.comm, "unknown", sizeof(event.comm));

	if (info->attrs[KDIAG_ATTR_MESSAGE])
		strscpy(event.message, nla_data(info->attrs[KDIAG_ATTR_MESSAGE]),
		        sizeof(event.message));
	else
		scnprintf(event.message, sizeof(event.message),
		          "pid=%u kind=%u value_ns=%llu", event.pid, event.kind,
		          (unsigned long long)event.value_ns);

	/* ④ 多播发出 */
	return kdiag_event_emit(&event);
}

/*
 * kdiag_cmd_stat_get —— 处理 KDIAG_CMD_STAT_GET 命令
 * @skb:  内核网络缓冲区
 * @info: 内核 Netlink 框架解析后的结构化信息
 * 返回值: 0=成功, <0=错误码
 *
 * 【处理流程】
 * 1. 读取原子计数器快照 (event_count, drop_count)
 * 2. 用 genlmsg_new() 创建一条新的 Netlink 回复消息
 * 3. 填入 EVENT_COUNT、DROP_COUNT、MESSAGE 三个属性
 * 4. 调用 genlmsg_reply() 单播回复给调用者
 *
 * 【区别于 EVENT_REPORT】
 * STAT_GET 用 genlmsg_reply()（单播：谁问回复谁），
 * 而 EVENT_REPORT 最终走 genlmsg_multicast()（多播：所有订阅者都收到）。
 */
static int kdiag_cmd_stat_get(struct sk_buff *skb, struct genl_info *info)
{
	struct sk_buff *reply;
	void *hdr;
	u64 events = 0, drops = 0;

	/* ① 读取原子计数器快照 */
	kdiag_stats_snapshot(&events, &drops);

	/* ② 创建一条新的 Netlink 回复消息 */
	reply = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (!reply)
		return -ENOMEM;  /* 内存不足 */

	/* ③ 写入回复消息的头部（自动关联到原始请求） */
	hdr = genlmsg_put_reply(reply, info, &kdiag_genl_family, 0,
	                        KDIAG_CMD_STAT_GET);
	if (!hdr) {
		nlmsg_free(reply);
		return -EMSGSIZE;  /* 消息空间不足 */
	}

	/* ④ 填入属性：事件计数、丢弃计数、存活消息 */
	if (nla_put_u64_64bit(reply, KDIAG_ATTR_EVENT_COUNT, events,
	                      KDIAG_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(reply, KDIAG_ATTR_DROP_COUNT, drops,
	                      KDIAG_ATTR_UNSPEC) ||
	    nla_put_string(reply, KDIAG_ATTR_MESSAGE, "kdiag bridge alive")) {
		/* 某个属性填充失败（消息空间不够），回滚并释放 */
		genlmsg_cancel(reply, hdr);
		nlmsg_free(reply);
		return -EMSGSIZE;
	}

	/* ⑤ 封好消息，单播回复 */
	genlmsg_end(reply, hdr);
	return genlmsg_reply(reply, info);
}

/* ---- 命令操作表 ---- */
/*
 * kdiag_ops —— "命令号 → 回调函数"映射表
 * ========================================
 * 内核收到一条 Netlink 消息后，遍历此表，找到匹配的 .cmd，
 * 用 .policy 校验属性，然后调用 .doit 函数。
 *
 * flags = GENL_ADMIN_PERM 表示该命令需要 root 权限。
 * STAT_GET 没有设置此标志 —— 普通用户也能查询计数器。
 */
static const struct genl_ops kdiag_ops[] = {
	{
		.cmd    = KDIAG_CMD_EVENT_REPORT,    /* 命令号 = 1 */
		.flags  = GENL_ADMIN_PERM,            /* 需要 root 权限 */
		.policy = kdiag_policy,               /* 属性校验规则（自动校验） */
		.doit   = kdiag_cmd_event_report,     /* → 回调函数：接收事件并多播 */
	},
	{
		.cmd    = KDIAG_CMD_STAT_GET,          /* 命令号 = 2 */
		.policy = kdiag_policy,               /* 同样的属性校验规则 */
		.doit   = kdiag_cmd_stat_get,         /* → 回调函数：查询计数器并单播回复 */
		/* 注意：没有 .flags → 不需要 root 权限 */
	},
};

/* ---- 协议族注册结构体 ---- */
/*
 * kdiag_genl_family —— "kdiag" 协议族的注册信息
 * ==============================================
 * .name:     协议族名称，用户态 resolve_family_id("kdiag") 查的就是这个
 * .ops:      指向命令处理表
 * .mcgrps:   指向多播组表
 * .maxattr:  最大属性号（便于内核分配数组）
 * .module:   所属模块（THIS_MODULE），用于模块引用计数
 *
 * 这张"分机注册表"在 kdiag_netlink_init() 中提交给内核。
 */
struct genl_family kdiag_genl_family = {
	.name      = KDIAG_GENL_NAME,          /* "kdiag" —— 协议族名 */
	.version   = KDIAG_GENL_VERSION,       /* 协议版本号 */
	.maxattr   = KDIAG_ATTR_MAX,           /* 最大属性号 */
	.module    = THIS_MODULE,              /* 所属模块 */
	.ops       = kdiag_ops,                /* 命令处理表指针 */
	.n_ops     = ARRAY_SIZE(kdiag_ops),    /* 命令数量 */
	.mcgrps    = kdiag_mcgrps,             /* 多播组表指针 */
	.n_mcgrps  = ARRAY_SIZE(kdiag_mcgrps), /* 多播组数量 */
};

/* ---- 公开接口函数 ---- */

/*
 * kdiag_netlink_init —— 注册 "kdiag" 协议族到内核 Netlink 子系统
 * ================================================================
 * 由 kdiag_agent.c 的 kdiag_init() 在模块加载时调用。
 *
 * 调用 genl_register_family() 后，内核 Netlink 子系统就知道：
 * 任何发往 "kdiag" 的通用 Netlink 消息，都由 kdiag_genl_family
 * 中注册的回调函数处理。
 *
 * 返回值: 0=注册成功, <0=注册失败（如名称冲突）
 */
int kdiag_netlink_init(void)
{
	return genl_register_family(&kdiag_genl_family);
}

/*
 * kdiag_netlink_exit —— 从内核 Netlink 子系统注销 "kdiag" 协议族
 * =================================================================
 * 由 kdiag_agent.c 的 kdiag_exit() 在模块卸载时调用。
 *
 * 调用后，新的消息不再被路由到本模块，但已注册的资源会安全释放。
 */
void kdiag_netlink_exit(void)
{
	genl_unregister_family(&kdiag_genl_family);
}
