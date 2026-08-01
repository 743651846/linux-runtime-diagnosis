// SPDX-License-Identifier: GPL-2.0
/*
 * kdiag_event.c —— 事件封装与 Netlink 多播发送
 * =============================================
 *
 * 【本文件职责】
 * 1. 维护两个原子计数器（event_count、drop_count）
 * 2. 实现 kdiag_event_emit()：将事件打包成 Netlink 消息并多播
 * 3. 实现 kdiag_stats_snapshot()：读取计数器快照
 *
 * 【多播 vs 单播】
 * - kdiag_event_emit() 使用 genlmsg_multicast()：一条消息，所有订阅者都收到
 * - kdiag_cmd_stat_get() 使用 genlmsg_reply()：只回复给发请求的那个人
 *
 * 【原子操作】
 * event_count 和 drop_count 使用 atomic64_t 而非普通变量，
 * 因为可能有多个 CPU 同时调用（BPF 事件可能从不同核心涌入）。
 */

#include <linux/atomic.h>
#include <linux/errno.h>
#include <linux/module.h>
#include <net/genetlink.h>
#include "kdiag.h"

/* ---- 外部引用 ---- */
/*
 * 引用 kdiag_netlink.c 中定义的协议族结构体。
 * genlmsg_multicast 需要知道是哪个 family 下的多播组。
 */
extern struct genl_family kdiag_genl_family;

/* ---- 原子计数器 ---- */
/*
 * event_count: 成功通过多播发出的事件总数
 * drop_count:  多播发送失败（-ESRCH 表示无监听者，-ENOBUFS 表示缓冲区满）的次数
 *
 * atomic64_t 保证多核并发场景下的计数正确性。
 */
static atomic64_t event_count = ATOMIC64_INIT(0);
static atomic64_t drop_count  = ATOMIC64_INIT(0);

/* ---- 公开函数 ---- */

/*
 * kdiag_stats_snapshot —— 读取计数器当前值的原子快照
 * @events: 输出参数，接收 event_count 当前值（可为 NULL 表示不关心）
 * @drops:  输出参数，接收 drop_count 当前值（可为 NULL 表示不关心）
 *
 * 使用 atomic64_read() 保证一次读取就是完整的 64 位值（不会读到"半个"更新）。
 */
void kdiag_stats_snapshot(u64 *events, u64 *drops)
{
	if (events)
		*events = atomic64_read(&event_count);
	if (drops)
		*drops = atomic64_read(&drop_count);
}

/*
 * kdiag_event_emit —— 将一条事件通过 Netlink 多播发送
 * @event: 指向已填充好的事件结构体（不能为 NULL）
 * 返回值: 0=成功, <0=错误码
 *
 * 【处理流程】
 * 1. 校验参数（event 不能为 NULL）
 * 2. 用 genlmsg_new() 创建一条新的 Netlink 消息
 * 3. 用 genlmsg_put() 写入外层+内层信封头
 * 4. 用 nla_put_xxx() 逐一填入事件属性
 * 5. 用 genlmsg_end() 封好信封
 * 6. 递增 event_count
 * 7. 调用 genlmsg_multicast() 多播给 "events" 组的所有订阅者
 * 8. 如果发送失败，递增 drop_count
 *
 * 【关于 ESRCH 错误】
 * 当没有任何进程加入 "events" 多播组时，genlmsg_multicast 返回 -ESRCH。
 * 这不是真正的错误——只是没有订阅者。所以这里把 ESRCH 当作成功处理。
 * 但其他错误（如 ENOBUFS）仍会向上报告。
 */
int kdiag_event_emit(const struct kdiag_event *event)
{
	struct sk_buff *skb;
	void *hdr;
	int ret;

	/* ① 参数校验 */
	if (!event)
		return -EINVAL;

	/* ② 创建一条新的 Netlink 消息（内核网络缓冲区） */
	skb = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (!skb)
		return -ENOMEM;  /* 内核内存不足 */

	/* ③ 写入 Netlink 消息头（外层+内层信封）
	 *    参数说明：
	 *    - skb:            网络缓冲区
	 *    - 0, 0:           portid 和 seq（内核发送用 0）
	 *    - kdiag_genl_family: 所属协议族
	 *    - KDIAG_CMD_EVENT_EMIT: 命令号（表明这是一条多播事件推送）
	 */
	hdr = genlmsg_put(skb, 0, 0, &kdiag_genl_family, 0,
	                  KDIAG_CMD_EVENT_EMIT);
	if (!hdr) {
		nlmsg_free(skb);
		return -EMSGSIZE;  /* 消息空间不足 */
	}

	/* ④ 逐一填入事件属性（类型安全的序列化）
	 *    如果任何一个 nla_put 失败，说明消息空间不足，回滚并释放。
	 */
	if (nla_put_u32(skb, KDIAG_ATTR_PID, event->pid) ||
	    nla_put_u32(skb, KDIAG_ATTR_KIND, event->kind) ||
	    nla_put_u64_64bit(skb, KDIAG_ATTR_VALUE_NS, event->value_ns,
	                      KDIAG_ATTR_UNSPEC) ||
	    nla_put_string(skb, KDIAG_ATTR_COMM, event->comm) ||
	    nla_put_string(skb, KDIAG_ATTR_MESSAGE, event->message) ||
	    nla_put_u64_64bit(skb, KDIAG_ATTR_LOST, event->lost,
	                      KDIAG_ATTR_UNSPEC)) {
		genlmsg_cancel(skb, hdr);  /* 回滚：丢弃已写入的数据 */
		nlmsg_free(skb);           /* 释放网络缓冲区 */
		return -EMSGSIZE;
	}

	/* ⑤ 封好信封（更新 nlmsg_len 等长度字段） */
	genlmsg_end(skb, hdr);

	/* ⑥ 原子递增事件计数 */
	atomic64_inc(&event_count);

	/* ⑦ 多播发送给 "events" 组的所有订阅者
	 *    genlmsg_multicast 参数：
	 *    - &kdiag_genl_family: 协议族
	 *    - skb:               要发送的消息
	 *    - 0:                 多播组索引（0 = 第一个组，即 "events"）
	 *    - 0:                 flags
	 *    - GFP_KERNEL:        内存分配标志
	 */
	ret = genlmsg_multicast(&kdiag_genl_family, skb, 0, 0, GFP_KERNEL);
	if (ret) {
		/* ⑧ 发送失败时递增丢弃计数 */
		atomic64_inc(&drop_count);

		/* -ESRCH 不是真正的错误：只是暂时没有订阅者，当作成功 */
		return ret == -ESRCH ? 0 : ret;
	}

	return 0;
}
