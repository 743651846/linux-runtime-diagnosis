// SPDX-License-Identifier: GPL-2.0
/*
 * kdiag_event.c — event packing and Netlink multicast send
 * ========================================================
 *
 * This file is responsible for:
 * 1. Maintaining two atomic counters (event_count, drop_count)
 * 2. kdiag_event_emit(): pack an event into a Netlink message and multicast
 * 3. kdiag_stats_snapshot(): read a snapshot of the counters
 *
 * Multicast vs. unicast:
 * - kdiag_event_emit() uses genlmsg_multicast(): one message, all subscribers receive it
 * - kdiag_cmd_stat_get() uses genlmsg_reply(): only the requester gets the reply
 *
 * Atomic operations:
 * event_count and drop_count use atomic64_t (not plain variables)
 * because multiple CPUs may call concurrently (BPF events can arrive from
 * different cores).
 */

#include <linux/atomic.h>
#include <linux/errno.h>
#include <linux/module.h>
#include <net/genetlink.h>
#include "kdiag.h"

/* ---- External reference ---- */
/*
 * References the family struct defined in kdiag_netlink.c.
 * genlmsg_multicast needs to know which family's multicast group to use.
 */
extern struct genl_family kdiag_genl_family;

/* ---- Atomic counters ---- */
/*
 * event_count: total events successfully sent via multicast
 * drop_count:  multicast send failures (-ESRCH = no listener, -ENOBUFS = buffer full)
 *
 * atomic64_t guarantees correctness under concurrent multi-core access.
 */
static atomic64_t event_count = ATOMIC64_INIT(0);
static atomic64_t drop_count  = ATOMIC64_INIT(0);

/* ---- Public functions ---- */

/*
 * kdiag_stats_snapshot — atomic snapshot of current counter values
 * @events: output, receives current event_count (may be NULL)
 * @drops:  output, receives current drop_count (may be NULL)
 *
 * Uses atomic64_read() to ensure a complete 64-bit value in one read
 * (no torn reads).
 */
void kdiag_stats_snapshot(u64 *events, u64 *drops)
{
	if (events)
		*events = atomic64_read(&event_count);
	if (drops)
		*drops = atomic64_read(&drop_count);
}

/*
 * kdiag_event_emit — multicast an event via Netlink
 * @event: pointer to a filled event struct (must not be NULL)
 * Returns: 0 on success, <0 on error
 *
 * Flow:
 * 1. Validate parameter (event must not be NULL)
 * 2. Create a new Netlink message via genlmsg_new()
 * 3. Write outer+inner envelope headers via genlmsg_put()
 * 4. Fill event attributes one-by-one via nla_put_xxx()
 * 5. Seal the envelope via genlmsg_end()
 * 6. Increment event_count
 * 7. Multicast to all subscribers of the "events" group via genlmsg_multicast()
 * 8. If send fails, increment drop_count
 *
 * About ESRCH:
 * When no process has joined the "events" multicast group, genlmsg_multicast
 * returns -ESRCH.  This is not a real error — there's just no subscriber.
 * So we treat ESRCH as success.  Other errors (e.g. ENOBUFS) are still
 * reported upwards.
 */
int kdiag_event_emit(const struct kdiag_event *event)
{
	struct sk_buff *skb;
	void *hdr;
	int ret;

	/* ① Parameter validation */
	if (!event)
		return -EINVAL;

	/* ② Create a new Netlink message (kernel network buffer) */
	skb = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (!skb)
		return -ENOMEM;

	/* ③ Write Netlink message headers (outer + inner envelope).
	 *    Parameters:
	 *    - skb:              network buffer
	 *    - 0, 0:             portid and seq (0 when kernel sends)
	 *    - kdiag_genl_family: owning family
	 *    - KDIAG_CMD_EVENT_EMIT: command number (marks this as a multicast push)
	 */
	hdr = genlmsg_put(skb, 0, 0, &kdiag_genl_family, 0,
	                  KDIAG_CMD_EVENT_EMIT);
	if (!hdr) {
		nlmsg_free(skb);
		return -EMSGSIZE;
	}

	/* ④ Fill event attributes one-by-one (type-safe serialization).
	 *    If any nla_put fails, the message has insufficient space;
	 *    roll back and release.
	 */
	if (nla_put_u32(skb, KDIAG_ATTR_PID, event->pid) ||
	    nla_put_u32(skb, KDIAG_ATTR_KIND, event->kind) ||
	    nla_put_u64_64bit(skb, KDIAG_ATTR_VALUE_NS, event->value_ns,
	                      KDIAG_ATTR_UNSPEC) ||
	    nla_put_string(skb, KDIAG_ATTR_COMM, event->comm) ||
	    nla_put_string(skb, KDIAG_ATTR_MESSAGE, event->message) ||
	    nla_put_u64_64bit(skb, KDIAG_ATTR_LOST, event->lost,
	                      KDIAG_ATTR_UNSPEC)) {
		genlmsg_cancel(skb, hdr);  /* roll back written data */
		nlmsg_free(skb);           /* release network buffer */
		return -EMSGSIZE;
	}

	/* ⑤ Seal the envelope (update nlmsg_len etc.) */
	genlmsg_end(skb, hdr);

	/* ⑥ Atomically increment event count */
	atomic64_inc(&event_count);

	/* ⑦ Multicast to all "events" group subscribers.
	 *    genlmsg_multicast parameters:
	 *    - &kdiag_genl_family: family
	 *    - skb:               message to send
	 *    - 0:                 multicast group index (0 = first group, i.e. "events")
	 *    - 0:                 flags
	 *    - GFP_KERNEL:        memory allocation flags
	 */
	ret = genlmsg_multicast(&kdiag_genl_family, skb, 0, 0, GFP_KERNEL);
	if (ret) {
		/* ⑧ Increment drop count on failure */
		atomic64_inc(&drop_count);

		/* -ESRCH is not a real error: just no subscriber yet; treat as success */
		return ret == -ESRCH ? 0 : ret;
	}

	return 0;
}
