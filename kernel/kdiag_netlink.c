// SPDX-License-Identifier: GPL-2.0
/*
 * kdiag_netlink.c — Netlink family registration and command handling
 * ==================================================================
 *
 * This file is responsible for:
 * 1. Defining the "kdiag" protocol family and its register/unregister
 * 2. Defining the attribute validation policy (nla_policy)
 * 3. Implementing two command handlers:
 *    - kdiag_cmd_event_report(): receive user event → validate → multicast
 *    - kdiag_cmd_stat_get():     query bridge counters → unicast reply
 *
 * How it works:
 * The kernel does not "listen" for Netlink messages — it uses "callback
 * registration":
 *   user-space sendto() sends a message
 *     → kernel Netlink subsystem reads nlmsg_type (family_id)
 *     → finds the matching genl_family (kdiag_genl_family)
 *     → walks ops table (kdiag_ops[]), matches cmd
 *     → auto-validates attributes with policy (kdiag_policy)
 *     → calls the .doit callback
 *
 * Analogy: a corporate PBX — you dial the main number (NETLINK_GENERIC),
 * ask for "kdiag" (family name), the PBX looks up the extension registry,
 * and routes by command number (cmd) to the right handler (.doit).
 */

#include <linux/errno.h>
#include <linux/module.h>
#include <net/genetlink.h>
#include "kdiag.h"

/* ---- Global: family struct ---- */
/*
 * kdiag_genl_family is the module's "identity card".
 * Declared here (defined at end of file), registered in kdiag_netlink_init().
 *
 * kdiag_event.c and kdiag_agent.c reference it via extern.
 */
struct genl_family kdiag_genl_family;

/* ---- Attribute validation policy ---- */
/*
 * kdiag_policy — Netlink attribute validation rule table
 * ======================================================
 * Before calling .doit, the kernel Netlink subsystem uses this table
 * to auto-validate attribute formats from user-space.  Malformed types
 * are rejected immediately (saving each handler from writing its own checks).
 *
 * Note: KDIAG_ATTR_EVENT_COUNT and KDIAG_ATTR_DROP_COUNT are NOT in this
 * table because they only appear in kernel→user replies, never from users.
 */
static const struct nla_policy kdiag_policy[KDIAG_ATTR_MAX + 1] = {
	[KDIAG_ATTR_PID]      = { .type = NLA_U32 },                          /* PID: 32-bit uint */
	[KDIAG_ATTR_KIND]     = { .type = NLA_U32 },                          /* kind: 32-bit uint */
	[KDIAG_ATTR_VALUE_NS] = { .type = NLA_U64 },                          /* latency: 64-bit uint */
	[KDIAG_ATTR_COMM]     = { .type = NLA_NUL_STRING, .len = KDIAG_COMM_LEN }, /* comm: fixed-length string */
	[KDIAG_ATTR_MESSAGE]  = { .type = NLA_NUL_STRING, .len = KDIAG_MSG_LEN },  /* message: fixed-length string */
	[KDIAG_ATTR_LOST]     = { .type = NLA_U64 },                          /* lost: 64-bit uint */
};

/* ---- Multicast group definition ---- */
/*
 * kdiag_mcgrps — multicast groups provided by this family
 * =======================================================
 * Currently only one "events" group.  User-space:
 * 1. Queries family info to get the multicast group ID
 * 2. setsockopt(NETLINK_ADD_MEMBERSHIP) to join
 * 3. recv() then receives broadcasts for that group
 */
static struct genl_multicast_group kdiag_mcgrps[] = {
	{ .name = KDIAG_MCGRP_EVENTS },  /* "events" multicast group */
};

/* ---- Helper ---- */

/*
 * kdiag_kind_valid — validate event kind
 * @kind: event kind value from user-space
 * Returns: true if valid, false otherwise
 *
 * Currently only accepts syscall(1) and sched(2).
 */
static bool kdiag_kind_valid(u32 kind)
{
	return kind == KDIAG_KIND_SYSCALL || kind == KDIAG_KIND_SCHED;
}

/* ---- Command handlers ---- */

/*
 * kdiag_cmd_event_report — handle KDIAG_CMD_EVENT_REPORT
 * @skb:  kernel socket buffer with the raw message from user-space
 * @info: structured information parsed by the Netlink framework
 * Returns: 0 on success, <0 on error
 *
 * Flow:
 * 1. Validate required attributes (KIND, VALUE_NS) are present
 * 2. Validate kind value
 * 3. Extract each attribute (required ones read directly, optional via if)
 * 4. Call kdiag_event_emit() to multicast to all subscribers
 *
 * Design note: this function only validates and extracts — it does NOT
 * evaluate rules or match thresholds.  That logic lives entirely in the
 * user-space kdiagd.  This is the core simplification of the architecture.
 */
static int kdiag_cmd_event_report(struct sk_buff *skb, struct genl_info *info)
{
	struct kdiag_event event = {};

	/* ① Validate required attributes: KIND and VALUE_NS */
	if (!info->attrs[KDIAG_ATTR_KIND] ||
	    !info->attrs[KDIAG_ATTR_VALUE_NS])
		return -EINVAL;

	/* ② Extract and validate event kind */
	event.kind = nla_get_u32(info->attrs[KDIAG_ATTR_KIND]);
	if (!kdiag_kind_valid(event.kind))
		return -EINVAL;

	/* ③ Extract each attribute */
	event.value_ns = nla_get_u64(info->attrs[KDIAG_ATTR_VALUE_NS]);

	/* optional attributes — leave at 0 if not sent */
	if (info->attrs[KDIAG_ATTR_PID])
		event.pid = nla_get_u32(info->attrs[KDIAG_ATTR_PID]);
	if (info->attrs[KDIAG_ATTR_LOST])
		event.lost = nla_get_u64(info->attrs[KDIAG_ATTR_LOST]);

	/* string attributes — provide defaults */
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

	/* ④ Multicast */
	return kdiag_event_emit(&event);
}

/*
 * kdiag_cmd_stat_get — handle KDIAG_CMD_STAT_GET
 * @skb:  kernel socket buffer
 * @info: structured information parsed by the Netlink framework
 * Returns: 0 on success, <0 on error
 *
 * Flow:
 * 1. Snapshot atomic counters (event_count, drop_count)
 * 2. Create a new Netlink reply message via genlmsg_new()
 * 3. Fill EVENT_COUNT, DROP_COUNT, and MESSAGE attributes
 * 4. Send unicast reply via genlmsg_reply()
 *
 * Unlike EVENT_REPORT (which uses genlmsg_multicast), STAT_GET uses
 * genlmsg_reply() — unicast: only the requester gets the reply.
 */
static int kdiag_cmd_stat_get(struct sk_buff *skb, struct genl_info *info)
{
	struct sk_buff *reply;
	void *hdr;
	u64 events = 0, drops = 0;

	/* ① Snapshot atomic counters */
	kdiag_stats_snapshot(&events, &drops);

	/* ② Create a new Netlink reply message */
	reply = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (!reply)
		return -ENOMEM;

	/* ③ Write reply message header (auto-linked to original request) */
	hdr = genlmsg_put_reply(reply, info, &kdiag_genl_family, 0,
	                        KDIAG_CMD_STAT_GET);
	if (!hdr) {
		nlmsg_free(reply);
		return -EMSGSIZE;
	}

	/* ④ Fill attributes: event count, drop count, liveness message */
	if (nla_put_u64_64bit(reply, KDIAG_ATTR_EVENT_COUNT, events,
	                      KDIAG_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(reply, KDIAG_ATTR_DROP_COUNT, drops,
	                      KDIAG_ATTR_UNSPEC) ||
	    nla_put_string(reply, KDIAG_ATTR_MESSAGE, "kdiag bridge alive")) {
		/* attribute fill failed (not enough space) — roll back and free */
		genlmsg_cancel(reply, hdr);
		nlmsg_free(reply);
		return -EMSGSIZE;
	}

	/* ⑤ Seal the message and unicast reply */
	genlmsg_end(reply, hdr);
	return genlmsg_reply(reply, info);
}

/* ---- Command ops table ---- */
/*
 * kdiag_ops — "cmd number → callback" mapping table
 * =================================================
 * When the kernel receives a Netlink message it walks this table,
 * matches .cmd, validates attributes with .policy, then calls .doit.
 *
 * flags = GENL_ADMIN_PERM means the command requires root.
 * STAT_GET has no such flag — normal users can query counters too.
 */
static const struct genl_ops kdiag_ops[] = {
	{
		.cmd    = KDIAG_CMD_EVENT_REPORT,    /* cmd = 1 */
		.flags  = GENL_ADMIN_PERM,            /* requires root */
		.policy = kdiag_policy,               /* auto-validate attributes */
		.doit   = kdiag_cmd_event_report,     /* → receive event & multicast */
	},
	{
		.cmd    = KDIAG_CMD_STAT_GET,          /* cmd = 2 */
		.policy = kdiag_policy,               /* same validation rules */
		.doit   = kdiag_cmd_stat_get,         /* → query counters & unicast reply */
		/* no .flags → root not required */
	},
};

/* ---- Family registration struct ---- */
/*
 * kdiag_genl_family — "kdiag" family registration info
 * ====================================================
 * .name:     family name; user-space resolve_family_id("kdiag") looks this up
 * .ops:      command handler table
 * .mcgrps:   multicast group table
 * .maxattr:  highest attribute number (for kernel array allocation)
 * .module:   owning module (THIS_MODULE), for module refcounting
 *
 * This "extension registry" is submitted to the kernel in kdiag_netlink_init().
 */
struct genl_family kdiag_genl_family = {
	.name      = KDIAG_GENL_NAME,          /* "kdiag" — family name */
	.version   = KDIAG_GENL_VERSION,       /* protocol version */
	.maxattr   = KDIAG_ATTR_MAX,           /* highest attribute number */
	.module    = THIS_MODULE,              /* owning module */
	.ops       = kdiag_ops,                /* command handler table */
	.n_ops     = ARRAY_SIZE(kdiag_ops),    /* command count */
	.mcgrps    = kdiag_mcgrps,             /* multicast group table */
	.n_mcgrps  = ARRAY_SIZE(kdiag_mcgrps), /* multicast group count */
};

/* ---- Public interface ---- */

/*
 * kdiag_netlink_init — register the "kdiag" family with kernel Netlink
 * ====================================================================
 * Called by kdiag_init() at module load.
 *
 * After genl_register_family() returns, the kernel Netlink subsystem
 * knows that any Generic Netlink message addressed to "kdiag" should
 * be handled by the callbacks registered in kdiag_genl_family.
 *
 * Returns: 0 on success, <0 on failure (e.g. name conflict)
 */
int kdiag_netlink_init(void)
{
	return genl_register_family(&kdiag_genl_family);
}

/*
 * kdiag_netlink_exit — unregister the "kdiag" family
 * ==================================================
 * Called by kdiag_exit() at module unload.
 *
 * After this call, new messages are no longer routed to this module,
 * but registered resources are safely released.
 */
void kdiag_netlink_exit(void)
{
	genl_unregister_family(&kdiag_genl_family);
}
