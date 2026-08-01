/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KDIAG_H
#define KDIAG_H

/*
 * kdiag kernel module main header
 * ================================
 * Shared constants, enums, and data structures between kernel module
 * and user-space programs.  User-space obtains the same definitions
 * via kdiag_uapi.h (kept in sync).
 *
 * Architecture:
 *   bpf_loader -> KDIAG_CMD_EVENT_REPORT -> kdiag.ko  (event collection)
 *   kdiag.ko   -> KDIAG_CMD_EVENT_EMIT   -> kdiagd    (multicast relay)
 *
 * Rule matching lives entirely in user-space (kdiagd).
 * The kernel module only validates, extracts, and relays.
 */

#include <linux/types.h>

/* ---- Netlink family info ---- */
#define KDIAG_GENL_NAME    "kdiag"   /* Generic Netlink family name */
#define KDIAG_GENL_VERSION 1         /* protocol version */
#define KDIAG_MCGRP_EVENTS "events"  /* multicast group name */

/* ---- String field max lengths ---- */
#define KDIAG_COMM_LEN 16  /* max process name length (TASK_COMM_LEN) */
#define KDIAG_MSG_LEN  96  /* max message length */

/*
 * kdiag command enum
 * ==================
 * Each Netlink message carries a command number in genlmsghdr.cmd;
 * the kernel matches it to the corresponding genl_ops callback.
 */
enum kdiag_cmd {
	KDIAG_CMD_UNSPEC,         /* 0: placeholder (required by Netlink) */
	KDIAG_CMD_EVENT_REPORT,   /* 1: user→kernel: report a collected event */
	KDIAG_CMD_STAT_GET,       /* 2: user→kernel: query bridge counters */
	KDIAG_CMD_EVENT_EMIT,     /* 3: kernel→user: multicast an event */
	__KDIAG_CMD_MAX,          /* internal: sentinel */
};
#define KDIAG_CMD_MAX (__KDIAG_CMD_MAX - 1)

/*
 * kdiag attribute enum
 * ====================
 * Each command carries attributes (nlattr); the attribute number
 * identifies which field.  User-space packs them with addattr;
 * the kernel validates format with nla_policy.
 *
 * Two categories:
 *   a) user→kernel: PID, KIND, VALUE_NS, COMM, MESSAGE, LOST
 *   b) kernel→user:  EVENT_COUNT, DROP_COUNT (not validated in policy)
 */
enum kdiag_attr {
	KDIAG_ATTR_UNSPEC,        /* 0: placeholder */
	KDIAG_ATTR_PID,           /* u32: process PID */
	KDIAG_ATTR_KIND,          /* u32: event kind (see kdiag_kind enum) */
	KDIAG_ATTR_VALUE_NS,      /* u64: latency value in nanoseconds */
	KDIAG_ATTR_COMM,          /* string: process name (max 16 bytes) */
	KDIAG_ATTR_MESSAGE,       /* string: optional description (max 96 bytes) */
	KDIAG_ATTR_LOST,          /* u64: cumulative BPF ring-buffer lost count */
	KDIAG_ATTR_EVENT_COUNT,   /* u64: total events received/sent by kdiag.ko */
	KDIAG_ATTR_DROP_COUNT,    /* u64: multicast send failures / no-listener sends */
	__KDIAG_ATTR_MAX,         /* internal: sentinel */
};
#define KDIAG_ATTR_MAX (__KDIAG_ATTR_MAX - 1)

/*
 * Event kind enum
 * ===============
 * Two latency collection types are supported:
 */
enum kdiag_kind {
	KDIAG_KIND_SYSCALL = 1,  /* syscall latency */
	KDIAG_KIND_SCHED   = 2,  /* scheduler latency */
};

/*
 * Kernel-side event struct
 * ========================
 * Temporary storage for fields extracted from a Netlink message,
 * then passed to kdiag_event_emit() for multicast.
 */
struct kdiag_event {
	u32    pid;                     /* process PID */
	u32    kind;                    /* event kind (KDIAG_KIND_SYSCALL or _SCHED) */
	u64    value_ns;                /* latency value (ns) */
	u64    lost;                    /* cumulative BPF lost-event count */
	char   comm[KDIAG_COMM_LEN];   /* process name */
	char   message[KDIAG_MSG_LEN]; /* extra description */
};

/* ---- Function declarations ---- */

/*
 * kdiag_event_emit — multicast an event to all subscribers via Netlink
 * @event: filled event struct (must not be NULL)
 * Returns: 0 on success, <0 on error (-EINVAL/-ENOMEM/-EMSGSIZE)
 */
int kdiag_event_emit(const struct kdiag_event *event);

/*
 * kdiag_stats_snapshot — atomic snapshot of current counters
 * @event_count: output, total events sent (may be NULL)
 * @drop_count:  output, total multicast drops (may be NULL)
 */
void kdiag_stats_snapshot(u64 *event_count, u64 *drop_count);

/*
 * kdiag_netlink_init — register the "kdiag" Netlink family with the kernel
 * Called from kdiag_init() at module load.
 * Returns: 0 on success, <0 on failure
 */
int kdiag_netlink_init(void);

/*
 * kdiag_netlink_exit — unregister the "kdiag" Netlink family
 * Called from kdiag_exit() at module unload.
 */
void kdiag_netlink_exit(void);

#endif
