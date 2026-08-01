/* SPDX-License-Identifier: MIT */
#ifndef KDIAG_UAPI_H
#define KDIAG_UAPI_H
/*
 * kdiag_uapi.h — user-space API header
 * =====================================
 *
 * Defines constants and enums for communication between user-space programs
 * and the kdiag.ko kernel module.
 * Kept in sync with kernel/kdiag.h to ensure matching protocol definitions.
 *
 * Why not use kernel/kdiag.h directly?
 * Kernel headers include Linux-specific types and macros (e.g. u32) that
 * cannot be compiled in user-space.  This header rewrites the same structures
 * with standard C types (e.g. uint32_t).
 */

/* ---- Netlink family info (must match kernel) ---- */
#define KDIAG_GENL_NAME    "kdiag"   /* family name, used by resolve_family_id() */
#define KDIAG_GENL_VERSION 1         /* protocol version */
#define KDIAG_MCGRP_EVENTS "events"  /* multicast group name, used for joining */

/* ---- String field max lengths ---- */
#define KDIAG_COMM_LEN 16  /* max process name length */
#define KDIAG_MSG_LEN  96  /* max message length */

/*
 * kdiag command enum (must match kernel/kdiag.h)
 * ==============================================
 */
enum kdiag_cmd {
	KDIAG_CMD_UNSPEC,         /* 0: unspecified */
	KDIAG_CMD_EVENT_REPORT,   /* 1: user→kernel: report a collected event */
	KDIAG_CMD_STAT_GET,       /* 2: user→kernel: query counters */
	KDIAG_CMD_EVENT_EMIT,     /* 3: kernel→user: multicast event */
	__KDIAG_CMD_MAX,
};
#define KDIAG_CMD_MAX (__KDIAG_CMD_MAX - 1)

/*
 * kdiag attribute enum (must match kernel/kdiag.h)
 * ================================================
 * Each attribute number corresponds to an nla_type field in a Netlink message.
 */
enum kdiag_attr {
	KDIAG_ATTR_UNSPEC,        /* 0: unspecified */
	KDIAG_ATTR_PID,           /* u32: process PID */
	KDIAG_ATTR_KIND,          /* u32: event kind */
	KDIAG_ATTR_VALUE_NS,      /* u64: latency value (ns) */
	KDIAG_ATTR_COMM,          /* string: process name */
	KDIAG_ATTR_MESSAGE,       /* string: description */
	KDIAG_ATTR_LOST,          /* u64: cumulative BPF lost-event count */
	KDIAG_ATTR_EVENT_COUNT,   /* u64: total events processed by kernel (reply only) */
	KDIAG_ATTR_DROP_COUNT,    /* u64: kernel multicast drop count (reply only) */
	__KDIAG_ATTR_MAX,
};
#define KDIAG_ATTR_MAX (__KDIAG_ATTR_MAX - 1)

/*
 * Event kind enum (must match kernel/kdiag.h)
 * ===========================================
 */
enum kdiag_kind {
	KDIAG_KIND_SYSCALL = 1,  /* syscall latency event */
	KDIAG_KIND_SCHED   = 2,  /* scheduler latency event */
};

#endif
