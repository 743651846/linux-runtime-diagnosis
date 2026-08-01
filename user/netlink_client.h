/* SPDX-License-Identifier: MIT */
#ifndef NETLINK_CLIENT_H
#define NETLINK_CLIENT_H
/*
 * netlink_client.h — Netlink client library header
 * ================================================
 *
 * Provides a client wrapper for Netlink communication, shared by
 * kdiagctl, kdiagd, and bpf_loader.
 *
 * All three user-space programs need to talk to kdiag.ko, so the
 * common logic (socket create, family resolve, message send/recv)
 * is extracted into this library.
 */

#include <stdint.h>
#include "kdiag_uapi.h"

/* ---- kdiag_client — connection handle ---- */
/*
 * Holds all context for a Netlink connection:
 *   fd:              Netlink socket file descriptor
 *   family_id:       numeric ID of the "kdiag" family
 *   events_mcast_id: numeric ID of the "events" multicast group
 *   seq:             message sequence number (incremented per send, for matching replies)
 */
struct kdiag_client {
	int      fd;               /* Netlink socket FD */
	int      family_id;        /* "kdiag" family ID */
	int      events_mcast_id;  /* "events" multicast group ID */
	uint32_t seq;              /* message sequence number */
};

/* ---- kdiag_user_event — user-space event struct ---- */
/*
 * Mirrors the kernel's struct kdiag_event, using standard C types.
 * bpf_loader fills this struct after collecting an event, then
 * reports it via kdiag_event_report().
 */
struct kdiag_user_event {
	uint32_t pid;                     /* process PID */
	uint32_t kind;                    /* event kind (KDIAG_KIND_SYSCALL or _SCHED) */
	uint64_t value_ns;                /* latency value (ns) */
	uint64_t lost;                    /* cumulative BPF lost-event count */
	char     comm[KDIAG_COMM_LEN];   /* process name */
	char     message[KDIAG_MSG_LEN]; /* extra description */
};

/* ---- Client lifecycle ---- */

/*
 * kdiag_client_open — open a Netlink connection to kdiag.ko
 * @c: client handle (output, zeroed and initialised)
 * Returns: 0 on success, <0 on error
 *
 * Internally does three things:
 * 1. socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC) — create the door to the kernel
 * 2. bind() — attach a local address
 * 3. resolve_family_info("kdiag") — look up the numeric ID of "kdiag"
 */
int kdiag_client_open(struct kdiag_client *c);

/*
 * kdiag_client_close — close a Netlink connection
 * @c: client handle
 *
 * Closes the socket and resets fd to -1. Safe to call multiple times.
 */
void kdiag_client_close(struct kdiag_client *c);

/* ---- Event send / receive ---- */

/*
 * kdiag_client_join_events — join the "events" multicast group
 * @c: client handle (must have called kdiag_client_open first)
 * Returns: 0 on success, <0 on error
 *
 * After this call, recv() will receive events multicast by kdiag.ko.
 * kdiagd uses this to subscribe to the real-time event stream.
 */
int kdiag_client_join_events(struct kdiag_client *c);

/*
 * kdiag_event_report — report an event to the kernel
 * @c:        client handle
 * @event:    event data to report
 * @wait_ack: whether to wait for kernel ACK (1=wait, 0=fire-and-forget)
 * Returns: 0 on success, <0 on error
 *
 * bpf_loader calls this after reading an event from the ring buffer.
 * wait_ack=0 is the high-performance mode — send and return immediately.
 * wait_ack=1 blocks until the kernel ACKs (used by kdiagctl emit-test).
 */
int kdiag_event_report(struct kdiag_client *c,
                       const struct kdiag_user_event *event,
                       int wait_ack);

/*
 * kdiag_recv_event — receive a multicast event
 * @c:     client handle (must have joined the multicast group)
 * @event: output, receives the parsed event data
 * Returns: >0 = successfully parsed, 0 = no valid event, <0 = error
 *
 * Blocks until an event arrives or timeout.  kdiagd uses this to
 * receive the real-time event stream.
 */
int kdiag_recv_event(struct kdiag_client *c, struct kdiag_user_event *event);

/* ---- CLI commands ---- */

/*
 * kdiag_stat_get_cli — execute the "stat" command (query bridge counters)
 * @c: client handle
 * Returns: 0 on success, <0 on error
 *
 * Sends KDIAG_CMD_STAT_GET, waits for reply, prints event_count and drop_count.
 */
int kdiag_stat_get_cli(struct kdiag_client *c);

/*
 * kdiag_emit_test_cli — execute the "emit-test" command (send a test event)
 * @c:     client handle
 * @event: test event to send
 * Returns: 0 on success, <0 on error
 *
 * Sends KDIAG_CMD_EVENT_REPORT and waits for ACK.
 * Used to test the bpf_loader → kdiag.ko → kdiagd path.
 */
int kdiag_emit_test_cli(struct kdiag_client *c,
                        const struct kdiag_user_event *event);

/* ---- Utility functions ---- */

/*
 * kdiag_kind_name — convert event kind enum to human-readable string
 * @kind: KDIAG_KIND_SYSCALL or KDIAG_KIND_SCHED
 * Returns: "syscall" / "sched" / "unknown"
 */
const char *kdiag_kind_name(uint32_t kind);

/*
 * kdiag_parse_kind — parse a string or number to an event kind enum
 * @text: input, "syscall", "sched", "1", or "2"
 * @kind: output, receives the parsed enum value
 * Returns: 0 on success, <0 on parse failure
 */
int kdiag_parse_kind(const char *text, uint32_t *kind);

#endif
