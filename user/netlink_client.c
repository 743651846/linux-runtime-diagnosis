// SPDX-License-Identifier: MIT
/*
 * netlink_client.c — Netlink client library implementation
 * ========================================================
 *
 * Encapsulates all Netlink communication details between user-space and
 * kdiag.ko:
 * 1. Message construction: hand-assemble the three-layer Netlink structure
 *    (nlmsghdr → genlmsghdr → nlattr)
 * 2. Message send: push to kernel via sendto()
 * 3. Message recv: pull reply via recv(), walk and parse attributes
 * 4. Family resolve: query "kdiag" numeric ID via the Generic Netlink control channel
 * 5. Multicast group resolve: extract "events" multicast group ID from family info
 * 6. Attribute read/write helpers: addattr / attr_data / attr_type / attr_copy_string
 *
 * Users:
 * - kdiagctl.c:  CLI admin tool (stat, emit-test)
 * - bpf_loader.c: BPF event collector (real-time event reporting)
 * - kdiagd.c:     daemon (receive multicast events, match rules, generate alerts)
 *
 * Design: zero-copy construction — all data is assembled directly on a
 * char buf[8192] via pointer arithmetic, no serialisation library or
 * intermediate objects.
 */

#include <errno.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "netlink_client.h"

/* ---- Constants ---- */
#define NL_BUFSZ 8192  /* Netlink message buffer size (8 KB, enough for all kdiag messages) */

/* ---- Platform compatibility shims ---- */
/*
 * Conditional compilation macros for portability across Linux distros.
 * Different kernel header versions may define Netlink helper macros in
 * different places; we fill in what's missing.
 */

#ifndef SOL_NETLINK
#define SOL_NETLINK 270  /* Netlink level for setsockopt (missing on some older headers) */
#endif

#ifndef NLA_ALIGN
#define NLA_ALIGNTO 4
#define NLA_ALIGN(len) (((len) + NLA_ALIGNTO - 1) & ~(NLA_ALIGNTO - 1))  /* 4-byte alignment */
#endif

#ifndef NLA_HDRLEN
#define NLA_HDRLEN ((int)NLA_ALIGN(sizeof(struct nlattr)))  /* attribute header length (aligned) */
#endif

#ifndef NLA_OK
#define NLA_OK(nla, len) ((len) >= (int)sizeof(struct nlattr) && \    /* attribute complete & readable */
                          (nla)->nla_len >= sizeof(struct nlattr) && \
                          (nla)->nla_len <= (len))
#endif

#ifndef NLA_NEXT
#define NLA_NEXT(nla, attrlen) ((attrlen) -= NLA_ALIGN((nla)->nla_len), \  /* advance to next attr */
                                (struct nlattr *)(((char *)(nla)) + \
                                NLA_ALIGN((nla)->nla_len)))
#endif

#ifndef NLA_F_NESTED
#define NLA_F_NESTED (1 << 15)        /* nested attribute flag */
#endif

#ifndef NLA_F_NET_BYTEORDER
#define NLA_F_NET_BYTEORDER (1 << 14) /* network byte order flag */
#endif

#ifndef NLA_TYPE_MASK
#define NLA_TYPE_MASK ~(NLA_F_NESTED | NLA_F_NET_BYTEORDER)  /* strip flags, keep type number */
#endif

/* ================================================================
 * Part 1: Low-level Netlink attribute read/write helpers
 * ================================================================ */

/*
 * attr_type — extract the "clean" attribute type number from nlattr
 * @nla: pointer to attribute
 * Returns: nla_type value with flag bits stripped
 *
 * nla_type's upper bits may carry NLA_F_NESTED / NLA_F_NET_BYTEORDER
 * flags, so it cannot be compared directly to KDIAG_ATTR_XXX without
 * filtering through NLA_TYPE_MASK.
 */
static int attr_type(const struct nlattr *nla)
{
	return nla->nla_type & NLA_TYPE_MASK;
}

/*
 * attr_data — get a pointer to the attribute's data region
 * @nla: pointer to attribute
 * Returns: void pointer to the start of the data region
 *
 * nlattr memory layout: [ nlattr header (4 bytes) | payload ]
 * This function skips the header and returns the payload address.
 */
static void *attr_data(const struct nlattr *nla)
{
	return (char *)nla + NLA_HDRLEN;
}

/*
 * attr_len — get the length of the attribute's data region
 * @nla: pointer to attribute
 * Returns: payload size in bytes (excluding header)
 *
 * nla_len is the total attribute length (including header);
 * subtract NLA_HDRLEN to get the pure data length.
 */
static int attr_len(const struct nlattr *nla)
{
	return nla->nla_len - NLA_HDRLEN;
}

/*
 * attr_copy_string — safely copy a string from a Netlink attribute
 * @dst:     destination buffer
 * @dst_len: destination buffer size
 * @nla:     source attribute
 *
 * Automatically handles truncation and null termination.
 */
static void attr_copy_string(char *dst, size_t dst_len,
                             const struct nlattr *nla)
{
	size_t len;

	if (!dst || !dst_len)
		return;

	len = attr_len(nla);
	if (len >= dst_len)
		len = dst_len - 1;

	memcpy(dst, attr_data(nla), len);
	dst[len] = '\0';
}

/* ================================================================
 * Part 2: Message construction — addattr family
 * ================================================================
 *
 * Common pattern for these functions:
 * 1. Compute required space for the new attribute (header + data + alignment)
 * 2. Check remaining buffer space
 * 3. Position at the message tail
 * 4. Write attribute header + data
 * 5. Update nlmsg_len (total message length)
 */

/*
 * addattr — append an attribute to the tail of a Netlink message (low-level)
 * @nlh:    message header pointer (message under construction)
 * @maxlen: buffer maximum capacity
 * @type:   attribute type number (KDIAG_ATTR_XXX)
 * @data:   pointer to data to write
 * @len:    data length in bytes
 * Returns: 0 on success, -1 if buffer insufficient
 *
 * This is the low-level implementation behind all addattr_xxx variants.
 * Each call appends [nlattr header | data] to the tail of the message.
 */
static int addattr(struct nlmsghdr *nlh, int maxlen, int type,
                   const void *data, int len)
{
	/* compute total bytes needed (header + data, each 4-byte aligned) */
	int attr_total = NLA_HDRLEN + NLA_ALIGN(len);
	struct nlattr *nla;

	/* check if buffer has enough remaining space */
	if ((int)nlh->nlmsg_len + attr_total > maxlen)
		return -1;

	/* position at the current message tail */
	nla = (struct nlattr *)((char *)nlh + NLMSG_ALIGN(nlh->nlmsg_len));

	/* write attribute header */
	nla->nla_type = type;
	nla->nla_len  = NLA_HDRLEN + len;

	/* copy data after the attribute header */
	memcpy((char *)nla + NLA_HDRLEN, data, len);

	/* update total message length (tail moves forward) */
	nlh->nlmsg_len = NLMSG_ALIGN(nlh->nlmsg_len) + attr_total;
	return 0;
}

/*
 * addattr_u32 — append a u32 attribute
 */
static int addattr_u32(struct nlmsghdr *nlh, int maxlen, int type, uint32_t v)
{
	return addattr(nlh, maxlen, type, &v, sizeof(v));
}

/*
 * addattr_u64 — append a u64 attribute
 */
static int addattr_u64(struct nlmsghdr *nlh, int maxlen, int type, uint64_t v)
{
	return addattr(nlh, maxlen, type, &v, sizeof(v));
}

/*
 * addattr_string — append a string attribute
 * @s: C string (includes trailing '\0', so strlen(s)+1)
 *
 * Netlink string attributes normally include the terminating '\0'.
 */
static int addattr_string(struct nlmsghdr *nlh, int maxlen, int type,
                          const char *s)
{
	return addattr(nlh, maxlen, type, s, strlen(s) + 1);
}

/* ================================================================
 * Part 3: Utility — event kind string conversion
 * ================================================================ */

/*
 * kdiag_kind_name — event kind enum → human-readable string
 * @kind: KDIAG_KIND_SYSCALL(1) or KDIAG_KIND_SCHED(2)
 * Returns: "syscall" / "sched" / "unknown"
 */
const char *kdiag_kind_name(uint32_t kind)
{
	switch (kind) {
	case KDIAG_KIND_SYSCALL:
		return "syscall";
	case KDIAG_KIND_SCHED:
		return "sched";
	default:
		return "unknown";
	}
}

/*
 * kdiag_parse_kind — string or number → event kind enum
 * @text: input, "syscall", "sched", "1", or "2"
 * @kind: output
 * Returns: 0 on success, <0 on parse failure (-EINVAL)
 *
 * Strategy: try string match first ("syscall"/"sched"), then
 * fall back to strtoul for numeric parsing, verifying the result
 * is a valid enum value.
 */
int kdiag_parse_kind(const char *text, uint32_t *kind)
{
	char *end = NULL;
	unsigned long value;

	if (!text || !kind)
		return -EINVAL;

	/* try string match first */
	if (!strcmp(text, "syscall")) {
		*kind = KDIAG_KIND_SYSCALL;
		return 0;
	}
	if (!strcmp(text, "sched")) {
		*kind = KDIAG_KIND_SCHED;
		return 0;
	}

	/* fall back to numeric parse */
	errno = 0;
	value = strtoul(text, &end, 0);
	if (errno || end == text || *end != '\0')
		return -EINVAL;
	if (value != KDIAG_KIND_SYSCALL && value != KDIAG_KIND_SCHED)
		return -EINVAL;

	*kind = (uint32_t)value;
	return 0;
}

/* ================================================================
 * Part 4: Message send — construct and send a Netlink request
 * ================================================================ */

/*
 * send_genl_cmd — construct a Netlink message and send it via socket
 * @c:     client handle (provides fd and family_id)
 * @cmd:   command number (KDIAG_CMD_XXX)
 * @flags: extra nlmsg_flags (e.g. NLM_F_ACK)
 * @fill:  callback to fill message content (attributes). NULL means no attributes.
 * @arg:   argument passed to fill callback (typically an event pointer or rule params)
 * Returns: 0 = sent successfully, <0 = error
 *
 * Three-layer envelope construction:
 * 1. Zero buf[], write nlmsghdr in the outer envelope (length, type, flags, seq)
 * 2. Write genlmsghdr after the outer envelope (command, version)
 * 3. Call fill callback so the caller appends attributes to the tail
 * 4. Send the whole block via sendto()
 *
 * This is the unified entry point for all "send" operations.
 * stat/emit-test/report all go through here.
 */
static int send_genl_cmd(struct kdiag_client *c, int cmd, int flags,
                         void (*fill)(struct nlmsghdr *, int, void *),
                         void *arg)
{
	char buf[NL_BUFSZ];
	struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
	struct genlmsghdr *ghdr;
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
	int ret;

	/* ① Zero the entire buffer */
	memset(buf, 0, sizeof(buf));

	/* ② Write outer envelope (nlmsghdr) */
	nlh->nlmsg_len   = NLMSG_LENGTH(GENL_HDRLEN);  /* initial length: headers only */
	nlh->nlmsg_type  = c->family_id;                /* target family: kdiag */
	nlh->nlmsg_flags = NLM_F_REQUEST | flags;       /* request flags + extra */
	nlh->nlmsg_seq   = ++c->seq;                    /* increment sequence number */

	/* ③ Write inner envelope (genlmsghdr), immediately after nlmsghdr */
	ghdr = (struct genlmsghdr *)NLMSG_DATA(nlh);
	ghdr->cmd     = cmd;                    /* command number */
	ghdr->version = KDIAG_GENL_VERSION;     /* protocol version */

	/* ④ Caller fills in specific attributes via the fill callback */
	if (fill)
		fill(nlh, sizeof(buf), arg);

	/* ⑤ Send the message (nl_pid=0 means send to kernel) */
	ret = sendto(c->fd, nlh, nlh->nlmsg_len, 0,
	             (struct sockaddr *)&sa, sizeof(sa));
	return ret < 0 ? -errno : 0;
}

/* ================================================================
 * Part 5: Message receive — parse reply
 * ================================================================ */

/*
 * recv_ack — receive a kernel ACK (or error) reply
 * @fd: socket file descriptor
 * Returns: 0 = ACK success, <0 = error (negative errno)
 *
 * NLMSG_ERROR messages have two meanings:
 *   err->error == 0: ACK, operation succeeded
 *   err->error < 0:  real error (e.g. -EINVAL)
 *
 * Analogy: the return receipt on registered mail — it may say
 * "delivered" (ACK) or "no such recipient" (error).
 */
static int recv_ack(int fd)
{
	char buf[NL_BUFSZ];
	int len = recv(fd, buf, sizeof(buf), 0);

	if (len < 0)
		return -errno;

	/* walk through possibly multiple Netlink messages in the reply */
	for (struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
	     NLMSG_OK(nlh, len);
	     nlh = NLMSG_NEXT(nlh, len)) {
		if (nlh->nlmsg_type == NLMSG_ERROR) {
			struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(nlh);
			return err->error;  /* 0 = ACK, negative = real error */
		}
	}

	return 0;
}

/* ================================================================
 * Part 6: Multicast group resolve
 * ================================================================ */

/*
 * parse_mcast_groups — extract "events" multicast group ID from
 *                      CTRL_ATTR_MCAST_GROUPS attribute
 * @groups:    pointer to multicast group list attribute
 * @events_id: output, receives numeric ID of the "events" group
 *
 * Nested structure:
 * CTRL_ATTR_MCAST_GROUPS is a nested attribute (NLA_F_NESTED)
 * containing multiple child attributes, one per multicast group.
 * Each child contains CTRL_ATTR_MCAST_GRP_NAME and CTRL_ATTR_MCAST_GRP_ID.
 *
 * This function finds the group with name="events" and extracts its numeric ID.
 */
static void parse_mcast_groups(const struct nlattr *groups, int *events_id)
{
	int rem = attr_len(groups);
	struct nlattr *grp;

	/* outer loop: each grp is a multicast group */
	for (grp = (struct nlattr *)attr_data(groups);
	     NLA_OK(grp, rem);
	     grp = NLA_NEXT(grp, rem)) {
		int grem = attr_len(grp);
		struct nlattr *ga;
		char name[64] = {};
		uint32_t id = 0;

		/* inner loop: each ga is a field within the group (name or ID) */
		for (ga = (struct nlattr *)attr_data(grp);
		     NLA_OK(ga, grem);
		     ga = NLA_NEXT(ga, grem)) {
			switch (attr_type(ga)) {
			case CTRL_ATTR_MCAST_GRP_NAME:
				attr_copy_string(name, sizeof(name), ga);
				break;
			case CTRL_ATTR_MCAST_GRP_ID:
				if (attr_len(ga) >= (int)sizeof(id))
					memcpy(&id, attr_data(ga), sizeof(id));
				break;
			}
		}

		/* found the "events" group — record its ID */
		if (!strcmp(name, KDIAG_MCGRP_EVENTS) && id)
			*events_id = (int)id;
	}
}

/* ================================================================
 * Part 7: Family resolve — look up "kdiag"'s numeric ID
 * ================================================================ */

/*
 * resolve_family_info — query "kdiag" info via the Generic Netlink control channel
 * @c:      client handle (output: family_id, events_mcast_id)
 * @family: family name ("kdiag")
 * Returns: 0 = found, <0 = not found or communication failure
 *
 * How it works:
 * 1. Send CTRL_CMD_GETFAMILY request to GENL_ID_CTRL (Netlink control channel)
 * 2. Request attribute contains CTRL_ATTR_FAMILY_NAME = "kdiag"
 * 3. Kernel reply contains:
 *    - CTRL_ATTR_FAMILY_ID:        numeric ID of "kdiag"
 *    - CTRL_ATTR_MCAST_GROUPS:     multicast group list (nested)
 * 4. Parse reply, fill c->family_id and c->events_mcast_id
 *
 * Analogy: you call the switchboard and say "look up kdiag's extension";
 * the switchboard replies "kdiag is extension 22, it has a broadcast
 * channel called events, channel number 1".
 */
static int resolve_family_info(struct kdiag_client *c, const char *family)
{
	char buf[NL_BUFSZ];
	struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
	struct genlmsghdr *ghdr;
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
	int ret, len;

	memset(buf, 0, sizeof(buf));

	/* construct query request */
	nlh->nlmsg_len   = NLMSG_LENGTH(GENL_HDRLEN);
	nlh->nlmsg_type  = GENL_ID_CTRL;          /* send to control channel, not kdiag */
	nlh->nlmsg_flags = NLM_F_REQUEST;
	nlh->nlmsg_seq   = ++c->seq;

	ghdr = (struct genlmsghdr *)NLMSG_DATA(nlh);
	ghdr->cmd     = CTRL_CMD_GETFAMILY;        /* "query family info" */
	ghdr->version = 1;

	/* tell the kernel we want to look up the "kdiag" family */
	addattr_string(nlh, sizeof(buf), CTRL_ATTR_FAMILY_NAME, family);

	/* send query */
	ret = sendto(c->fd, nlh, nlh->nlmsg_len, 0,
	             (struct sockaddr *)&sa, sizeof(sa));
	if (ret < 0)
		return -errno;

	/* receive reply */
	len = recv(c->fd, buf, sizeof(buf), 0);
	if (len < 0)
		return -errno;

	/* parse reply */
	for (nlh = (struct nlmsghdr *)buf;
	     NLMSG_OK(nlh, len);
	     nlh = NLMSG_NEXT(nlh, len)) {
		int attrlen;
		struct nlattr *attr;

		if (nlh->nlmsg_type == NLMSG_ERROR)
			return -ENOENT;  /* family doesn't exist */

		ghdr   = (struct genlmsghdr *)NLMSG_DATA(nlh);
		attr   = (struct nlattr *)((char *)ghdr + GENL_HDRLEN);
		attrlen = nlh->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);

		for (; NLA_OK(attr, attrlen); attr = NLA_NEXT(attr, attrlen)) {
			switch (attr_type(attr)) {
			case CTRL_ATTR_FAMILY_ID:
				/* got kdiag's numeric ID */
				if (attr_len(attr) >= (int)sizeof(uint16_t)) {
					uint16_t id;
					memcpy(&id, attr_data(attr), sizeof(id));
					c->family_id = id;
				}
				break;
			case CTRL_ATTR_MCAST_GROUPS:
				/* parse multicast group list, find "events" ID */
				parse_mcast_groups(attr, &c->events_mcast_id);
				break;
			}
		}
	}

	return c->family_id > 0 ? 0 : -ENOENT;
}

/* ================================================================
 * Part 8: Client lifecycle management
 * ================================================================ */

/*
 * kdiag_client_open — open a Netlink connection to kdiag.ko
 * @c: client handle (output)
 * Returns: 0 on success, <0 on error
 *
 * Three-step initialisation:
 * 1. socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC): create door to kernel
 * 2. bind(): attach a local address so the kernel knows where to reply
 * 3. resolve_family_info("kdiag"): look up kdiag's numeric ID and multicast group ID
 *
 * On failure, already-opened resources are automatically closed.
 */
int kdiag_client_open(struct kdiag_client *c)
{
	struct sockaddr_nl local = { .nl_family = AF_NETLINK };
	int ret;

	memset(c, 0, sizeof(*c));
	c->fd = -1;

	/* ① Create Netlink socket — the "door" to the kernel */
	c->fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
	if (c->fd < 0)
		return -errno;

	/* ② Bind address — tell the kernel where to send replies */
	if (bind(c->fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
		ret = -errno;
		close(c->fd);
		c->fd = -1;
		return ret;
	}

	/* ③ Query "kdiag" numeric ID and multicast group ID */
	ret = resolve_family_info(c, KDIAG_GENL_NAME);
	if (ret) {
		close(c->fd);
		c->fd = -1;
		return ret;
	}

	return 0;
}

/*
 * kdiag_client_close — close a Netlink connection
 * @c: client handle
 *
 * Safely closes the socket and sets fd to -1.  Idempotent.
 */
void kdiag_client_close(struct kdiag_client *c)
{
	if (c && c->fd >= 0) {
		close(c->fd);
		c->fd = -1;
	}
}

/* ================================================================
 * Part 9: Multicast group subscription
 * ================================================================ */

/*
 * kdiag_client_join_events — join the "events" multicast group
 * @c: client handle
 * Returns: 0 on success, <0 on error
 *
 * After calling setsockopt(NETLINK_ADD_MEMBERSHIP), the process's
 * recv() will receive events multicast by kdiag.ko.
 *
 * Only kdiagd (the daemon) needs this — it must continuously listen
 * to the event stream.  kdiagctl doesn't (it only sends stat queries
 * and gets unicast replies).
 */
int kdiag_client_join_events(struct kdiag_client *c)
{
	int group = c->events_mcast_id;

	if (group <= 0)
		return -ENOENT;

	if (setsockopt(c->fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
	               &group, sizeof(group)) < 0)
		return -errno;

	return 0;
}

/* ================================================================
 * Part 10: Event reporting
 * ================================================================ */

/*
 * fill_event_report — fill callback for send_genl_cmd: populate event attributes
 * @nlh:    message header
 * @maxlen: buffer size
 * @arg:    pointer to kdiag_user_event struct
 *
 * Adds each field of kdiag_user_event to the message one-by-one via addattr.
 * All fields are sent; kernel-side kdiag_cmd_event_report() extracts as needed.
 */
static void fill_event_report(struct nlmsghdr *nlh, int maxlen, void *arg)
{
	const struct kdiag_user_event *e = arg;

	addattr_u32(nlh, maxlen, KDIAG_ATTR_PID,      e->pid);
	addattr_u32(nlh, maxlen, KDIAG_ATTR_KIND,     e->kind);
	addattr_u64(nlh, maxlen, KDIAG_ATTR_VALUE_NS, e->value_ns);
	addattr_string(nlh, maxlen, KDIAG_ATTR_COMM,  e->comm);
	addattr_string(nlh, maxlen, KDIAG_ATTR_MESSAGE, e->message);
	addattr_u64(nlh, maxlen, KDIAG_ATTR_LOST,     e->lost);
}

/*
 * kdiag_event_report — report an event to the kernel
 * @c:        client handle
 * @event:    event to report
 * @wait_ack: whether to wait for ACK (1=wait, 0=fire-and-forget)
 * Returns: 0 on success, <0 on error
 *
 * Performance design:
 * wait_ack=0: returns immediately after sendto(), no blocking for reply.
 * This is bpf_loader's high-performance mode — there may be tens of
 * thousands of events per second, and waiting for ACK on each one would
 * severely slow down collection.
 *
 * wait_ack=1: blocks until kernel ACK.
 * kdiagctl emit-test uses this mode — test commands don't need high throughput.
 */
int kdiag_event_report(struct kdiag_client *c,
                       const struct kdiag_user_event *event,
                       int wait_ack)
{
	int ret;

	if (!c || !event)
		return -EINVAL;

	/* send KDIAG_CMD_EVENT_REPORT message */
	ret = send_genl_cmd(c, KDIAG_CMD_EVENT_REPORT,
	                    wait_ack ? NLM_F_ACK : 0,
	                    fill_event_report, (void *)event);
	if (ret || !wait_ack)
		return ret;

	/* if ACK requested, block waiting for it */
	return recv_ack(c->fd);
}

/*
 * kdiag_emit_test_cli — send a test event (always wait for ACK)
 * @c:     client handle
 * @event: test event
 * Returns: 0 on success, <0 on error
 *
 * Thin wrapper around kdiag_event_report(c, event, 1).
 */
int kdiag_emit_test_cli(struct kdiag_client *c,
                        const struct kdiag_user_event *event)
{
	return kdiag_event_report(c, event, 1);
}

/* ================================================================
 * Part 11: Event receive and parse
 * ================================================================ */

/*
 * parse_event_attrs — parse event attributes from a Netlink message
 * @nlh:   received message
 * @event: output, parsed result written here
 * Returns: 1 = successfully parsed (required fields present), 0 = missing required fields
 *
 * Skips two envelope layers, walks the attribute list, extracts each
 * field by matching nla_type.  This is the inverse of fill_event_report()
 * (disassembly vs. assembly).
 */
static int parse_event_attrs(struct nlmsghdr *nlh,
                             struct kdiag_user_event *event)
{
	struct genlmsghdr *gh = (struct genlmsghdr *)NLMSG_DATA(nlh);
	struct nlattr *attr = (struct nlattr *)((char *)gh + GENL_HDRLEN);
	int attrlen = nlh->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
	int have_kind = 0, have_value = 0;

	memset(event, 0, sizeof(*event));

	/* walk all attributes, extract by type number */
	for (; NLA_OK(attr, attrlen); attr = NLA_NEXT(attr, attrlen)) {
		switch (attr_type(attr)) {
		case KDIAG_ATTR_PID:
			if (attr_len(attr) >= (int)sizeof(event->pid))
				memcpy(&event->pid, attr_data(attr), sizeof(event->pid));
			break;
		case KDIAG_ATTR_KIND:
			if (attr_len(attr) >= (int)sizeof(event->kind)) {
				memcpy(&event->kind, attr_data(attr), sizeof(event->kind));
				have_kind = 1;
			}
			break;
		case KDIAG_ATTR_VALUE_NS:
			if (attr_len(attr) >= (int)sizeof(event->value_ns)) {
				memcpy(&event->value_ns, attr_data(attr),
				       sizeof(event->value_ns));
				have_value = 1;
			}
			break;
		case KDIAG_ATTR_LOST:
			if (attr_len(attr) >= (int)sizeof(event->lost))
				memcpy(&event->lost, attr_data(attr), sizeof(event->lost));
			break;
		case KDIAG_ATTR_COMM:
			attr_copy_string(event->comm, sizeof(event->comm), attr);
			break;
		case KDIAG_ATTR_MESSAGE:
			attr_copy_string(event->message, sizeof(event->message), attr);
			break;
		}
	}

	/* both kind and value_ns must be present for a valid event */
	return have_kind && have_value ? 1 : 0;
}

/*
 * kdiag_recv_event — receive a multicast event
 * @c:     client handle (must have joined the multicast group)
 * @event: output
 * Returns: >0 = event successfully parsed, 0 = no valid event, <0 = error
 *
 * Flow:
 * 1. recv() blocks waiting for a message
 * 2. Walk the message chain (may receive multiple at once)
 * 3. Skip NLMSG_ERROR
 * 4. Match messages with cmd == KDIAG_CMD_EVENT_EMIT
 * 5. Call parse_event_attrs to extract attributes
 *
 * kdiagd's main loop calls this function repeatedly.
 */
int kdiag_recv_event(struct kdiag_client *c, struct kdiag_user_event *event)
{
	char buf[NL_BUFSZ];
	int len;

	len = recv(c->fd, buf, sizeof(buf), 0);
	if (len < 0)
		return -errno;

	for (struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
	     NLMSG_OK(nlh, len);
	     nlh = NLMSG_NEXT(nlh, len)) {
		struct genlmsghdr *gh;

		if (nlh->nlmsg_type == NLMSG_ERROR) {
			struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(nlh);
			return err->error;
		}

		gh = (struct genlmsghdr *)NLMSG_DATA(nlh);
		/* only process multicast event push messages */
		if (gh->cmd != KDIAG_CMD_EVENT_EMIT)
			continue;

		return parse_event_attrs(nlh, event);
	}

	return 0;
}

/* ================================================================
 * Part 12: stat command implementation
 * ================================================================ */

/*
 * kdiag_stat_get_cli — query bridge counters and print them
 * @c: client handle
 * Returns: 0 on success, <0 on error
 *
 * Flow:
 * 1. send_genl_cmd(KDIAG_CMD_STAT_GET) — send query (no fill callback)
 * 2. recv() — receive reply
 * 3. Parse EVENT_COUNT / DROP_COUNT / MESSAGE attributes from reply
 * 4. printf the result
 *
 * Corresponds to: kdiagctl stat
 */
int kdiag_stat_get_cli(struct kdiag_client *c)
{
	char buf[NL_BUFSZ];
	uint64_t events = 0, drops = 0;
	char message[KDIAG_MSG_LEN] = {};
	int ret, len;

	/* ① Send query command (no attributes needed) */
	ret = send_genl_cmd(c, KDIAG_CMD_STAT_GET, 0, NULL, NULL);
	if (ret)
		return ret;

	/* ② Receive reply */
	len = recv(c->fd, buf, sizeof(buf), 0);
	if (len < 0)
		return -errno;

	/* ③ Parse attributes from reply */
	for (struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
	     NLMSG_OK(nlh, len);
	     nlh = NLMSG_NEXT(nlh, len)) {
		struct genlmsghdr *gh;
		struct nlattr *attr;
		int attrlen;

		if (nlh->nlmsg_type == NLMSG_ERROR) {
			struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(nlh);
			return err->error;
		}

		gh      = (struct genlmsghdr *)NLMSG_DATA(nlh);
		attr    = (struct nlattr *)((char *)gh + GENL_HDRLEN);
		attrlen = nlh->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);

		for (; NLA_OK(attr, attrlen); attr = NLA_NEXT(attr, attrlen)) {
			switch (attr_type(attr)) {
			case KDIAG_ATTR_EVENT_COUNT:
				if (attr_len(attr) >= (int)sizeof(events))
					memcpy(&events, attr_data(attr), sizeof(events));
				break;
			case KDIAG_ATTR_DROP_COUNT:
				if (attr_len(attr) >= (int)sizeof(drops))
					memcpy(&drops, attr_data(attr), sizeof(drops));
				break;
			case KDIAG_ATTR_MESSAGE:
				attr_copy_string(message, sizeof(message), attr);
				break;
			}
		}
	}

	/* ④ Print result */
	printf("message=%s events=%llu drops=%llu\n", message,
	       (unsigned long long)events, (unsigned long long)drops);
	return 0;
}
