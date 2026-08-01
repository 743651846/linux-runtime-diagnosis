// SPDX-License-Identifier: MIT
/*
 * kdiagctl.c — kdiag command-line admin tool
 * ==========================================
 *
 * Lets users interact with the kdiag.ko kernel module via CLI:
 *  - kdiagctl stat          query bridge counters (event_count/drop_count)
 *  - kdiagctl emit-test ... send a synthetic test event to verify the path
 *
 * Relationship with other components:
 *   kdiagctl ── sendto() ──► kdiag.ko (kernel)
 *       ▲                        │
 *       └── recv() ◄─────────────┘ (unicast reply)
 *
 * Usage examples:
 *   sudo kdiagctl stat
 *   sudo kdiagctl emit-test syscall 0 10000000 kdiag-test
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "netlink_client.h"

/*
 * usage — print help text
 * @prog: program name (argv[0])
 */
static void usage(const char *prog)
{
	fprintf(stderr,
	        "Usage:\n"
	        "  %s stat\n"                                          /* query counters */
	        "  %s emit-test <sched|syscall> <pid|0> <value_ns> [comm]\n",  /* send test event */
	        prog, prog);
}

/*
 * main — program entry point
 * ===========================
 *
 * Flow:
 * 1. Check command-line argument count
 * 2. kdiag_client_open() — establish connection to kdiag.ko
 * 3. Dispatch on sub-command (argv[1]):
 *    - "stat":      kdiag_stat_get_cli()
 *    - "emit-test": parse args → construct event → kdiag_emit_test_cli()
 * 4. kdiag_client_close() — close connection
 *
 * Returns: 0 = success, 1 = failure
 */
int main(int argc, char **argv)
{
	struct kdiag_client c;
	int ret;

	/* ① Argument check */
	if (argc < 2) {
		usage(argv[0]);
		return 1;
	}

	/* ② Open Netlink connection */
	ret = kdiag_client_open(&c);
	if (ret) {
		fprintf(stderr, "open kdiag failed: %d (is kdiag.ko loaded?)\n", ret);
		return 1;
	}

	/* ③ Sub-command dispatch */
	if (!strcmp(argv[1], "stat")) {
		/* stat: query counters */
		ret = kdiag_stat_get_cli(&c);
	} else if (!strcmp(argv[1], "emit-test")) {
		/* emit-test: send synthetic test event */
		struct kdiag_user_event event = {};

		/* args: emit-test <kind> <pid> <value_ns> [comm] */
		if (argc != 5 && argc != 6) {
			usage(argv[0]);
			ret = -1;
			goto out;
		}

		/* parse event kind ("syscall"/"sched" or numeric) */
		ret = kdiag_parse_kind(argv[2], &event.kind);
		if (ret) {
			fprintf(stderr, "invalid kind: %s\n", argv[2]);
			goto out;
		}

		/* parse numeric parameters */
		event.pid      = (uint32_t)strtoul(argv[3], NULL, 0);
		event.value_ns = (uint64_t)strtoull(argv[4], NULL, 0);

		/* process name: user-supplied or default "kdiag-test" */
		snprintf(event.comm, sizeof(event.comm), "%s",
		         argc == 6 ? argv[5] : "kdiag-test");

		/* generate a description message */
		snprintf(event.message, sizeof(event.message), "synthetic %s event",
		         kdiag_kind_name(event.kind));

		/* send event and wait for ACK */
		ret = kdiag_emit_test_cli(&c, &event);
		if (!ret)
			printf("sent test event kind=%s pid=%u value_ns=%llu\n",
			       kdiag_kind_name(event.kind), event.pid,
			       (unsigned long long)event.value_ns);
	} else {
		/* unknown sub-command */
		usage(argv[0]);
		ret = -1;
	}

out:
	/* ④ Clean up and return */
	kdiag_client_close(&c);
	if (ret)
		fprintf(stderr, "command failed: %d\n", ret);
	return ret ? 1 : 0;
}
