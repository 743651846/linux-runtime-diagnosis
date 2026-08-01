// SPDX-License-Identifier: GPL-2.0
/*
 * kdiag_agent.c — kernel module entry and exit
 * ============================================
 *
 * This file is the "front door" of kdiag.ko:
 * 1. kdiag_init():  called at module load, registers the Netlink family,
 *                   optionally runs a self-test
 * 2. kdiag_exit():  called at module unload, unregisters the Netlink family
 *
 * insmod/modprobe vs. rmmod:
 *   insmod kdiag.ko  → kernel calls kdiag_init()
 *   rmmod kdiag      → kernel calls kdiag_exit()
 *
 * Module parameter:
 *   selftest_emit=1  → send a test event after load to verify the path
 *   Usage: sudo insmod kdiag.ko selftest_emit=1
 */

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include "kdiag.h"

/* ---- Module parameter ---- */
/*
 * selftest_emit — load-time parameter
 * When non-zero, the module constructs and sends a test event immediately
 * after loading.  Used to verify the bpf_loader → kdiag.ko → kdiagd path.
 *
 * Permission 0644 = owner RW, others R (visible under /sys/module/kdiag/parameters/)
 */
static int selftest_emit;
module_param(selftest_emit, int, 0644);
MODULE_PARM_DESC(selftest_emit, "emit one sample event after module load");

/* ---- Module init ---- */
/*
 * kdiag_init — module load entry point
 * =====================================
 * Called automatically by the kernel on insmod/modprobe (via module_init).
 *
 * Flow:
 * 1. Print load log
 * 2. Call kdiag_netlink_init() to register the "kdiag" family
 * 3. If selftest_emit is non-zero, construct a sched test event and send it
 * 4. Print load-complete log
 *
 * Returns: 0 = loaded successfully, <0 = load failed (module will not load)
 *
 * __init: this function is only used during init; the kernel may reclaim
 * its memory afterwards.
 */
static int __init kdiag_init(void)
{
	int ret;

	pr_info("kdiag: loading event bridge\n");

	/* ① Register Netlink family — the core action of this module */
	ret = kdiag_netlink_init();
	if (ret)
		return ret;  /* registration failed → module load fails */

	/* ② Optional self-test: send a test event */
	if (selftest_emit) {
		/*
		 * Construct a sched-type test event.
		 * `current` is a kernel macro that always points to the
		 * currently executing process's task_struct.
		 */
		struct kdiag_event event = {
			.pid      = current->pid,         /* current process PID */
			.kind     = KDIAG_KIND_SCHED,     /* event kind: sched */
			.value_ns = 123456789ULL,          /* fixed test value */
			.lost     = 0,                    /* no loss */
		};

		strscpy(event.comm, current->comm, sizeof(event.comm));
		strscpy(event.message, "kdiag selftest event", sizeof(event.message));
		kdiag_event_emit(&event);
	}

	pr_info("kdiag: loaded\n");
	return 0;
}

/* ---- Module exit ---- */
/*
 * kdiag_exit — module unload entry point
 * ======================================
 * Called automatically by the kernel on rmmod (via module_exit).
 *
 * Flow:
 * 1. Call kdiag_netlink_exit() to unregister the "kdiag" family
 * 2. Print unload log
 *
 * __exit: this function is only used at unload (discarded if built-in).
 */
static void __exit kdiag_exit(void)
{
	kdiag_netlink_exit();
	pr_info("kdiag: unloaded\n");
}

/* ---- Register entry/exit with the kernel ---- */
/*
 * module_init / module_exit — tell the kernel which function to call
 * at load/unload.
 *
 * Every kernel module must specify these two macros.
 * The kernel records the function pointers in the module's metadata;
 * insmod calls the module_init function, rmmod calls module_exit.
 */
module_init(kdiag_init);
module_exit(kdiag_exit);

/* ---- Module metadata ---- */
MODULE_LICENSE("GPL");                                        /* license: GPL (required for kernel APIs) */
MODULE_AUTHOR("linux-runtime-diagnosis");                     /* author */
MODULE_DESCRIPTION("Small Generic Netlink bridge for kdiag events"); /* description */
