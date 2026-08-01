# SPDX-License-Identifier: GPL-2.0
# ============================================================
# kernel/Makefile — kdiag kernel module build
# ============================================================
#
# Uses the Linux kernel build system (kbuild) to compile the module.
#
# Build targets:
#   make        — compile kdiag.ko
#   make clean  — clean build artifacts
#
# Output:
#   kdiag.ko   — loadable kernel module

# specify the kernel module target name (kbuild auto-generates kdiag.ko)
obj-m += kdiag.o

# Multi-file module: kdiag.ko is linked from these three .o files
#   kdiag_agent.o   — module entry, init and exit
#   kdiag_event.o   — event packing and Netlink multicast send
#   kdiag_netlink.o — Generic Netlink family registration and command handling
kdiag-y := kdiag_agent.o kdiag_event.o kdiag_netlink.o

# kernel source tree path (default: build dir for the currently running kernel)
# Override via: make KDIR=/path/to/kernel-src
KDIR ?= /lib/modules/$(shell uname -r)/build

# current working directory (module source directory)
PWD := $(shell pwd)

# ---- Default target ----
# $(MAKE) -C $(KDIR): switch to kernel source directory and use kbuild
# M=$(PWD):            tell kbuild the module source is in the current directory
# modules:              build target: compile kernel modules
all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

# ---- Clean target ----
# Remove build artifacts (.o, .ko, .mod.c, .mod.o etc.)
clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
