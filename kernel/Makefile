# SPDX-License-Identifier: GPL-2.0
# ============================================================
# kernel/Makefile —— kdiag 内核模块编译
# ============================================================
#
# 使用 Linux 内核构建系统 (kbuild) 编译内核模块。
#
# 构建目标:
#   make        — 编译 kdiag.ko
#   make clean  — 清理编译产物
#
# 产物:
#   kdiag.ko   — 可加载的内核模块

# 指定要构建的内核模块目标名称为 kdiag.o（kbuild 会自动生成 kdiag.ko）
obj-m += kdiag.o

# 多文件模块: kdiag.ko 由以下三个 .o 文件链接而成
#   kdiag_agent.o   —— 模块入口、初始化与卸载逻辑
#   kdiag_event.o   —— 事件封装与 Netlink 多播发送
#   kdiag_netlink.o —— 通用 Netlink 协议族注册与命令处理
kdiag-y := kdiag_agent.o kdiag_event.o kdiag_netlink.o

# 内核源码树路径，默认为当前运行内核的构建目录
# 可通过命令行覆盖: make KDIR=/path/to/kernel-src
KDIR ?= /lib/modules/$(shell uname -r)/build

# 当前工作目录（模块源码所在目录）
PWD := $(shell pwd)

# ---- 默认构建目标 ----
# $(MAKE) -C $(KDIR): 切换到内核源码目录使用 kbuild
# M=$(PWD):            告诉 kbuild 模块源码在当前目录
# modules:              构建目标：编译内核模块
all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

# ---- 清理目标 ----
# 删除编译产物（.o, .ko, .mod.c, .mod.o 等）
clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
