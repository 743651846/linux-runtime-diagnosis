# SPDX-License-Identifier: GPL-2.0
# ============================================================
# user/Makefile —— 用户态程序编译
# ============================================================
#
# 构建目标:
#   make          — 编译 kdiagctl 和 kdiagd
#   make bpf      — 编译 BPF .o 文件和 bpf_loader
#   make clean    — 清理编译产物
#
# 产物说明:
#   kdiagctl     — 命令行管理工具（stat / emit-test）
#   kdiagd       — 守护进程（规则匹配 + 告警输出）
#   bpf_loader   — BPF 事件采集器（加载 BPF 程序 + 上报事件）
#   *.bpf.o      — BPF 字节码目标文件（由 clang 编译）

# 编译器设置（可通过环境变量覆盖）
CC    ?= gcc
CLANG ?= clang
CFLAGS ?= -Wall -Wextra -O2 -g

# BPF 目标文件路径
BPF_DIR ?= ../bpf
BPF_OBJ  = $(BPF_DIR)/sched_latency.bpf.o \
           $(BPF_DIR)/syscall_latency.bpf.o

# libbpf 库配置（通过 pkg-config 自动检测）
LIBBPF_CFLAGS := $(shell pkg-config --cflags libbpf 2>/dev/null)
LIBBPF_LIBS   := $(shell pkg-config --libs libbpf 2>/dev/null || echo -lbpf)

.PHONY: all bpf clean

# ---- 默认构建目标: 命令行工具 + 守护进程 ----
all: kdiagctl kdiagd

# kdiagctl: 由 kdiagctl.o + netlink_client.o 链接而成
kdiagctl: kdiagctl.o netlink_client.o
	$(CC) $(CFLAGS) -o $@ $^

# kdiagd: 由 kdiagd.o + netlink_client.o 链接而成
kdiagd: kdiagd.o netlink_client.o
	$(CC) $(CFLAGS) -o $@ $^

# ---- BPF 相关构建目标 ----
bpf: $(BPF_OBJ) bpf_loader

# bpf_loader: 需要链接 libbpf（用于加载和管理 BPF 程序）
bpf_loader: bpf_loader.o netlink_client.o
	$(CC) $(CFLAGS) -o $@ $^ $(LIBBPF_LIBS)

# bpf_loader.o 单独编译（需要 libbpf 的头文件路径）
bpf_loader.o: bpf_loader.c bpf_loader.h netlink_client.h kdiag_uapi.h
	$(CC) $(CFLAGS) $(LIBBPF_CFLAGS) -c -o $@ $<

# BPF 程序编译规则: .bpf.c → .bpf.o
# 使用 clang 交叉编译为 BPF 目标架构（-target bpf）
$(BPF_DIR)/%.bpf.o: $(BPF_DIR)/%.bpf.c $(BPF_DIR)/vmlinux.h
	$(CLANG) -target bpf -g -O2 -Wall -I$(BPF_DIR) -c $< -o $@

# vmlinux.h 生成规则: 从运行中内核的 BTF 信息生成
# BTF (BPF Type Format) 是内核的类型信息，让 BPF 程序能访问内核数据结构
$(BPF_DIR)/vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

# ---- 清理 ----
clean:
	rm -f *.o kdiagctl kdiagd bpf_loader
	rm -f $(BPF_OBJ)
