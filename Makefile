# SPDX-License-Identifier: GPL-2.0
# ============================================================
# 根 Makefile —— 顶层构建入口
# ============================================================
#
# 构建目标:
#   make          — 编译所有组件（用户态 + 内核模块 + BPF）
#   make user     — 仅编译用户态程序（kdiagctl, kdiagd）
#   make kernel   — 仅编译内核模块（kdiag.ko）
#   make bpf      — 仅编译 BPF 程序和 bpf_loader
#   make check    — 检查开发环境是否就绪
#   make test     — 运行小型集成测试
#   make clean    — 清理所有编译产物

.PHONY: all user kernel bpf check test clean

# ---- 默认构建目标: 全部编译 ----
all: user kernel bpf

# 用户态程序（kdiagctl, kdiagd）
user:
	$(MAKE) -C user

# 内核模块（kdiag.ko）
kernel:
	$(MAKE) -C kernel

# BPF 程序 + bpf_loader
bpf:
	$(MAKE) -C user bpf

# 环境检查
check:
	bash ./scripts/check-env.sh

# 小型集成测试
test:
	bash ./scripts/mini-test.sh

# ---- 清理 ----
clean:
	$(MAKE) -C user clean
	$(MAKE) -C kernel clean || true  # 内核模块可能尚未编译，忽略错误
