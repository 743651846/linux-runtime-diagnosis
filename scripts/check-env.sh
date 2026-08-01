#!/usr/bin/env bash
# ============================================================
# check-env.sh —— 开发环境检查脚本
# ============================================================
#
# 【用途】
# 在编译前检查所有必需的依赖是否已安装。
#
# 【检查项目】
# - 操作系统：必须是 Linux
# - 编译器：gcc（用户态 C 程序）、clang（BPF 程序交叉编译）
# - 构建工具：make
# - BPF 工具链：bpftool（生成 vmlinux.h）、pkg-config、libbpf
# - 内核支持：内核头文件（/lib/modules/.../build）、BTF 信息（/sys/kernel/btf/vmlinux）
#
# 【使用方式】
#   bash ./scripts/check-env.sh

set -euo pipefail

fail=0  # 全局失败标志

# check_cmd —— 检查命令行工具是否存在
# @param $1: 命令名
check_cmd() {
	if command -v "$1" >/dev/null 2>&1; then
		printf '[ok] %s\n' "$1"
	else
		printf '[missing] %s\n' "$1"
		fail=1
	fi
}

# check_path —— 检查文件或目录是否存在
# @param $1: 路径
check_path() {
	if [ -e "$1" ]; then
		printf '[ok] %s\n' "$1"
	else
		printf '[missing] %s\n' "$1"
		fail=1
	fi
}

# ---- 操作系统检查 ----
# 本项目依赖 Linux 内核特性（BPF、Netlink），不能在 macOS/Windows 上运行
if [ "$(uname -s)" != "Linux" ]; then
	echo '[missing] Linux runtime'
	fail=1
else
	printf '[ok] Linux %s\n' "$(uname -r)"
fi

# ---- 编译器检查 ----
check_cmd gcc         # C 编译器（用户态程序）
check_cmd make        # 构建系统
check_cmd clang       # C 编译器（BPF 目标交叉编译）
check_cmd bpftool     # BPF 工具（生成 vmlinux.h、检查 BPF 对象）
check_cmd pkg-config  # 库检测工具（查找 libbpf）

# ---- 内核支持检查 ----
check_path "/lib/modules/$(uname -r)/build"   # 内核头文件和构建系统（编译 .ko 必须）
check_path /sys/kernel/btf/vmlinux            # BTF 类型信息（BPF CO-RE 必须）

# ---- libbpf 库检查 ----
if pkg-config --exists libbpf 2>/dev/null; then
	printf '[ok] libbpf\n'
elif [ -e /usr/include/bpf/libbpf.h ]; then
	printf '[ok] libbpf headers\n'
else
	printf '[missing] libbpf-dev\n'
	fail=1
fi

# ---- 缺失依赖时给出安装提示 ----
if [ "$fail" -ne 0 ]; then
	cat <<'MSG'

Install example on Ubuntu:
  sudo apt update
  sudo apt install -y build-essential linux-headers-$(uname -r) clang llvm bpftool libbpf-dev pkg-config
MSG
	exit 1
fi

echo 'environment looks ready'
