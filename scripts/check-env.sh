#!/usr/bin/env bash
# ============================================================
# check-env.sh — development environment check script
# ============================================================
#
# Checks that all required dependencies are installed before building.
#
# Check items:
# - OS: must be Linux
# - Compilers: gcc (user-space C), clang (BPF cross-compilation)
# - Build tool: make
# - BPF toolchain: bpftool (generate vmlinux.h), pkg-config, libbpf
# - Kernel support: kernel headers (/lib/modules/.../build), BTF info (/sys/kernel/btf/vmlinux)
#
# Usage:
#   bash ./scripts/check-env.sh

set -euo pipefail

fail=0  # global failure flag

# check_cmd — verify a command-line tool exists
# @param $1: command name
check_cmd() {
	if command -v "$1" >/dev/null 2>&1; then
		printf '[ok] %s\n' "$1"
	else
		printf '[missing] %s\n' "$1"
		fail=1
	fi
}

# check_path — verify a file or directory exists
# @param $1: path
check_path() {
	if [ -e "$1" ]; then
		printf '[ok] %s\n' "$1"
	else
		printf '[missing] %s\n' "$1"
		fail=1
	fi
}

# ---- OS check ----
# This project depends on Linux kernel features (BPF, Netlink); cannot run on macOS/Windows
if [ "$(uname -s)" != "Linux" ]; then
	echo '[missing] Linux runtime'
	fail=1
else
	printf '[ok] Linux %s\n' "$(uname -r)"
fi

# ---- Compiler check ----
check_cmd gcc         # C compiler (user-space programs)
check_cmd make        # build system
check_cmd clang       # C compiler (BPF target cross-compilation)
check_cmd bpftool     # BPF tool (generate vmlinux.h, inspect BPF objects)
check_cmd pkg-config  # library detection tool (find libbpf)

# ---- Kernel support check ----
check_path "/lib/modules/$(uname -r)/build"   # kernel headers & build system (required for .ko)
check_path /sys/kernel/btf/vmlinux            # BTF type info (required for BPF CO-RE)

# ---- libbpf check ----
if pkg-config --exists libbpf 2>/dev/null; then
	printf '[ok] libbpf\n'
elif [ -e /usr/include/bpf/libbpf.h ]; then
	printf '[ok] libbpf headers\n'
else
	printf '[missing] libbpf-dev\n'
	fail=1
fi

# ---- Install hints on missing deps ----
if [ "$fail" -ne 0 ]; then
	cat <<'MSG'

Install example on Ubuntu:
  sudo apt update
  sudo apt install -y build-essential linux-headers-$(uname -r) clang llvm bpftool libbpf-dev pkg-config
MSG
	exit 1
fi

echo 'environment looks ready'
