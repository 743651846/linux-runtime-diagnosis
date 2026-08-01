# SPDX-License-Identifier: GPL-2.0
# ============================================================
# Root Makefile — top-level build entry
# ============================================================
#
# Build targets:
#   make          — build all components (user-space + kernel module + BPF)
#   make user     — build user-space programs only (kdiagctl, kdiagd)
#   make kernel   — build kernel module only (kdiag.ko)
#   make bpf      — build BPF programs and bpf_loader only
#   make check    — check dev environment readiness
#   make test     — run small integration test
#   make clean    — clean all build artifacts

.PHONY: all user kernel bpf check test clean

# ---- Default target: build everything ----
all: user kernel bpf

# user-space programs (kdiagctl, kdiagd)
user:
	$(MAKE) -C user

# kernel module (kdiag.ko)
kernel:
	$(MAKE) -C kernel

# BPF programs + bpf_loader
bpf:
	$(MAKE) -C user bpf

# environment check
check:
	bash ./scripts/check-env.sh

# small integration test
test:
	bash ./scripts/mini-test.sh

# ---- Clean ----
clean:
	$(MAKE) -C user clean
	$(MAKE) -C kernel clean || true  # kernel module may not be compiled yet; ignore errors
