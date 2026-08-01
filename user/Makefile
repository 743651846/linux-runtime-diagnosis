# SPDX-License-Identifier: GPL-2.0
# ============================================================
# user/Makefile — user-space program build
# ============================================================
#
# Build targets:
#   make          — compile kdiagctl and kdiagd
#   make bpf      — compile BPF .o files and bpf_loader
#   make clean    — clean build artifacts
#
# Output:
#   kdiagctl     — CLI admin tool (stat / emit-test)
#   kdiagd       — daemon (rule matching + alert output)
#   bpf_loader   — BPF event collector (load BPF programs + report events)
#   *.bpf.o      — BPF bytecode object files (compiled by clang)

# compiler settings (overridable via environment)
CC    ?= gcc
CLANG ?= clang
CFLAGS ?= -Wall -Wextra -O2 -g

# BPF object file paths
BPF_DIR ?= ../bpf
BPF_OBJ  = $(BPF_DIR)/sched_latency.bpf.o \
           $(BPF_DIR)/syscall_latency.bpf.o

# libbpf config (auto-detected via pkg-config)
LIBBPF_CFLAGS := $(shell pkg-config --cflags libbpf 2>/dev/null)
LIBBPF_LIBS   := $(shell pkg-config --libs libbpf 2>/dev/null || echo -lbpf)

.PHONY: all bpf clean

# ---- Default target: CLI tool + daemon ----
all: kdiagctl kdiagd

# kdiagctl: linked from kdiagctl.o + netlink_client.o
kdiagctl: kdiagctl.o netlink_client.o
	$(CC) $(CFLAGS) -o $@ $^

# kdiagd: linked from kdiagd.o + netlink_client.o
kdiagd: kdiagd.o netlink_client.o
	$(CC) $(CFLAGS) -o $@ $^

# ---- BPF-related targets ----
bpf: $(BPF_OBJ) bpf_loader

# bpf_loader: needs libbpf for loading and managing BPF programs
bpf_loader: bpf_loader.o netlink_client.o
	$(CC) $(CFLAGS) -o $@ $^ $(LIBBPF_LIBS)

# bpf_loader.o compiled separately (needs libbpf header paths)
bpf_loader.o: bpf_loader.c bpf_loader.h netlink_client.h kdiag_uapi.h
	$(CC) $(CFLAGS) $(LIBBPF_CFLAGS) -c -o $@ $<

# BPF program compilation rule: .bpf.c → .bpf.o
# Uses clang to cross-compile for the BPF target architecture (-target bpf)
$(BPF_DIR)/%.bpf.o: $(BPF_DIR)/%.bpf.c $(BPF_DIR)/vmlinux.h
	$(CLANG) -target bpf -g -O2 -Wall -I$(BPF_DIR) -c $< -o $@

# vmlinux.h generation: dump type info from the running kernel's BTF
# BTF (BPF Type Format) is the kernel's type information,
# allowing BPF programs to access kernel data structures
$(BPF_DIR)/vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

# ---- Clean ----
clean:
	rm -f *.o kdiagctl kdiagd bpf_loader
	rm -f $(BPF_OBJ)
