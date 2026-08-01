# File-Level Change Design

## Removed

| File | Reason |
|---|---|
| `kernel/kdiag_rule.c` | Rules moved to user space to keep the kernel module small. |
| `bpf/irq_latency.bpf.c` | Removed from the minimum teaching version. |
| `bpf/net_latency.bpf.c` | Removed from the minimum teaching version. |
| `user/report.c` | Unused helper; JSON logging now lives in `kdiagd.c`. |
| `docs/benchmark.md` | Old plan referenced removed paths. |
| `docs/failure_path_analysis.md` | Old plan referenced removed rule-engine paths. |

## Kernel

| File | Change |
|---|---|
| `kernel/kdiag.h` | Simplified UAPI: event report, stat get, event emit. |
| `kernel/kdiag_agent.c` | Module lifecycle only registers/unregisters Generic Netlink. |
| `kernel/kdiag_event.c` | Multicasts events and keeps bridge counters. |
| `kernel/kdiag_netlink.c` | Adds `KDIAG_CMD_EVENT_REPORT`; removes rule add/delete handlers. |
| `kernel/Makefile` | Builds only bridge files. |

## User Space

| File | Change |
|---|---|
| `user/kdiag_uapi.h` | Mirrors the simplified kernel protocol. |
| `user/netlink_client.c` | Resolves family ID and multicast group ID, joins `events`, parses events. |
| `user/kdiagctl.c` | Keeps `stat`; adds `emit-test` for deterministic integration testing. |
| `user/kdiagd.c` | Reads JSON rules, performs sliding-window matching, writes JSON logs and summary stats. |
| `user/bpf_loader.c` | Loads sched/syscall BPF programs and reports ring-buffer events to `kdiag.ko`. |
| `user/bpf_loader.h` | Keeps only sched/syscall event structs. |
| `user/Makefile` | Builds only the needed tools and BPF objects. |

## BPF

| File | Change |
|---|---|
| `bpf/sched_latency.bpf.c` | Keeps sched latency collection and adds ring-buffer lost counter. |
| `bpf/syscall_latency.bpf.c` | Keeps syscall latency collection and adds ring-buffer lost counter. |

## Operations

| File | Change |
|---|---|
| `config/kdiagd.json` | Default JSON rules. |
| `scripts/check-env.sh` | Checks Ubuntu build/runtime prerequisites. |
| `scripts/build.sh` | Runs environment check and one-command build. |
| `scripts/mini-test.sh` | Loads module, starts daemon, sends one synthetic event, checks JSON alert. |
| `README.md` | Rewritten for the simplified architecture. |
