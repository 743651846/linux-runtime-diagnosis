# Architecture

This version keeps the project intentionally small.

```text
sched/syscall tracepoints
        |
        v
BPF ring buffer
        |
        v
bpf_loader
        |
        | Generic Netlink KDIAG_CMD_EVENT_REPORT
        v
kdiag.ko
        |
        | Generic Netlink multicast group "events"
        v
kdiagd
        |
        v
JSON rules, sliding window, JSON logs
```

## Responsibilities

| Component | Responsibility |
|---|---|
| `bpf/*.bpf.c` | Collect sched/syscall latency and count ring-buffer reservation failures. |
| `user/bpf_loader.c` | Load BPF programs, consume ring buffers, report events to `kdiag.ko`. |
| `kernel/kdiag.ko` | Act as a small Generic Netlink bridge. It does not run rules. |
| `user/kdiagd.c` | Join the `events` multicast group, parse events, run rules, write JSON logs. |
| `user/kdiagctl.c` | Query bridge counters and send a synthetic event for tests. |

## Why Rules Are In User Space

The kernel code stays short and easy to audit. Sliding windows, JSON, counters, and future reporting logic are all normal user-space code, so they are easier to read, debug, and change.
