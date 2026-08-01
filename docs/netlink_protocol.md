# Generic Netlink Protocol

Family:

```text
name: kdiag
version: 1
multicast group: events
```

Commands:

| Command | Direction | Meaning |
|---|---|---|
| `KDIAG_CMD_EVENT_REPORT` | user -> kernel | `bpf_loader` or `kdiagctl` reports one event. |
| `KDIAG_CMD_STAT_GET` | user -> kernel | Query bridge counters. |
| `KDIAG_CMD_EVENT_EMIT` | kernel -> user | Kernel multicasts one event to `events`. |

Attributes:

| Attribute | Type | Meaning |
|---|---|---|
| `KDIAG_ATTR_PID` | u32 | Event PID. |
| `KDIAG_ATTR_KIND` | u32 | `1=syscall`, `2=sched`. |
| `KDIAG_ATTR_VALUE_NS` | u64 | Latency in nanoseconds. |
| `KDIAG_ATTR_COMM` | string | Process name. |
| `KDIAG_ATTR_MESSAGE` | string | Optional detail string. |
| `KDIAG_ATTR_LOST` | u64 | Cumulative BPF ring-buffer lost count. |
| `KDIAG_ATTR_EVENT_COUNT` | u64 | Events accepted by `kdiag.ko`. |
| `KDIAG_ATTR_DROP_COUNT` | u64 | Multicast failures or no-listener sends. |
