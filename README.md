# linux-runtime-diagnosis

A minimal, learning-friendly Linux runtime diagnosis project.

This version keeps only two core event types:

- `sched`: scheduler latency, from `sched_wakeup` + `sched_switch`
- `syscall`: syscall duration, from `raw_syscalls/sys_enter` + `sys_exit`

## Data Path

```text
eBPF tracepoint
    -> BPF ring buffer
    -> user/bpf_loader
    -> Generic Netlink: KDIAG_CMD_EVENT_REPORT
    -> kernel/kdiag.ko
    -> Generic Netlink multicast group: events
    -> user/kdiagd
    -> JSON rules + sliding window + JSON log
```

The kernel module does only one thing: receive collected events from user-space, then broadcast them to subscribers.
Rule evaluation, `threshold_count + window_ms` sliding windows, JSON logging, event counters, and loss statistics all live in the `kdiagd` user-space daemon.

## Directory Layout

```text
bpf/                 eBPF programs — sched + syscall only
kernel/              kdiag.ko — Generic Netlink event bridge
user/                kdiagctl, kdiagd, bpf_loader
config/kdiagd.json   default rule configuration
scripts/             environment check, build, minimal integration test
docs/                short architecture and protocol notes
```

## Ubuntu Dependencies

```bash
sudo apt update
sudo apt install -y build-essential linux-headers-$(uname -r) \
  clang llvm bpftool libbpf-dev pkg-config
```

## Supported Scope

This project targets Ubuntu/Linux learning and lab environments. It requires kernel headers, an eBPF toolchain, and root privileges. It loads a kernel module, attaches eBPF tracepoints, and passes events over Generic Netlink. Do not run un-reviewed modifications directly on production machines.

## One-Command Check & Build

```bash
make check
make all
```

Equivalent script:

```bash
bash scripts/build.sh
```

## Running

Load the kernel module:

```bash
sudo insmod kernel/kdiag.ko
```

Start the daemon:

```bash
./user/kdiagd config/kdiagd.json
```

Start the BPF collector:

```bash
sudo ./user/bpf_loader bpf
```

Query kernel event bridge status:

```bash
./user/kdiagctl stat
```

Send a synthetic test event:

```bash
sudo ./user/kdiagctl emit-test syscall 0 10000000 mini-test
```

Unload:

```bash
sudo rmmod kdiag
```

## Configuration

`config/kdiagd.json` example:

```json
{
  "log_path": "kdiag-events.jsonl",
  "rules": [
    {
      "name": "slow-syscall",
      "kind": "syscall",
      "pid": 0,
      "threshold_ns": 5000000,
      "threshold_count": 1,
      "window_ms": 1000
    },
    {
      "name": "sched-burst",
      "kind": "sched",
      "pid": 0,
      "threshold_ns": 1000000,
      "threshold_count": 3,
      "window_ms": 1000
    }
  ]
}
```

Field meanings:

- `pid=0`: match all processes
- `threshold_ns`: a single event must exceed this latency threshold
- `threshold_count`: how many hits within the window trigger an alert
- `window_ms`: sliding window size

## Minimal Integration Test

```bash
make test
```

The test loads `kdiag.ko`, starts `kdiagd`, sends one synthetic event via `kdiagctl emit-test`, and checks that an alert appears in the JSON log.

## License

This repository uses per-file SPDX mixed licensing:

- `kernel/`, `bpf/`, and build files default to `GPL-2.0-only`
- User-space source and public helper headers under `user/` default to `MIT`

See the `SPDX-License-Identifier` at the top of each file for the authoritative license. The repository-level summary is in `LICENSE.md`.
