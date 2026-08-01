# linux-runtime-diagnosis

一个尽量小、适合学习的 Linux 运行时诊断工程。

这版只保留两类核心事件：

- `sched`: 调度延迟，来自 `sched_wakeup` + `sched_switch`
- `syscall`: 系统调用耗时，来自 `raw_syscalls/sys_enter` + `sys_exit`

## 数据链路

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

内核模块现在只做一件事：接收用户态上报的采集事件，然后广播给订阅者。
规则判断、`threshold_count + window_ms` 滑动窗口、JSON 日志、事件计数和丢失统计都在 `kdiagd` 用户态完成。

## 目录

```text
bpf/                 eBPF 程序，只保留 sched/syscall
kernel/              kdiag.ko，Generic Netlink 事件桥
user/                kdiagctl、kdiagd、bpf_loader
config/kdiagd.json   默认规则配置
scripts/             环境检测、构建、最小集成测试
docs/                简短架构和协议说明
```

## Ubuntu 依赖

```bash
sudo apt update
sudo apt install -y build-essential linux-headers-$(uname -r) \
  clang llvm bpftool libbpf-dev pkg-config
```

## 支持范围

这个工程面向 Ubuntu/Linux 学习和实验环境，需要内核头文件、eBPF 工具链和 root 权限。
它会加载内核模块、挂载 eBPF tracepoint，并通过 Generic Netlink 传递事件；请不要直接在生产机器上运行未审计的修改版本。

## 一键检查和构建

```bash
make check
make all
```

等价脚本：

```bash
bash scripts/build.sh
```

## 运行

加载内核模块：

```bash
sudo insmod kernel/kdiag.ko
```

启动守护进程：

```bash
./user/kdiagd config/kdiagd.json
```

启动 BPF 采集器：

```bash
sudo ./user/bpf_loader bpf
```

查询内核事件桥状态：

```bash
./user/kdiagctl stat
```

发送一条测试事件：

```bash
sudo ./user/kdiagctl emit-test syscall 0 10000000 mini-test
```

卸载：

```bash
sudo rmmod kdiag
```

## 配置

`config/kdiagd.json` 示例：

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

含义：

- `pid=0`: 匹配所有进程
- `threshold_ns`: 单次事件必须超过这个延迟阈值
- `threshold_count`: 窗口内达到多少次才触发
- `window_ms`: 滑动统计窗口大小

## 最小集成测试

```bash
make test
```

测试会加载 `kdiag.ko`，启动 `kdiagd`，通过 `kdiagctl emit-test` 发一条 synthetic event，并检查 JSON 日志里是否出现 alert。

## 许可证

本仓库使用按文件 SPDX 声明的混合许可证：

- `kernel/`、`bpf/` 和构建文件默认使用 `GPL-2.0-only`
- `user/` 下的用户态源码和公共辅助头文件默认使用 `MIT`

具体以各文件顶部的 `SPDX-License-Identifier` 为准，仓库级说明见 `LICENSE.md`。
