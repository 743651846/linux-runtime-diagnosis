#!/usr/bin/env bash
# ============================================================
# mini-test.sh —— 小型端到端集成测试
# ============================================================
#
# 【用途】
# 验证整个系统的连通性：kdiagctl → kdiag.ko → kdiagd 链路是否正常。
#
# 【测试流程】
# 1. 生成临时配置文件（一条简单的 syscall 规则）
# 2. 加载 kdiag.ko 内核模块
# 3. 启动 kdiagd 守护进程（后台运行）
# 4. 用 kdiagctl emit-test 发送一条超过阈值的测试事件
# 5. 停止 kdiagd 并检查日志中是否出现了告警
# 6. 清理（卸载模块、删除临时文件）
#
# 【用法】
#   sudo bash ./scripts/mini-test.sh
# （需要 root 权限来加载内核模块）

set -euo pipefail

# 定位到项目根目录
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# 创建临时目录（测试结束后自动删除）
TMP_DIR="$(mktemp -d)"
LOG="$TMP_DIR/events.jsonl"           # 告警日志文件
CONFIG="$TMP_DIR/kdiagd-test.json"    # 测试配置文件
DAEMON_PID=""                          # kdiagd 进程 PID

# cleanup —— 测试结束时的清理函数
# 通过 trap EXIT 自动注册，确保即使出错也能清理干净。
cleanup() {
	if [ -n "$DAEMON_PID" ] && kill -0 "$DAEMON_PID" >/dev/null 2>&1; then
		kill -INT "$DAEMON_PID" >/dev/null 2>&1 || true
		wait "$DAEMON_PID" >/dev/null 2>&1 || true
	fi
	sudo rmmod kdiag >/dev/null 2>&1 || true
	rm -rf "$TMP_DIR"
}
trap cleanup EXIT  # 无论脚本如何退出，都执行 cleanup

cd "$ROOT"

# ---- ① 生成测试配置文件 ----
# 定义一条规则：任何进程(syscall)延迟超过 1000ns 即告警（threshold_count=1，单次命中）
cat > "$CONFIG" <<JSON
{
  "log_path": "$LOG",
  "rules": [
    {
      "name": "test-syscall",
      "kind": "syscall",
      "pid": 0,
      "threshold_ns": 1000,
      "threshold_count": 1,
      "window_ms": 1000
    }
  ]
}
JSON

# ---- ② 加载内核模块 ----
sudo rmmod kdiag >/dev/null 2>&1 || true   # 先卸载可能已加载的旧模块
sudo insmod kernel/kdiag.ko                 # 加载新编译的模块

# ---- ③ 启动守护进程（后台运行） ----
./user/kdiagd "$CONFIG" &
DAEMON_PID="$!"
sleep 1  # 等守护进程完成初始化

# ---- ④ 发送测试事件 ----
# 发送一个 10ms (10000000ns) 的系统调用延迟事件，远超 1000ns 阈值
sudo ./user/kdiagctl emit-test syscall 0 10000000 mini-test
sleep 1  # 等待事件被多播、接收、匹配、写入日志

# ---- ⑤ 停止守护进程 ----
kill -INT "$DAEMON_PID" >/dev/null 2>&1 || true
wait "$DAEMON_PID" >/dev/null 2>&1 || true
DAEMON_PID=""

# ---- ⑥ 验证结果 ----
if ! grep -q '"type":"alert"' "$LOG"; then
	echo 'mini test failed: no alert written'
	echo "--- log ---"
	cat "$LOG" || true
	exit 1
fi

echo 'mini test passed'
