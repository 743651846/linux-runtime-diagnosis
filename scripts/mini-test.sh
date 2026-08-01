#!/usr/bin/env bash
# ============================================================
# mini-test.sh — small end-to-end integration test
# ============================================================
#
# Verifies the full system path: kdiagctl → kdiag.ko → kdiagd.
#
# Test flow:
# 1. Generate a temporary config file (one simple syscall rule)
# 2. Load the kdiag.ko kernel module
# 3. Start the kdiagd daemon (background)
# 4. Send a test event exceeding the threshold via kdiagctl emit-test
# 5. Stop kdiagd and verify an alert appears in the log
# 6. Clean up (unload module, remove temp files)
#
# Usage:
#   sudo bash ./scripts/mini-test.sh
# (root required to load the kernel module)

set -euo pipefail

# locate project root
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# create temp directory (auto-removed after test)
TMP_DIR="$(mktemp -d)"
LOG="$TMP_DIR/events.jsonl"           # alert log file
CONFIG="$TMP_DIR/kdiagd-test.json"    # test config file
DAEMON_PID=""                          # kdiagd PID

# cleanup — called at test end
# Registered via trap EXIT to ensure clean-up even on error.
cleanup() {
	if [ -n "$DAEMON_PID" ] && kill -0 "$DAEMON_PID" >/dev/null 2>&1; then
		kill -INT "$DAEMON_PID" >/dev/null 2>&1 || true
		wait "$DAEMON_PID" >/dev/null 2>&1 || true
	fi
	sudo rmmod kdiag >/dev/null 2>&1 || true
	rm -rf "$TMP_DIR"
}
trap cleanup EXIT  # run cleanup regardless of how the script exits

cd "$ROOT"

# ---- ① Generate test config ----
# Rule: any process with syscall latency > 1000ns triggers alert (threshold_count=1)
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

# ---- ② Load kernel module ----
sudo rmmod kdiag >/dev/null 2>&1 || true   # unload any previously loaded module
sudo insmod kernel/kdiag.ko                 # load the freshly built module

# ---- ③ Start daemon (background) ----
./user/kdiagd "$CONFIG" &
DAEMON_PID="$!"
sleep 1  # wait for daemon initialisation

# ---- ④ Send test event ----
# Send a 10ms (10000000ns) syscall latency event, well above the 1000ns threshold
sudo ./user/kdiagctl emit-test syscall 0 10000000 mini-test
sleep 1  # wait for multicast → receive → match → log write

# ---- ⑤ Stop daemon ----
kill -INT "$DAEMON_PID" >/dev/null 2>&1 || true
wait "$DAEMON_PID" >/dev/null 2>&1 || true
DAEMON_PID=""

# ---- ⑥ Verify result ----
if ! grep -q '"type":"alert"' "$LOG"; then
	echo 'mini test failed: no alert written'
	echo "--- log ---"
	cat "$LOG" || true
	exit 1
fi

echo 'mini test passed'
