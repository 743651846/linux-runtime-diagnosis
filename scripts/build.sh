#!/usr/bin/env bash
# ============================================================
# build.sh — one-command build script
# ============================================================
#
# Checks the dev environment, then builds all components.
#
# Flow:
# 1. ./scripts/check-env.sh  — verify build dependencies
# 2. make all                 — compile user-space + kernel module + BPF
#
# Usage:
#   bash ./scripts/build.sh

set -euo pipefail  # strict mode: exit on error, undefined var, pipe failure

# locate project root
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# ① Environment check
./scripts/check-env.sh

# ② Full build
make all

echo 'build complete'
