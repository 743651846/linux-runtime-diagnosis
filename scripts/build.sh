#!/usr/bin/env bash
# ============================================================
# build.sh —— 一键构建脚本
# ============================================================
#
# 【用途】
# 先检查开发环境，然后编译全部组件。
#
# 【执行流程】
# 1. ./scripts/check-env.sh  — 检查编译依赖是否就绪
# 2. make all                 — 编译用户态 + 内核模块 + BPF
#
# 【使用方式】
#   bash ./scripts/build.sh

set -euo pipefail  # 严格模式：出错立即退出，未定义变量报错，管道错误传递

# 定位到项目根目录
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# ① 环境检查
./scripts/check-env.sh

# ② 全量编译
make all

echo 'build complete'
