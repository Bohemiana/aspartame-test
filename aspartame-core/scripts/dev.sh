#!/usr/bin/env bash
# 开发模式一键起：Go 服务（7717，vite 的 /api 代理目标）+ vite dev server（5173）。
# Ctrl+C 一起停。等价于 master-plan §9.13 的手工两步。
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" # aspartame-core/
root="$(cd "$here/.." && pwd)"

export PATH="$HOME/.local/opt/node/bin:$HOME/.local/opt/go/bin:$PATH"
export GOPROXY="${GOPROXY:-https://goproxy.cn,direct}"

# go run 的信号转发不可靠（kill 父进程可能留下子进程），先构建再直接跑。
tmp="$(mktemp -d)"
(cd "$here" && go build -o "$tmp/aspartame" ./cmd/aspartame)

"$tmp/aspartame" serve --dev &
svc=$!

cleanup() {
  kill "${svc:-}" 2>/dev/null || true
  wait "${svc:-}" 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT INT TERM

cd "$root/aspartame-ui"
echo
echo "==> UI:  http://localhost:5173   （/api 代理 → http://127.0.0.1:7717）"
echo "==> 按 Ctrl+C 一起停止"
echo
npm run dev
