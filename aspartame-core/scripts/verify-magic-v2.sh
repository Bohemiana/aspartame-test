#!/usr/bin/env bash
# MAGIC v2 互操作验证：
#   1) 本机有 php + bcmath + openssl 时，自动生成 PHP 壳并用 php -S 跑握手 + 3 条命令；
#   2) 通过环境变量接入已部署的 JSP/ASPX/ASHX/ASMX/ASP 壳，各跑握手 + 3 条命令。
#
# 用法：
#   bash aspartame-core/scripts/verify-magic-v2.sh
#   MAGIC_V2_JSP_URL=http://host/a.jsp MAGIC_V2_JSP_KEY=... MAGIC_V2_JSP_PRIME=... \
#     bash aspartame-core/scripts/verify-magic-v2.sh
#
# ASP 额外需要 MAGIC_V2_ASP_ROOT（32 字节链根 hex，必须与服务器副文件一致）。
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" # aspartame-core/
core="$here"
export PATH="$HOME/.local/go/bin:$HOME/.local/opt/go/bin:$PATH"

echo "==> MAGIC v2 互操作（PHP 自动 + 环境变量目标）"
cd "$core"
go test ./internal/engine/proto/magic -run 'TestMagicV2(PHPInterop|InteropFromEnv)$' -count=1 -v
