#!/usr/bin/env bash
# 把 aspartame-ui 的构建产物同步进 aspartame-core/internal/assets/webui/dist ——
# 那是 go:embed 的运行时真源（单文件交付靠它，master-plan §4.2）。
#
# 用法（从任何目录）：
#   bash aspartame-core/scripts/sync-ui.sh           # 只用现有 dist/（要求先 npm run build）
#   bash aspartame-core/scripts/sync-ui.sh --build   # 先构建前端再同步
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" # aspartame-core/
root="$(cd "$here/.." && pwd)"
ui="$root/aspartame-ui"
dst="$here/internal/assets/webui/dist"

export PATH="$HOME/.local/opt/node/bin:$HOME/.local/opt/go/bin:$PATH"

if [ "${1:-}" = "--build" ]; then
  echo "==> 构建前端（$ui）"
  (cd "$ui" && npm run build)
fi

if [ ! -f "$ui/dist/index.html" ]; then
  echo "错误：找不到 $ui/dist/index.html" >&2
  echo "请先 cd aspartame-ui && npm run build，或本脚本加 --build" >&2
  exit 1
fi

echo "==> 同步 $ui/dist → $dst"

# 先同步到临时目录，校验通过后再替换 dst。
# dst 现在是入库目录，构建/复制失败时不能把仓库里的产物提前删掉。
tmp="$dst.tmp.$$"
trap 'rm -rf "$tmp"' EXIT
rm -rf "$tmp"
mkdir -p "$tmp"
cp -R "$ui/dist/." "$tmp/"

# 生成物统一用 LF：Windows 上 npm build 默认写 CRLF，会让入库的 index.html
# 每次同步都产生无意义的换行符 diff。
find "$tmp" -type f \( -name '*.html' -o -name '*.js' -o -name '*.css' -o -name '*.svg' \) \
  -exec sed -i.bak 's/\r//g' {} +
find "$tmp" -type f -name '*.bak' -delete

# 兜底：go:embed 缺少 index.html 会直接编译失败
test -f "$tmp/index.html"

# 一致性校验：index.html 引用的 /assets/* 必须真实存在。
# index.html 与 assets/ 不是同一次构建的产物时，二进制照样编得出来，但浏览器会
# 把 404 回退的 HTML 当模块解析 → 白屏，日志里只剩一个可疑的 200。
missing=0
while IFS= read -r ref; do
  [ -n "$ref" ] || continue
  if [ ! -f "$tmp/${ref#/}" ]; then
    echo "错误：index.html 引用了不存在的资源：$ref" >&2
    missing=1
  fi
done < <(grep -oE '(src|href)="/assets/[^"]+"' "$tmp/index.html" | sed -E 's/^[^"]*"//; s/"$//' || true)
if [ "$missing" -ne 0 ]; then
  echo "错误：前端产物不完整，拒绝同步（请重新 npm run build）" >&2
  exit 1
fi

rm -rf "$dst"
mv "$tmp" "$dst"

echo "==> 完成：$(find "$dst" -type f | wc -l) 个文件"
echo "==> 提醒：webui/dist 是入库目录，提交时请把 index.html + assets/ + icons/ 一起提交"
