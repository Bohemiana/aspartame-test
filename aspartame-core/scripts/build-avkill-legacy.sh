#!/usr/bin/env bash
# 用 Go 1.20 构建 AVKill 目标端注入器，保证 PE 子系统版本为 6.01，
# 能在 Windows 7 / Server 2008 R2 上加载。
#
# 为什么不直接用仓库主工具链：Go 1.21+ 生成的 Windows PE 固定写
# MajorSubsystemVersion=10.0，2008 R2 的加载器会报 ERROR_BAD_EXE_FORMAT
# （“不是有效的 Win32 应用程序”）。Go 1.20 是最后一个支持 Win7/2008 R2 的版本。
#
# 用法（在任意目录）：
#   bash aspartame-core/scripts/build-avkill-legacy.sh
#
# 首次运行会下载 Go 1.20.14 到 ~/.cache/aspartame-go（可用
# ASPARTAME_LEGACY_GO_CACHE 覆盖）。构建产物直接覆盖
# internal/engine/avkill/assets/avkill.exe。
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" # aspartame-core/
version="1.20.14"
sys="$(uname -s)"
cpu="$(uname -m)"
case "$sys/$cpu" in
  Linux/x86_64) dist="linux-amd64" ;;
  Darwin/arm64) dist="darwin-arm64" ;;
  Darwin/x86_64) dist="darwin-amd64" ;;
  *)
    echo "错误：不支持的构建平台 $sys/$cpu（可在 Linux amd64 或 macOS 上运行）" >&2
    exit 1
    ;;
esac

cache="${ASPARTAME_LEGACY_GO_CACHE:-$HOME/.cache/aspartame-go}"
goroot="$cache/go$version-$dist"
if [ ! -x "$goroot/bin/go" ]; then
  echo "==> 下载 Go $version ($dist)"
  mkdir -p "$cache"
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  curl -fL --retry 3 -o "$tmp/go.tar.gz" "https://go.dev/dl/go$version.$dist.tar.gz"
  tar -xzf "$tmp/go.tar.gz" -C "$tmp"
  rm -rf "$goroot"
  mv "$tmp/go" "$goroot"
  rm -rf "$tmp"
  trap - EXIT
fi
echo "==> 使用 $("$goroot/bin/go" version)"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/tools/avkill" "$work/internal/engine/avkill/stub"
cp "$here/tools/avkill/main.go" "$work/tools/avkill/main.go"
cp "$here/internal/engine/avkill/stub/stub.go" "$work/internal/engine/avkill/stub/stub.go"
cat >"$work/go.mod" <<'EOF'
module aspartame

go 1.20

require golang.org/x/sys v0.15.0
EOF

export GOPROXY="${GOPROXY:-https://goproxy.cn,direct}"
(cd "$work" && \
  GO111MODULE=on GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
    "$goroot/bin/go" mod tidy && \
  GO111MODULE=on GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
    "$goroot/bin/go" build -trimpath -ldflags="-s -w" -o avkill.exe ./tools/avkill)

# 兜底校验：注入器必须是 amd64，且子系统主版本不能高于 6（6.1 = Win7/2008 R2）。
if command -v objdump >/dev/null 2>&1; then
  subsys="$(objdump -p "$work/avkill.exe" | awk '/MajorSubsystemVersion/{v=$2} END{print v}')"
  if [ -n "$subsys" ] && [ "$subsys" -gt 6 ]; then
    echo "错误：构建产物 MajorSubsystemVersion=$subsys，无法在 2008 R2 加载" >&2
    exit 1
  fi
fi
if command -v file >/dev/null 2>&1; then
  file "$work/avkill.exe"
fi

out="$here/internal/engine/avkill/assets/avkill.exe"
cp "$work/avkill.exe" "$out"
echo "==> 已更新 $out"
sha256sum "$out" 2>/dev/null || true
