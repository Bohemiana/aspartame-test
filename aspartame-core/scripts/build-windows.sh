#!/usr/bin/env bash
# Windows 桌面版：单文件 aspartame.exe（Wails 壳 + go:embed 内嵌 UI）。
# 可在 Linux 上交叉编译（Wails 在 Windows 走 WebView2，无 cgo；master-plan §8.10）。
#
# 产物（仓库根 dist/windows/）：
#   aspartame.exe        GUI，双击即用（-H=windowsgui，无控制台窗口）
#   aspartame-debug.exe  同款但保留控制台输出，排错用
#
# 环境变量：ASPARTAME_VERSION（默认 0.1.0-dev）、GOARCH（默认 amd64）。
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" # aspartame-core/
root="$(cd "$here/.." && pwd)"
out="$root/dist/windows"

export PATH="$HOME/.local/opt/node/bin:$HOME/.local/opt/go/bin:$PATH"
export GOPROXY="${GOPROXY:-https://goproxy.cn,direct}"

version="${ASPARTAME_VERSION:-0.1.0-dev}"
commit="$(git -C "$root" rev-parse --short HEAD 2>/dev/null || echo none)"
date="$(date +%Y-%m-%dT%H:%M:%S%z)"
arch="${GOARCH:-amd64}"
ldflags="-s -w -X main.version=$version -X main.commit=$commit -X main.date=$date"
# 默认把Potato 工具与 mimikatz 编进 exe；以下环境变量可裁剪：
#   ASPARTAME_NO_POTATO=1    不内置Potato 工具（-tags nopotato）
#   ASPARTAME_NO_MIMIKATZ=1  不内置 mimikatz（-tags nomimikatz，仍可在常用工具导入）
tags=""
potato_off=0
mimi_off=0
add_tag() { if [ -z "$tags" ]; then tags="-tags $1"; else tags="$tags,$1"; fi; }
if [ "${ASPARTAME_NO_POTATO:-0}" = "1" ]; then potato_off=1; add_tag nopotato; fi
if [ "${ASPARTAME_NO_MIMIKATZ:-0}" = "1" ]; then mimi_off=1; add_tag nomimikatz; fi

bash "$here/scripts/sync-ui.sh" --build

mkdir -p "$out"
# 默认构建是单文件，清掉旧版旁置工具；nopotato 构建保留用户自己放的 tools/。
if [ "$potato_off" = "0" ]; then
  rm -rf "$out/tools"
fi
echo "==> 交叉编译 Windows exe（GOARCH=$arch version=$version commit=$commit）"
(cd "$root/aspartame-desktop" && CGO_ENABLED=0 GOOS=windows GOARCH="$arch" \
  go build $tags -trimpath -ldflags "-H=windowsgui $ldflags" -o "$out/aspartame.exe" .)
(cd "$root/aspartame-desktop" && CGO_ENABLED=0 GOOS=windows GOARCH="$arch" \
  go build $tags -trimpath -ldflags "$ldflags" -o "$out/aspartame-debug.exe" .)

echo "==> 产物："
ls -la "$out"
sha256sum "$out"/*.exe
echo
echo "单文件产物：把 dist/windows/aspartame.exe 拷到 Windows 任意目录，双击即用（UI 和Potato 工具均已内嵌）。"
if [ "$potato_off" = "1" ]; then
  echo "本次为 nopotato 构建：Potato 工具需另放到数据目录 tools/potato/ 或旁置目录。"
fi
if [ "$mimi_off" = "1" ]; then
  echo "本次为 nomimikatz 构建：mimikatz 需在「常用工具」里手动导入。"
fi
echo "旧 Java 版数据迁移：把旧 database.db 放到 exe 同目录再双击（自动导入并备份），"
echo "或在命令行执行：aspartame-desktop.exe --migrate-from <旧库路径>"
