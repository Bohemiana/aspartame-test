#!/usr/bin/env bash
# macOS 桌面版（Aspartame.app）。
#
# ⚠️ 必须在 Mac 上构建：Wails 的 macOS 后端需要 cgo + Cocoa，无法在 Linux/Windows 交叉编译
#（master-plan §8.10）。本阶段先出"最小可跑的 .app"；完整打包/图标/签名在 Stage 9。
#
# 环境变量：ASPARTAME_VERSION（默认 0.1.0-dev）、GOARCH（默认本机架构；可 arm64 / amd64）。
set -euo pipefail

if [ "$(uname -s)" != "Darwin" ]; then
  echo "错误：macOS 版必须在 Mac 上构建（cgo + Cocoa）。" >&2
  echo "见 master-plan §8.10；可把仓库同步到 Mac，或用 GitHub Actions macos-latest。" >&2
  exit 1
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" # aspartame-core/
root="$(cd "$here/.." && pwd)"
out="$root/dist/macos"

export PATH="$HOME/.local/opt/node/bin:$HOME/.local/opt/go/bin:$PATH"
export GOPROXY="${GOPROXY:-https://goproxy.cn,direct}"

version="${ASPARTAME_VERSION:-0.1.0-dev}"
commit="$(git -C "$root" rev-parse --short HEAD 2>/dev/null || echo none)"
date="$(date +%Y-%m-%dT%H:%M:%S%z)"

arch_env="${GOARCH:-}"
ldflags="-s -w -X main.version=$version -X main.commit=$commit -X main.date=$date"
# 默认把Potato 工具编进 app；ASPARTAME_NO_POTATO=1 可构建不带工具的版本。
tags=""
if [ "${ASPARTAME_NO_POTATO:-0}" = "1" ]; then tags="-tags nopotato"; fi

bash "$here/scripts/sync-ui.sh" --build
app="$out/Aspartame.app"
echo "==> 构建 Aspartame.app（version=$version commit=$commit）"
rm -rf "$app" "$out/Aspartame.app.tmp"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"

# 默认出通用二进制（arm64 + amd64，lipo 合并）；GOARCH 指定时只编该架构。
if [ -n "$arch_env" ]; then
  arches="$arch_env"
else
  arches="arm64 amd64"
fi

bins=()
for a in $arches; do
  bin="$out/Aspartame-$a"
  echo "==> 编译 $a"
  (cd "$root/aspartame-desktop" && CGO_ENABLED=1 GOOS=darwin GOARCH="$a" \
    go build $tags -trimpath -ldflags "$ldflags" -o "$bin" .)
  bins+=("$bin")
done

if [ "${#bins[@]}" -gt 1 ] && command -v lipo >/dev/null 2>&1; then
  echo "==> lipo 合并为通用二进制"
  lipo -create -output "$app/Contents/MacOS/Aspartame" "${bins[@]}"
else
  cp "${bins[0]}" "$app/Contents/MacOS/Aspartame"
fi
chmod +x "$app/Contents/MacOS/Aspartame"

cat >"$app/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Aspartame</string>
  <key>CFBundleDisplayName</key><string>Aspartame</string>
  <key>CFBundleIdentifier</key><string>com.aspartame.desktop</string>
  <key>CFBundleExecutable</key><string>Aspartame</string>
  <key>CFBundleVersion</key><string>${version}</string>
  <key>CFBundleShortVersionString</key><string>${version}</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF

# 本机临时签名（未签名时 Gatekeeper 更凶）；失败不阻断（正式签名/公证需要 Apple 开发者账号）。
codesign --force --deep --sign - "$app" 2>/dev/null || echo "（跳过临时签名）"

# 打 zip（ditto 保留扩展属性与签名信息，避免"已损坏"）
zip="$out/Aspartame-${version}-macos.zip"
rm -f "$zip" "$out"/Aspartame-*-*
ditto -c -k --sequesterRsrc --keepParent "$app" "$zip"

echo "==> 产物：$app"
echo "==> 分发包：$zip"
shasum -a 256 "$zip" 2>/dev/null || true
du -sh "$app" "$zip" 2>/dev/null || true
echo
echo "分发/首次打开（未签名/未公证时的 Gatekeeper 处理，master-plan §8.10）："
echo "  1) 右键 → 打开 → 再点「打开」（一次性放行）；或"
echo "  2) xattr -dr com.apple.quarantine /Applications/Aspartame.app"
echo "  3) 若提示'已损坏'：同上第 2 步（zip 传输丢失签名时用 ditto 解压）"
echo "正式签名/公证（可选，需 Apple 开发者账号）：codesign --sign 'Developer ID Application' + notarytool + staple"
