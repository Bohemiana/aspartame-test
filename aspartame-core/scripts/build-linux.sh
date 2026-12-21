#!/usr/bin/env bash
# Linux 服务版（= Web 版）：纯 Go 静态单文件，无 GUI、无 cgo（master-plan §4.1）。
#
# 部署：scp dist/linux/aspartame user@server:/usr/local/bin/
#       aspartame --addr 0.0.0.0:9876 --data-dir /var/lib/aspartame
#
# 环境变量：ASPARTAME_VERSION（默认 0.1.0-dev）、GOARCH（默认 amd64）。
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" # aspartame-core/
root="$(cd "$here/.." && pwd)"
out="$root/dist/linux"

export PATH="$HOME/.local/opt/node/bin:$HOME/.local/opt/go/bin:$PATH"
export GOPROXY="${GOPROXY:-https://goproxy.cn,direct}"

version="${ASPARTAME_VERSION:-0.1.0-dev}"
commit="$(git -C "$root" rev-parse --short HEAD 2>/dev/null || echo none)"
date="$(date +%Y-%m-%dT%H:%M:%S%z)"
arch="${GOARCH:-amd64}"
ldflags="-s -w -X main.version=$version -X main.commit=$commit -X main.date=$date"
# 默认把Potato 工具编进二进制；ASPARTAME_NO_POTATO=1 可构建不带工具的版本。
tags=""
if [ "${ASPARTAME_NO_POTATO:-0}" = "1" ]; then tags="-tags nopotato"; fi

bash "$here/scripts/sync-ui.sh" --build

mkdir -p "$out"
echo "==> 编译 Linux 静态二进制（GOARCH=$arch version=$version commit=$commit）"
(cd "$here" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
  go build $tags -trimpath -ldflags "$ldflags" -o "$out/aspartame" ./cmd/aspartame)

file "$out/aspartame" || true

# 打 tar.gz 分发包（二进制 + systemd unit 模板 + 部署说明）
pkgdir="$out/aspartame-${version}-linux-${arch}"
rm -rf "$pkgdir"
mkdir -p "$pkgdir"
cp "$out/aspartame" "$pkgdir/"
if [ -f "$here/scripts/systemd/aspartame.service" ]; then
  cp "$here/scripts/systemd/aspartame.service" "$pkgdir/"
fi
cat >"$pkgdir/README.txt" <<TXT
Aspartame ${version} (linux/${arch})
====================================
1. 部署二进制：
     sudo cp aspartame /usr/local/bin/
     sudo mkdir -p /var/lib/aspartame
2. 直接运行（前台）：
     sudo aspartame --addr 0.0.0.0:9876 --data-dir /var/lib/aspartame
   不写 --data-dir 时：数据目录 = 程序所在目录（aspartame.db / logs / tools / cache 都在那里）。
   绑非回环地址会强制密码登录：首次启动的随机密码打印在终端一次（登录后可在界面右上角「登录与安全」修改）。
   忘了密码：sudo aspartame --reset-password --addr 0.0.0.0:9876 --data-dir /var/lib/aspartame
   （也可先 export ASPARTAME_PASSWORD=新密码 再 --reset-password）
3. 常驻（systemd）：
     sudo cp aspartame.service /etc/systemd/system/
     sudo systemctl daemon-reload && sudo systemctl enable --now aspartame
     journalctl -u aspartame -f
   首次密码看服务日志：journalctl -u aspartame | grep 首次登录密码
   （或用上面第 2 步前台跑一次拿密码；也可用 ASPARTAME_PASSWORD 环境变量预置）
4. 反代 TLS（nginx/caddy）注意：终端 WebSocket 需要透传 Upgrade 头。
5. Potato 提权工具已编进二进制，首次使用时自动释放到数据目录 tools/potato/；
   不需要额外的 tools/ 目录。若需替换版本，可在页面导入或放到
   /usr/share/aspartame/tools/potato/。
6. 旧 Java 版数据：把旧 database.db 放进数据目录（或 /usr/local/bin、工作目录），
   登录后右上角「旧版数据迁移」一键导入（自动备份，只读旧库）。
TXT
tar -C "$out" -czf "$out/aspartame-${version}-linux-${arch}.tar.gz" "aspartame-${version}-linux-${arch}"
rm -rf "$pkgdir"

ls -la "$out"
sha256sum "$out"/aspartame "$out"/aspartame-*.tar.gz
echo
echo "单文件部署：拷到服务器后 ./aspartame --addr 0.0.0.0:9876 --data-dir /var/lib/aspartame"
echo "分发包：dist/linux/aspartame-${version}-linux-${arch}.tar.gz（含 systemd unit 模板 + README）"
echo "鉴权：只绑回环=一次性令牌（--print-token 可直开浏览器）；绑非回环=强制密码登录（首次密码默认打印一次，--reset-password 可重置）"
echo "桌面/本地用法：令牌只存内存、不落盘；服务版登录会话默认 12 小时，可在界面「登录与安全」里改"
