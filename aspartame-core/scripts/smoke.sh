#!/usr/bin/env bash
# Aspartame 一键冒烟（Linux 服务版；Stage 9 验收辅助，对等 master-plan §8.12 验收命令 + §8.11 登录）
#
# 用法：
#   bash scripts/smoke.sh [二进制路径]        # 默认 dist/linux/aspartame
#   KEEP=1 bash scripts/smoke.sh              # 保留临时数据目录（排障）
#
# 覆盖（无需靶机、纯本地）：
#   A. 启动/健康检查/静态 UI/版本
#   B. 令牌模式（回环）：无令牌 401 / 令牌 200 / 伪造 Origin 403 / 伪造 Host 403 / health 200
#   C. 密码登录模式（--force-login）：未登录 401 / 登录 200 / 带会话 200 / 错密码 401 /
#      连错 5 次后 429 / 改密码后旧密码失效 / 退出后 401 / --reset-password + ASPARTAME_PASSWORD 生效
#   D. 设置与代理模板（GL2/GL3）：settings 读写落库 / 代理模板增改删 + 重名拒绝
# 退出码 0 = 全过；非 0 = 有失败（明细见输出）。
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" # aspartame-core/
root="$(cd "$here/.." && pwd)"
bin="${1:-$root/dist/linux/aspartame}"

if [ ! -x "$bin" ]; then
  echo "找不到可执行文件：$bin（先跑 scripts/build-linux.sh，或把路径当第一个参数传入）" >&2
  exit 2
fi

tmp="$(mktemp -d /tmp/aspartame-smoke.XXXXXX)"
pids=()
cleanup() {
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done
  if [ "${KEEP:-0}" = "1" ]; then echo "（KEEP=1：临时目录保留在 $tmp）"; else rm -rf "$tmp"; fi
}
trap cleanup EXIT

pass=0; fail=0
check() { # check <名称> <期望> <实际>
  if [ "$2" = "$3" ]; then
    printf '  ✔ %-38s %s\n' "$1" "$3"
    pass=$((pass + 1))
  else
    printf '  ✘ %-38s 期望 %s，实际 %s\n' "$1" "$2" "$3"
    fail=$((fail + 1))
  fi
}

wait_ready() { # wait_ready <base> [超时秒]
  local base="$1" tries="${2:-50}"
  for _ in $(seq 1 "$tries"); do
    if curl -s -o /dev/null "$base/api/health"; then return 0; fi
    sleep 0.2
  done
  return 1
}

start_serve() { # start_serve <日志文件> <data-dir> [额外参数…]；回显 pid
  local log="$1" data="$2"; shift 2
  "$bin" serve --addr "127.0.0.1:$PORT" --data-dir "$data" --quiet "$@" >"$log" 2>&1 &
  echo $!
}

PORT=$((21000 + RANDOM % 20000))
B="http://127.0.0.1:$PORT"
echo "== Aspartame 冒烟：$bin（端口 $PORT，数据目录 $tmp）"

# ---------- A. 令牌模式（回环默认） ----------
echo "A. 令牌模式"
log="$tmp/token.log"
pid="$(start_serve "$log" "$tmp/data-token" --print-token)"; pids+=("$pid")
if ! wait_ready "$B"; then echo "服务未就绪："; cat "$log"; exit 1; fi
TOKEN="$(grep -oP '访问令牌：\K\S+' "$log" | head -1)"

check "health 免鉴权" 200 "$(curl -s -o /dev/null -w '%{http_code}' "$B/api/health")"
check "静态 UI 无令牌 → 401（令牌模式）" 401 "$(curl -s -o /dev/null -w '%{http_code}' "$B/")"
check "?t= 引导 → 302 并种 Cookie" 302 "$(curl -s -o /dev/null -w '%{http_code}' -c "$tmp/jar-t" "$B/?t=$TOKEN")"
check "引导后带 Cookie 打开 UI → 200" 200 "$(curl -s -b "$tmp/jar-t" -o /dev/null -w '%{http_code}' "$B/")"
check "version 接口（带令牌）" 200 "$(curl -s -o /dev/null -w '%{http_code}' -H "X-Asp-Token: $TOKEN" "$B/api/version")"
check "[§8.12-1] 无令牌 → 401" 401 "$(curl -s -o /dev/null -w '%{http_code}' "$B/api/shells")"
check "[§8.12-2] 带令牌 → 200" 200 "$(curl -s -o /dev/null -w '%{http_code}' -H "X-Asp-Token: $TOKEN" "$B/api/shells")"
check "[§8.12-3] 伪造 Origin → 403" 403 "$(curl -s -o /dev/null -w '%{http_code}' -H 'Origin: http://evil.example' -H "X-Asp-Token: $TOKEN" "$B/api/shells")"
check "[§8.12-4] 伪造 Host → 403" 403 "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: evil.example' -H "X-Asp-Token: $TOKEN" "$B/api/shells")"
kill "$pid" 2>/dev/null || true

# ---------- B. 密码登录模式 ----------
echo "B. 密码登录模式（--force-login）"
log2="$tmp/login.log"
pid2="$(start_serve "$log2" "$tmp/data-login" --force-login)"; pids+=("$pid2")
if ! wait_ready "$B"; then echo "服务未就绪："; cat "$log2"; exit 1; fi
PW="$(grep -oP '首次登录密码：\K\S+' "$log2" | head -1)"
[ -n "$PW" ] && check "首次启动打印随机密码（16 位）" 16 "${#PW}" || check "首次启动打印随机密码（16 位）" 16 0

J="$tmp/jar"; NOPW="$tmp/nojar"
check "未登录：status.required=true" true "$(curl -s "$B/api/auth/status" | grep -o '"required":true' | head -1 | cut -d: -f2)"
check "未登录：/api/shells → 401" 401 "$(curl -s -o /dev/null -w '%{http_code}' "$B/api/shells")"
check "未登录：静态 UI 仍可加载" 200 "$(curl -s -o /dev/null -w '%{http_code}' "$B/")"
check "错密码 → 401" 401 "$(curl -s -o /dev/null -w '%{http_code}' -X POST -d '{"password":"wrong-pw"}' "$B/api/auth/login")"
check "对密码 → 200（种 Cookie）" 200 "$(curl -s -c "$J" -o /dev/null -w '%{http_code}' -X POST -d "{\"password\":\"$PW\"}" "$B/api/auth/login")"
check "带会话 → /api/shells 200" 200 "$(curl -s -b "$J" -o /dev/null -w '%{http_code}' "$B/api/shells")"
check "改密码（原密码错）→ 401" 401 "$(curl -s -b "$J" -o /dev/null -w '%{http_code}' -X POST -d '{"oldPassword":"bad","newPassword":"smoke-new-1234"}' "$B/api/auth/password")"
check "改密码（正确）→ 200" 200 "$(curl -s -b "$J" -o /dev/null -w '%{http_code}' -X POST -d "{\"oldPassword\":\"$PW\",\"newPassword\":\"smoke-new-1234\",\"ttlHours\":24}" "$B/api/auth/password")"
check "退出 → 200" 200 "$(curl -s -b "$J" -c "$J" -o /dev/null -w '%{http_code}' -X POST -d '{}' "$B/api/auth/logout")"
check "退出后 → 401" 401 "$(curl -s -b "$J" -o /dev/null -w '%{http_code}' "$B/api/shells")"
check "旧密码登录 → 401" 401 "$(curl -s -o /dev/null -w '%{http_code}' -X POST -d "{\"password\":\"$PW\"}" "$B/api/auth/login")"
check "新密码登录 → 200" 200 "$(curl -s -c "$J" -o /dev/null -w '%{http_code}' -X POST -d '{"password":"smoke-new-1234"}' "$B/api/auth/login")"
for i in 1 2 3 4 5; do curl -s -o /dev/null -X POST -d '{"password":"wrong-pw"}' "$B/api/auth/login"; done
check "连错 5 次后 → 429" 429 "$(curl -s -o /dev/null -w '%{http_code}' -X POST -d '{"password":"smoke-new-1234"}' "$B/api/auth/login")"
kill "$pid2" 2>/dev/null || true

# ---------- C. 重置密码（--reset-password + ASPARTAME_PASSWORD） ----------
echo "C. 锁死自救（--reset-password + ASPARTAME_PASSWORD）"
log3="$tmp/reset.log"
ASPARTAME_PASSWORD=smoke-reset-999 "$bin" serve --addr "127.0.0.1:$PORT" --data-dir "$tmp/data-login" --quiet --force-login --reset-password >"$log3" 2>&1 &
pid3=$!; pids+=("$pid3")
wait_ready "$B" || { echo "服务未就绪："; cat "$log3"; exit 1; }
check "重置后旧密码 → 401" 401 "$(curl -s -o /dev/null -w '%{http_code}' -X POST -d '{"password":"smoke-new-1234"}' "$B/api/auth/login")"
check "重置后新密码 → 200" 200 "$(curl -s -c "$tmp/jar3" -o /dev/null -w '%{http_code}' -X POST -d '{"password":"smoke-reset-999"}' "$B/api/auth/login")"
kill "$pid3" 2>/dev/null || true

# ---------- D. 设置与代理模板（GL2/GL3） ----------
echo "D. 设置与代理模板（GL2/GL3）"
log4="$tmp/settings.log"
pid4="$(start_serve "$log4" "$tmp/data-settings" --print-token)"; pids+=("$pid4")
if ! wait_ready "$B"; then echo "服务未就绪："; cat "$log4"; exit 1; fi
TOKEN4="$(grep -oP '访问令牌：\K\S+' "$log4" | head -1)"
H4=(-H "X-Asp-Token: $TOKEN4")
check "设置默认值可读（zoom_scale=1）" 1 "$(curl -s "${H4[@]}" "$B/api/settings" | grep -o '"zoom_scale":[0-9.]*' | head -1 | cut -d: -f2)"
check "保存设置 → 200" 200 "$(curl -s "${H4[@]}" -o /dev/null -w '%{http_code}' -X POST -d '{"zoom_scale":1.25,"ping_targets":"1.1.1.1","dns_targets":"example.com","splash_enabled":false,"splash_image_path":"/x.png"}' "$B/api/settings")"
check "设置落库（zoom_scale=1.25）" 1.25 "$(curl -s "${H4[@]}" "$B/api/settings" | grep -o '"zoom_scale":[0-9.]*' | head -1 | cut -d: -f2)"
check "设置落库（splash_enabled=false）" false "$(curl -s "${H4[@]}" "$B/api/settings" | grep -o '"splash_enabled":[a-z]*' | head -1 | cut -d: -f2)"
check "代理模板：新增 → 200" 200 "$(curl -s "${H4[@]}" -o /dev/null -w '%{http_code}' -X POST -d '{"name":"smoke 内网代理","host":"10.0.0.1","port":"8080"}' "$B/api/proxy-templates")"
check "代理模板：重名 → 400" 400 "$(curl -s "${H4[@]}" -o /dev/null -w '%{http_code}' -X POST -d '{"name":"smoke 内网代理","host":"10.0.0.2","port":"1080"}' "$B/api/proxy-templates")"
TPL_ID="$(curl -s "${H4[@]}" "$B/api/proxy-templates" | grep -o '"id":[0-9]*' | head -1 | cut -d: -f2)"
check "代理模板：更新 → 200" 200 "$(curl -s "${H4[@]}" -o /dev/null -w '%{http_code}' -X PUT -d "{\"id\":$TPL_ID,\"name\":\"smoke 内网代理\",\"host\":\"10.0.0.9\",\"port\":\"1080\"}" "$B/api/proxy-templates")"
check "代理模板：更新已生效" 10.0.0.9 "$(curl -s "${H4[@]}" "$B/api/proxy-templates" | grep -o '"host":"[^"]*"' | head -1 | cut -d'"' -f4)"
check "代理模板：删除 → 200" 200 "$(curl -s "${H4[@]}" -o /dev/null -w '%{http_code}' -X DELETE "$B/api/proxy-templates?id=$TPL_ID")"
check "代理模板：删除后为空" 1 "$(curl -s "${H4[@]}" "$B/api/proxy-templates" | grep -c '"templates":\[\]')"
kill "$pid4" 2>/dev/null || true

# ---------- 汇总 ----------
echo
echo "== 冒烟结果：通过 $pass 项，失败 $fail 项"
[ "$fail" -eq 0 ] && echo "全过 ✔" || echo "有失败 ✘（用 KEEP=1 保留现场排障）"
exit "$fail"
