#!/usr/bin/env bash
# 字节级对齐校验：aspartame-gui 的 Java CodeGen vs Go 的 internal/engine/csgen。
#
# 为什么需要：ASPX/ASHX/ASMX 的隧道模板（ECDH/MAGIC）会在目标端对 C# 源码做字符串替换
# （`s.Replace("public static void run(HttpResponse r)", …)`、按 "\n  }\n}" 找结尾等），
# 因此 Go 生成的源码必须与 Java 逐字节一致。WSL 里通常没有 JDK，本脚本在有 JDK 的机器上跑
# （例如你的 Windows：装了 JDK8 就能跑；Git Bash / WSL 均可，只要 javac/java 在 PATH）。
#
# 用法：
#   bash aspartame-core/scripts/verify-csgen-vs-java.sh
#
# 退出码：0 = 完全一致；1 = 有差异（会打印 diff）。
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" # aspartame-core/
root="$(cd "$here/.." && pwd)"
gui="$root/aspartame-gui/src/main/java"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

export PATH="$HOME/.local/opt/go/bin:$PATH"
export GOPROXY="${GOPROXY:-https://goproxy.cn,direct}"

if ! command -v javac >/dev/null 2>&1; then
  echo "错误：没有 javac。请在装了 JDK 的机器/终端里跑本脚本（Windows 侧 JDK8 即可）。" >&2
  exit 2
fi

echo "==> 编译 Java CodeGen（只取四个自包含类）"
mkdir -p "$work/classes"
javac -encoding UTF-8 -d "$work/classes" \
  "$gui/com/Aspartame/service/generator/AspxCodeGen.java" \
  "$gui/com/Aspartame/service/generator/AshxCodeGen.java" \
  "$gui/com/Aspartame/service/generator/AsmxCodeGen.java" \
  "$gui/com/Aspartame/service/generator/CsSourceEncoder.java" \
  "$here/scripts/java-diff/csgendiff/Main.java"

echo "==> Java 侧输出"
java -cp "$work/classes" csgendiff.Main > "$work/java.txt"

echo "==> Go 侧输出"
(cd "$here" && go run -tags diffharness ./scripts/java-diff) > "$work/go.txt"

echo "==> diff"
if diff -u "$work/java.txt" "$work/go.txt" > "$work/diff.txt"; then
  echo "✅ 字节级一致（Java ↔ Go）"
  wc -c "$work/java.txt" | awk '{print "   对比体积: " $1 " 字节"}'
else
  echo "❌ 有差异（前 200 行）:" >&2
  head -200 "$work/diff.txt" >&2
  echo >&2
  echo "提示：差异通常是缩进/换行/转义漂移；请对照 codegen 模板修正 Go 侧（不要改 Java 侧）。" >&2
  exit 1
fi
