#!/usr/bin/env bash
# 构建期编译执行器池（开发/CI 机器需要 JDK 8+ 与 .NET Framework csc；运行侧零依赖）。
set -euo pipefail
cd "$(dirname "$0")"
JAVAC="${ASPARTAME_JAVAC:-javac}"
CSC="${ASPARTAME_CSC:-csc}"

rm -rf classes && mkdir -p classes

echo "==> JSP 引擎/op ($("$JAVAC" -version 2>&1 | head -1))"
# 字节码基线固定 Java 6 (major 50)：Java 6~25 的 JVM 都能加载，
# 覆盖 WebLogic 10.3 等跑在 Java 6/7 上的老容器。源码必须只用 Java 6 API。
# 注意：只有 JDK 8 及更早的 javac 支持 -target 1.6（JDK 12+ 已移除）。
"$JAVAC" -encoding UTF-8 -source 1.6 -target 1.6 -g:none -proc:none -d classes src/*.java

echo "==> .NET 程序集（Ae + op）"
"$CSC" /nologo /target:library /optimize+ /r:System.dll /r:System.Core.dll \
  /out:classes/DotnetExec.dll src/dotnet/DotnetExec.cs

echo "jpsexec: $(ls classes | wc -l) 个产物已生成"
