# aspartame-desktop

Aspartame 的桌面壳（Wails v3，仅 Windows / macOS）。独立 Go module：`replace aspartame => ../aspartame-core`。

> 规划（唯一真源）：`../docs/superpowers/plans/2026-10-18-go-rewrite-master-plan.md`（§4.3 进程与端口模型、§8.10 跨平台构建）

## 它做什么

1. 进程内启动核心服务：`aspartame.Start(...)`，监听 `127.0.0.1:0`（端口由系统分配，**绝不写死**）；
2. 用系统 WebView 打开它（Windows=WebView2，macOS=WKWebView）；
3. 单实例（`com.aspartame.desktop`）、暗色标题栏、日志落盘（exe 旁 `aspartame-desktop.log`）、退出时优雅回收。

## 构建

```bash
# Windows exe（可在 Linux/WSL 交叉编译；无 cgo）——推荐走仓库脚本（会先构建并内嵌 UI）：
bash ../aspartame-core/scripts/build-windows.sh        # 产物：../dist/windows/aspartame.exe

# macOS .app（必须在 Mac 上；cgo + Cocoa）：
bash ../aspartame-core/scripts/build-macos.sh          # 产物：../dist/macos/Aspartame.app
```

**Linux 服务器版不需要本目录**：`aspartame-core` 的 `cmd/aspartame serve` 就是 Web 版，
不依赖 webkit2gtk / cgo（这也是本目录独立成 module 的原因）。
