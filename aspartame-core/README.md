# aspartame-core

Go 主模块：业务引擎 + HTTP 服务 + 内嵌 Web UI。（桌面壳在**同级目录** `../aspartame-desktop/`，是独立 Go module。）

> 规划 / 进度 / 决策 / 注意事项（唯一真源）：
> `../docs/superpowers/plans/2026-10-18-go-rewrite-master-plan.md`
>
> Stage 0 细化计划与验证记录：
> `../docs/superpowers/plans/2026-10-18-go-rewrite-stage0-bootstrap.md`
>
> Stage 1 细化计划与验证记录：
> `../docs/superpowers/plans/2026-10-18-go-rewrite-stage1-core-skeleton.md`

## 当前状态：Stage 1（核心骨架）进行中

已落地：`serve` 服务 + **本地 SQLite 数据层**（7 张表，列名对等 Java 版）+ **一次性令牌/Origin/Host 安全加固** +
卡片 `/api/shells` CRUD（只读列表已在 UI 接线）+ 设置读写 + **旧 Java 版数据迁移**（只读导入 + 自动备份）。

## 常用命令

```bash
export PATH="$HOME/.local/opt/node/bin:$HOME/.local/opt/go/bin:$PATH"   # WSL 环境
export GOPROXY=https://goproxy.cn,direct

go test ./...                        # 单元测试（含 assets 黄金资源哈希校验 / store / api 安全用例）
go run ./cmd/aspartame serve --dev   # 服务（7717，配 vite）
go run ./cmd/aspartame serve --print-token               # 前台起服务并打印访问令牌
go run ./cmd/aspartame migrate --from <旧库路径>          # 预览旧 Java 版数据
go run ./cmd/aspartame migrate --from <旧库路径> --import # 导入（先备份旧库）
go run ./cmd/aspartame version
```

从仓库根一次跑全套（Go ×2 模块 + 前端）：`make check`。

## 数据与安全（Stage 1 口径）

- 数据目录：Windows `%APPDATA%\Aspartame\`，Linux `~/.config/aspartame/`；`--data-dir` / `--portable` 可改；
  主库文件 `aspartame.db`（表：`aspartames` / `settings` / `rsa_keys` / `reverse_shell_history` / `app_kv` /
  `proxy_templates` / `db_connections` / 新增 `shell_sessions`）。
- 本地服务只绑回环 + **每次启动一次性令牌**（`?t=` 引导种 Cookie，脚本用 `X-Asp-Token` 头）+ Origin/Host 校验 +
  无 CORS 头；`/api/health` 免鉴权。详细威胁模型见 master-plan §8.12。
- 迁移只读旧库（`mode=ro`），导入前复制 `*.bak-YYYYMMDD-HHMMSS`，完成后写 `migrated_v1` 标记（幂等）。

## 目录

| 路径 | 内容 |
|---|---|
| `app.go` | 根包：桌面壳/嵌入方的统一入口（Start/BaseURL/Shutdown） |
| `cmd/aspartame/` | CLI：`serve`（= Linux Web 版）/ `version`；后续加 `probe`/`exec` |
| `internal/api/` | HTTP 层：路由、JSON 错误、中间件（安全头/日志/recover）、静态 UI |
| `internal/assets/` | go:embed 资源：`av/`（特征库）、`webui/dist/`（前端）；清单见 `MANIFEST.md`（壳模板真源在 `internal/engine/generator/templates/`） |
| `internal/engine/` | 业务引擎（对等 Java `service/`，Stage 2 起填充） |
| `internal/httpx/` | 统一 HTTP 客户端（超时/代理/charset/调试） |
| `internal/store/` | 本地 SQLite（schema 对等 Java 版，Stage 1） |
| `internal/model/` | 跨层数据结构 |
| `scripts/` | `dev.sh` / `sync-ui.sh` / `build-{windows,linux,macos}.sh` |

## 三端产物（同一套代码）

| 平台 | 产物 | 命令 |
|---|---|---|
| Windows | `aspartame.exe`（Wails GUI，可在 Linux 交叉编译） | `scripts/build-windows.sh` |
| Linux | `aspartame`（纯静态服务二进制 = Web 版） | `scripts/build-linux.sh` |
| macOS | `Aspartame.app`（必须在 Mac 上构建） | `scripts/build-macos.sh` |

UI 真源在 `../aspartame-ui/`；`scripts/sync-ui.sh --build` 把构建产物同步进 `internal/assets/webui/dist/` 供 `go:embed`。
**该目录整份入库**（`index.html` + `assets/` + `icons/`）：只提交 `index.html` 会让另一台机器 pull 后 JS/CSS 404、页面卡在启动画面。
