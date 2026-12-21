# internal/assets 资源清单

> 本目录只放经 `go:embed` 固定进二进制的运行时资源（见 `assets.go`）。
> webshell / agent 模板真源已统一到 `internal/engine/generator/templates/`（由 `generator` 包单独 `go:embed`），
> 本目录不再保存 `shells/` 副本，避免两套模板漂移；旧 Java 工程 `aspartame-gui/`、`aspartame-web/`
> 下的 `resources/shells/` 仅作只读归档保留。

## 1. av/**（特征库）

| 文件 | 上游 | 用途 |
|---|---|---|
| `auto.json` | `aspartame-gui/src/main/resources/com/Aspartame/model/auto.json` | 杀软识别特征库（`util/AntivirusDetector`） |
| `cross_platform_software_processes.json` | 同目录 | 跨平台进程名特征库（`util/ProcessMatcher`） |

## 2. webui/dist/**（前端产物）

- 真源是 `aspartame-ui/`；由 `scripts/sync-ui.sh`（默认带 `--build`）把 `aspartame-ui/dist` 同步到这里。
- **整份 `dist/` 必须入库**（`index.html` + `assets/` + `icons/`）：Go 二进制内嵌的是这里的内容，
  只提交 `index.html` 会导致另一台机器 pull 后 JS/CSS 404，页面一直卡在启动画面。
- 前端改完后先 `bash aspartame-core/scripts/sync-ui.sh --build`，再把整个 `webui/dist/` 一起提交。

## 3. SHA-256（特征库）

```
2ea34a3af45e3deb0850a02c7b54ffa44398fce5345bfc898424407916d3e70f  av/auto.json
b9a88f3a5d1ae064cde503179b717e6f87180dca634d24e15142624b1904bc7f  av/cross_platform_software_processes.json
```
