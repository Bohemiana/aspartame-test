// Package assets 用 go:embed 把运行时资源钉进二进制：前端产物与特征库。
//
// 为什么必须内嵌：交付物是单文件（master-plan §4.2）——Windows exe / Linux 服务二进制
// 拷过去就能跑，不依赖任何外部目录。唯一例外是 --ui-dir（排障/便携覆盖，见 internal/api）。
//
// 资源真源与同步方式（明细见 MANIFEST.md）：
//
//	av/**            原样来自 aspartame-gui/src/main/resources/com/Aspartame/model/{auto.json,cross_platform_software_processes.json}
//	webui/dist/**    由 aspartame-ui 构建后经 scripts/sync-ui.sh 同步；index.html 与 assets 必须整份入库
//	                 （只提交 index.html 会导致换机器 pull 后 JS/CSS 404、页面卡在启动画面）
//
// webshell/agent 模板不再放在本目录：真源在 internal/engine/generator/templates/，
// 由 generator 包单独 go:embed，避免同一份模板再维护一份无人读取的副本。
package assets

import (
	"embed"
	"io/fs"
)

// FS 是全部内嵌资源的总根。
//
// 用 all: 前缀是为了把以 `_`/`.` 开头的文件也包含进来（vite 产物偶尔有），避免"本地能跑、CI 编译缺文件"。
//
//go:embed all:webui/dist all:av
var FS embed.FS

// WebUI 返回内嵌前端产物的根（等价于 vite 的 dist/ 目录）。
func WebUI() (fs.FS, error) { return fs.Sub(FS, "webui/dist") }

// AV 返回内嵌特征库根（杀软识别 auto.json / 跨平台进程库）。
func AV() (fs.FS, error) { return fs.Sub(FS, "av") }

// ReadAV 读取单个特征库文件，name 形如 "auto.json"。
func ReadAV(name string) ([]byte, error) { return FS.ReadFile("av/" + name) }
