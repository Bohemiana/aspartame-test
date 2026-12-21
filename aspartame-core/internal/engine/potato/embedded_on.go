//go:build !nopotato

package potato

import "embed"

// bundledFS 是构建期打包的Potato 工具（assets/*.exe）。
//
// 默认编进主程序，发行时只需要一个可执行文件；运行时由 SyncBundled 释放到
// <data-dir>/tools/potato/。如果担心杀软对主程序整体误报，可用
//
//	go build -tags nopotato ...
//
// 构建不带内置工具的版本，再按旧方式把 exe 放到数据目录或旁置 tools/potato/。
//
//go:embed all:assets
var bundledFS embed.FS
