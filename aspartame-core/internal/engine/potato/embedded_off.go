//go:build nopotato

package potato

import "embed"

// bundledFS 在 nopotato 构建下为空：SyncBundled 会跳过内置资源，
// 只从数据目录/旁置目录读取工具。
var bundledFS embed.FS
