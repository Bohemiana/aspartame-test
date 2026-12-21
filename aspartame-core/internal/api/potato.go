// potato.go 是 Windows Potato 家族提权接口。
//
// 流程：探测环境 → 上传工具 + 批处理 → 以 SYSTEM 拉起批处理 → 读回 whoami 验证
// → 可选把 IIS 应用池改成 LocalSystem 并回收（现有 webshell 变 SYSTEM）
// → 可选生成一个新的高权限 webshell 并自动建卡
// → 已提权后可走 /api/potato/console 持续执行命令（复用终端 cwd，不重跑 Potato）。
//
// 与 PEASS 提权一样，长任务放后台 goroutine，前端轮询 status；
// 单次高权限命令（exec）是同步短任务；提权后的持续控制台（console）直接走当前卡片。

package api

import (
	"time"
)

const (
	potatoStageQueued     = "queued"
	potatoStageDetecting  = "detecting"
	potatoStageUploading  = "uploading"
	potatoStageRunning    = "running"
	potatoStageVerifying  = "verifying"
	potatoStagePersisting = "persisting"
	potatoStageCreating   = "creating"
	potatoStageDone       = "done"
	potatoStageFailed     = "failed"

	potatoMaxJobs      = 30
	potatoJobTimeout   = 8 * time.Minute
	potatoToolTimeout  = 120 * time.Second
	potatoPersistWait  = 60 * time.Second
	potatoExecWait     = 45 * time.Second
	potatoMaxAssetSize = 32 << 20
)
