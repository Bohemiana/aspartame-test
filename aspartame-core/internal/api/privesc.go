// privesc.go 是"提权信息收集"接口（PEASS-ng）。
//
// 任务在后台执行：start 只负责下载/上传/启动脚本并立刻返回 jobId，
// 前端轮询 status 获取阶段与最终输出。这样 linpeas/winPEAS 跑几分钟也不会
// 被浏览器或 HTTP 连接超时打断。

package api

import (
	"time"
)

const (
	privescStageQueued     = "queued"
	privescStageDetecting  = "detecting"
	privescStageDownload   = "downloading"
	privescStageUploading  = "uploading"
	privescStageStarting   = "starting"
	privescStageRunning    = "running"
	privescStageDone       = "done"
	privescStageFailed     = "failed"
	maxPrivescOutput       = 8 << 20
	maxPrivescJobs         = 30
	privescRemoteDirMaxLen = 4096

	// 运行中实时回显的尾部大小（首次播种用；Linux 用 tail -c，只回传最近 256KB）。
	privescPartialBytes = 256 << 10
	// 播种后每次增量读取的块大小：只把新写出的内容追加到本地缓冲，
	// 不再每轮重传整个 256KB 尾部窗口（那是“同样几千行反复刷新”的根源）。
	privescDeltaBytes = 64 << 10
	// 两次实时回显之间的最小间隔，避免每 2-3 秒轮询都去目标端 tail。
	privescPartialEvery = 5 * time.Second
	// 两次存活探测之间的最小间隔：done 标记还没出现时判断脚本是否已异常退出。
	privescAliveEvery = 10 * time.Second
	// done 标记存在性的检查节流：每轮必做的一次远端往返，而前端 3s 就 poll 一次。
	privescDoneEvery = 5 * time.Second

	// 软超时：超过后自动停止远端脚本并保留已生成的部分结果。
	// superfast 应该几分钟内结束；普通 fast 给足 15 分钟；完整 -a 最慢 45 分钟。
	privescQuickRunLimit = 10 * time.Minute
	privescFastRunLimit  = 15 * time.Minute
	privescFullRunLimit  = 45 * time.Minute
)
