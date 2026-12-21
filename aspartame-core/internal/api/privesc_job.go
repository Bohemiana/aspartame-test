package api

import (
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type privescRequest struct {
	Name    string `json:"name"`
	Dir     string `json:"dir"`
	Lite    bool   `json:"lite"`    // Windows：使用 winPEAS.bat（体积小）
	Full    bool   `json:"full"`    // Linux：linpeas -a（全量检查，较慢）
	Quick   bool   `json:"quick"`   // Linux：linpeas -s（极速模式，推荐）
	Refresh bool   `json:"refresh"` // 跳过缓存窗口，强制检查 GitHub 最新版
}

type privescJob struct {
	mu sync.Mutex

	ID      string
	Card    string
	Stage   string
	Message string
	// TransferID 是前端发起任务时带的传输 id：资产/执行脚本上传都复用它，
	// 前端据此在任务卡里画进度条（服务端生成时为空，快照会回传生成的 id）。
	TransferID string
	OS         string
	Arch       string
	Windows    bool
	Asset      string
	Cached     bool
	Local      bool
	Version    string
	Warning    string
	Dir        string
	Runner     string
	Remote     string
	Output     string
	Done       string
	Bytes      int64
	Size       int64
	ExitCode   string
	Result     string
	Trunc      bool
	Live       bool

	CreatedAt   time.Time
	RunStart    time.Time
	EndedAt     time.Time
	LastPartial time.Time
	LastAlive   time.Time
	// 实时输出：首次用远端文件尾部播种，之后按 LiveEnd 偏移增量追加，
	// 避免每轮把整个 256KB 窗口重发、重绘（界面看起来像同一批行反复刷新）。
	LiveSeeded bool
	LiveEnd    int64
	// LiveNoOffset 表示目标语言不支持按偏移读取（如 ASP），退回“每轮回读尾部窗口”。
	LiveNoOffset bool
	// LiveEpoch 在实时缓冲被整体替换（播种/截断/完成）时自增，
	// 前端据此丢弃增量直接替换，避免把增量拼到旧缓冲上。
	LiveEpoch  int
	LastGrowth time.Time
	LiveCapped bool
	// PartialBusy 保证同一任务同时只有一次增量读取在途：
	// 慢目标上两次轮询可能重叠，否则会从同一偏移重复追加。
	PartialBusy bool
	// LastLogKey 让状态轮询只在阶段/消息/输出长度变化时打印后台输出，避免刷屏。
	LastLogKey string
	// LastLogBytes 上次日志时的输出长度，用于打印增量字节数。
	LastLogBytes int
	// LastDoneCheck 节流“完成标记是否存在”的查询：前端每 3s 轮询一次，
	// 每次都打一趟远端往返会让慢目标堆积请求。
	LastDoneCheck time.Time
	Stopping      bool
	// stopDone 在 Stopping 置位时创建，停止流程结束时关闭：等待方靠它醒来，
	// 而不是 500ms 轮一次、最多空转 60 秒去偷看 Stage。
	stopDone chan struct{}
}

type privescSnapshot struct {
	Success    bool   `json:"success"`
	JobID      string `json:"jobId"`
	Stage      string `json:"stage"`
	Message    string `json:"message,omitempty"`
	OS         string `json:"os,omitempty"`
	Arch       string `json:"arch,omitempty"`
	Windows    bool   `json:"windows"`
	Asset      string `json:"asset,omitempty"`
	Cached     bool   `json:"cached,omitempty"`
	Local      bool   `json:"local,omitempty"`
	Version    string `json:"version,omitempty"`
	Warning    string `json:"warning,omitempty"`
	RemoteDir  string `json:"remoteDir,omitempty"`
	Remote     string `json:"remotePath,omitempty"`
	TransferID string `json:"transferId,omitempty"`
	Bytes      int64  `json:"bytes,omitempty"`
	Size       int64  `json:"size,omitempty"`
	Output     string `json:"output,omitempty"`
	// OutputBase 是本次 output 在服务端实时缓冲中的起始下标：
	// 前端缓冲长度与它一致时可直接追加，否则整体替换。
	OutputBase  int `json:"outputBase"`
	OutputEpoch int `json:"outputEpoch,omitempty"`
	// IdleSec 是运行中距上次输出增长的秒数，前端据此提示“可能处于静默扫描阶段”。
	IdleSec   int64  `json:"idleSec,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	ExitCode  string `json:"exitCode,omitempty"`
	Live      bool   `json:"live,omitempty"`
	Elapsed   int64  `json:"elapsedSec"`
}

func (j *privescJob) snapshot() privescSnapshot {
	s := privescSnapshot{
		Success: true, JobID: j.ID, Stage: j.Stage, Message: j.Message,
		OS: j.OS, Arch: j.Arch, Windows: j.Windows, Asset: j.Asset,
		Cached: j.Cached, Local: j.Local, Version: j.Version, Warning: j.Warning,
		RemoteDir: j.Dir, Remote: j.Remote, TransferID: j.TransferID, Bytes: j.Bytes, Size: j.Size,
		Output: j.Result, OutputEpoch: j.LiveEpoch, Truncated: j.Trunc, ExitCode: j.ExitCode, Live: j.Live,
	}
	end := j.EndedAt
	if end.IsZero() {
		end = time.Now()
	}
	start := j.RunStart
	if start.IsZero() {
		start = j.CreatedAt
	}
	if !start.IsZero() {
		s.Elapsed = int64(end.Sub(start).Seconds())
	}
	if j.Stage == privescStageRunning {
		ref := j.LastGrowth
		if ref.IsZero() {
			ref = start
		}
		if !ref.IsZero() {
			s.IdleSec = int64(time.Since(ref).Seconds())
		}
	}
	return s
}

// snapshotAndLog 返回状态快照，并在阶段/消息/输出变化时打印一行摘要。
// 运行中的输出可能有几百 KB，只在首帧和收尾时附带 head，其余只打增量与末尾，
// 避免每 3 秒把整段输出复制进日志（曾经把日志刷到上百 MB）。
func (j *privescJob) snapshotAndLog() privescSnapshot {
	j.mu.Lock()
	snap := j.snapshot()
	key := snap.Stage + "|" + snap.Message + "|" + strconv.Itoa(len(snap.Output)) + "|" +
		strconv.FormatBool(snap.Live) + "|" + tailText(snap.Output, 80)
	changed := key != j.LastLogKey
	delta := len(snap.Output) - j.LastLogBytes
	first := j.LastLogKey == ""
	if changed {
		j.LastLogKey = key
		j.LastLogBytes = len(snap.Output)
	}
	j.mu.Unlock()
	if changed {
		lines := 0
		if snap.Output != "" {
			lines = strings.Count(snap.Output, "\n") + 1
		}
		fields := []any{"job", snap.JobID, "stage", snap.Stage,
			"message", clipText(snap.Message, 200), "warning", clipText(snap.Warning, 200),
			"bytes", len(snap.Output), "delta", delta, "lines", lines,
			"live", snap.Live, "exit", snap.ExitCode, "tail", tailText(snap.Output, 200)}
		if first || snap.Stage == privescStageDone || snap.Stage == privescStageFailed {
			fields = append(fields, "head", clipText(snap.Output, 800))
		}
		slog.Debug("privesc: 后台输出", fields...)
	}
	return snap
}

func (j *privescJob) setStage(stage, message string) {
	j.mu.Lock()
	j.Stage = stage
	j.Message = message
	j.mu.Unlock()
}

func (j *privescJob) fail(message string) {
	j.mu.Lock()
	j.Stage = privescStageFailed
	j.Message = message
	j.EndedAt = time.Now()
	j.Live = false
	j.mu.Unlock()
	slog.Warn("privesc: 任务失败", "job", j.ID, "message", message)
}

func (s *Server) privescJobAdd(j *privescJob) {
	s.privescMu.Lock()
	defer s.privescMu.Unlock()
	if s.privescJobs == nil {
		s.privescJobs = map[string]*privescJob{}
	}
	s.privescJobs[j.ID] = j
	if len(s.privescJobs) <= maxPrivescJobs {
		return
	}
	// 只清理已结束的旧任务；正在跑的任务不删。
	var finished []*privescJob
	for _, old := range s.privescJobs {
		old.mu.Lock()
		done := old.Stage == privescStageDone || old.Stage == privescStageFailed
		old.mu.Unlock()
		if done {
			finished = append(finished, old)
		}
	}
	sort.Slice(finished, func(i, k int) bool { return finished[i].CreatedAt.Before(finished[k].CreatedAt) })
	for _, old := range finished {
		if len(s.privescJobs) <= maxPrivescJobs {
			break
		}
		delete(s.privescJobs, old.ID)
	}
}

func (s *Server) privescJobGet(id string) *privescJob {
	s.privescMu.Lock()
	defer s.privescMu.Unlock()
	return s.privescJobs[id]
}

func (s *Server) privescJobDelete(id string) {
	s.privescMu.Lock()
	delete(s.privescJobs, id)
	s.privescMu.Unlock()
}
