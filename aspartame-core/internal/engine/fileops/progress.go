// 传输进度上报：引擎负责产生进度，接收端（UI 的进度注册表）在 api 层实现。
//
// 为什么走 context 而不是函数参数：提权脚本投放、隧道/终端附带文件这类传输不是
// 用户直接点的按钮，而是执行某个操作时半路触发的。
// 把它做成显式参数要穿透好几层调用栈；挂在 ctx 上则任何一层都能自行登记一条，
// 且 CLI/测试里没有注册表时自动退化为不报进度。
package fileops

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strconv"
	"time"
)

// 传输种类（UI 用它决定箭头方向和文案）。
const (
	KindUpload   = "upload"
	KindDownload = "download"
)

// StageMerge：分块已发完，正在目标端合并部件（ASP）。不报这个阶段，
// UI 会停在 100% 转圈，看起来像卡死。
const StageMerge = "merge"

// StageVerify：字节已发完，正在向目标复核最终文件大小（上传成功与否以它为准）。
const StageVerify = "verify"

// DetailCanceled 是"用户/客户端中途取消"的 OpResult.Detail 取值。
const DetailCanceled = "CANCELED"

// Progress 是一次进度上报。Done/Total 为明文字节数，Total 未知时为 0。
type Progress struct {
	Done  int64  `json:"done"`
	Total int64  `json:"total"`
	Stage string `json:"stage,omitempty"`
}

// ProgressFunc 接收进度上报；传 nil 表示不关心。
// 回调在传输所在 goroutine 内同步执行，实现方需自持锁。
type ProgressFunc func(Progress)

// SinkSpec 是登记一次传输所需的最小描述。ID 为空时服务端生成。
type SinkSpec struct {
	ID    string
	Kind  string // KindUpload / KindDownload
	Card  string // 目标卡片名（本地动作为空）
	Path  string // 传输的远端路径
	Name  string // 展示用文件名
	Total int64  // 已知总字节；0 表示待探测
}

// Sink 是一次传输的上报端。Progress 更新字节/阶段，End 收尾并释放取消资源。
type Sink interface {
	Progress(p Progress)
	End(err error)
}

// Hub 接收传输登记。api 层的进度注册表实现它。
type Hub interface {
	Begin(spec SinkSpec) Sink
}

type hubKey struct{}

// WithHub 把 Hub 挂进 ctx（幂等；hub 为 nil 时原样返回）。
func WithHub(ctx context.Context, hub Hub) context.Context {
	if hub == nil || HubFrom(ctx) != nil {
		return ctx
	}
	return context.WithValue(ctx, hubKey{}, hub)
}

// HubFrom 取 ctx 上的 Hub；没有则返回 nil。
func HubFrom(ctx context.Context) Hub {
	if ctx == nil {
		return nil
	}
	hub, _ := ctx.Value(hubKey{}).(Hub)
	return hub
}

// Track 登记一次传输，返回带取消能力的子 ctx 与上报端。
// 调用方必须把返回的 ctx 往下传（否则取消不生效），并在结束时 End()。
// ctx 上没有 Hub 时返回吞掉全部上报的空实现，调用方无需分支判断。
func Track(ctx context.Context, spec SinkSpec) (context.Context, Sink) {
	hub := HubFrom(ctx)
	if hub == nil {
		c, cancel := context.WithCancel(ctx)
		return c, endedSink{Sink: nopSink{}, cancel: cancel}
	}
	c, cancel := context.WithCancel(ctx)
	sink := hub.Begin(spec)
	if ca, ok := sink.(Cancellable); ok {
		ca.AttachCancel(cancel)
	}
	return c, endedSink{Sink: sink, cancel: cancel}
}

// Cancellable 是 Hub 实现可选提供的取消挂载点：注册表靠它让
// /api/transfers/cancel 掐停一个半途的传输（引擎的分块循环会检查 ctx）。
type Cancellable interface {
	AttachCancel(cancel func())
}

type nopSink struct{}

func (nopSink) Progress(Progress) {}
func (nopSink) End(error)         {}

// endedSink 保证 End 时释放取消资源，避免子 ctx 泄漏到请求结束。
type endedSink struct {
	Sink
	cancel context.CancelFunc
}

func (e endedSink) End(err error) {
	e.Sink.End(err)
	e.cancel()
}

// NewTransferID 生成一次传输的标识（注册表键；UI 也可自带）。
func NewTransferID(prefix string) string {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return prefix + "-" + strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return prefix + "-" + hex.EncodeToString(buf[:])
}

// EndWith 按上传结果收尾一次传输：成功 / 失败 / 被取消在 UI 上是三种状态，
// 混成一色的话用户分不清"目标拒了"和"我自己按了停止"。
func EndWith(sink Sink, res OpResult) {
	if sink == nil {
		return
	}
	switch {
	case res.Success:
		sink.End(nil)
	case res.Detail == DetailCanceled:
		sink.End(context.Canceled)
	default:
		sink.End(errors.New(res.Message))
	}
}
