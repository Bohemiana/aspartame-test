// 传输进度注册表：所有"文件在动"的操作（上传到目标 / 从目标下载 / 组件分发）
// 在这里登记一条记录，前端轮询 /api/transfers 拿实时字节数与速率。
//
// 为什么轮询而不是 SSE：本项目的传输都由一个仍然挂着的 HTTP 请求驱动，
// 250ms 轮询对"看进度条"完全够用；多一条长连接要重新过一遍鉴权 / Origin
// 校验 / 断线重连（§8.12），收益不划算。异步任务 + 轮询的形态与
// /api/privesc/status 一致，UI 侧也已经验证过。
package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"aspartame/internal/engine/fileops"
)

const (
	// 完成/失败的记录继续驻留一会儿，让界面显示"已完成"而不是直接消失。
	transferFinishedTTL = 90 * time.Second
	// 正在跑的永不淘汰；已结束的最多留这么多条（本地服务可能连开几天）。
	maxTransferRecords = 64
	// 速率 EWMA 权重：块间隔 0.3~3s，0.35 能压住单块抖动又不迟钝。
	transferRateAlpha = 0.35

	transferStateActive   = "active"
	transferStateDone     = "done"
	transferStateFailed   = "failed"
	transferStateCanceled = "canceled"

	// 阶段：browser 是"浏览器 → 本机服务"那一程（multipart）。
	// 走回环通常一闪而过，但大文件时也要让用户看到，否则进度条长时间
	// 停在 0% 像没反应。transfer 是"本机 ↔ 目标"，merge 是 ASP 合并部件。
	transferStageBrowser  = "browser"
	transferStageTransfer = "transfer"
	transferStageDone     = "done"
	transferStageFailed   = "failed"
)

var transferIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// transferInfo 是一次传输对外可见的字段（可安全拷贝与序列化）。
type transferInfo struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Card string `json:"card,omitempty"`
	Path string `json:"path,omitempty"`
	Name string `json:"name"`
	// Stage：browser / transfer / merge / done / failed。
	Stage string `json:"stage"`
	State string `json:"state"`

	// Done/Total 为本机 ↔ 目标之间的明文字节。
	Done  int64 `json:"done"`
	Total int64 `json:"total"`
	// Recv/RecvTotal 为浏览器 → 本机那一程（仅 multipart 上传有，否则 0）。
	Recv      int64 `json:"recv,omitempty"`
	RecvTotal int64 `json:"recvTotal,omitempty"`

	// Rate 为当前阶段速率（字节/秒，EWMA 平滑）；EtaSec 为按此速率的剩余秒数（0=未知）。
	Rate      int64  `json:"rate"`
	EtaSec    int64  `json:"etaSec"`
	Error     string `json:"error,omitempty"`
	CreatedMs int64  `json:"createdMs"`
	UpdatedMs int64  `json:"updatedMs"`
	// IdleMs 是距离上一次进度上报的毫秒数（仅 active 时有意义）：
	// 单个大分块在目标端处理期间会持续增长，界面据此显示"等待目标响应"。
	IdleMs int64 `json:"idleMs,omitempty"`
}

// Transfer 是注册表条目：对外字段藏在 info 里由 mu 保护，
// 这样 list() 可以安全地拷贝快照而不会复制锁。
type Transfer struct {
	mu   sync.Mutex
	info transferInfo

	// 速率采样（EWMA；对外展示用 startAt 起算的整体平均速率，避免大块进度
	// 到达时瞬时斜率在 0 与几十 MB/s 之间跳变，导致进度/速度显示忽快忽慢）。
	rate       float64
	startAt    time.Time
	lastSample time.Time
	lastBytes  int64
	lastRecv   int64
	cancel     func()
}

// AttachCancel 挂上取消函数：/api/transfers/cancel 靠它掐停半途的传输。
func (t *Transfer) AttachCancel(cancel func()) {
	t.mu.Lock()
	t.cancel = cancel
	t.mu.Unlock()
}

// Progress 实现 fileops.Sink：更新字节/阶段并顺带算速率。
func (t *Transfer) Progress(p fileops.Progress) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.info.State != transferStateActive {
		return
	}
	if p.Stage != "" && p.Stage != t.info.Stage {
		t.info.Stage = p.Stage
		// 换阶段就是另一段耗时，采样重新起算；但字节并没有断，起点必须是
		// 当前 Done——否则清成 0 后 done 不算倒退，下一块就永远算不出斜率。
		t.resetRateAt(t.info.Done)
	}
	if p.Total > 0 {
		t.info.Total = p.Total
	}
	if p.Done < t.info.Done {
		// 重传（如 winPEAS.exe 失败后改传 .bat）：计数器与速率一起归零。
		t.resetRateAt(0)
	}
	t.ramp(p.Done, time.Now())
	t.info.Done = p.Done
	t.touch(time.Now())
}

// ProgressFunc 返回可直接交给引擎的回调。
func (t *Transfer) ProgressFunc() fileops.ProgressFunc {
	if t == nil {
		return nil
	}
	return t.Progress
}

// SetBrowserProgress 记录"浏览器 → 本机"那一程；total<=0 表示长度未知。
func (t *Transfer) SetBrowserProgress(done, total int64) {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.info.State != transferStateActive {
		return
	}
	if t.info.Stage != transferStageBrowser {
		t.info.Stage = transferStageBrowser
		t.resetRateAt(0)
		t.lastRecv = 0
	}
	t.info.RecvTotal = total
	t.rampRecv(done, now)
	t.info.Recv = done
	t.touch(now)
}

// EnterTarget 在 multipart 解析完成后把阶段切到"本机 ↔ 目标"，并补全目标信息。
func (t *Transfer) EnterTarget(card, path, name string, total int64) {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.info.State != transferStateActive {
		return
	}
	t.info.Stage = transferStageTransfer
	t.info.Recv = t.info.RecvTotal
	t.info.Card, t.info.Path, t.info.Name = card, path, name
	if total > 0 {
		t.info.Total = total
	}
	t.resetRateAt(0)
	t.touch(now)
}

// End 收尾（err==nil 表示成功）。重复调用只有第一次有效。
// 注意：End 不取消 ctx——handler 收尾后往往还要接着用同一个 ctx 做校验；
// 真正的"停"由注册表的 cancel 或请求本身结束来触发。
func (t *Transfer) End(err error) {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.info.State != transferStateActive {
		return
	}
	switch {
	case err == nil:
		t.info.State = transferStateDone
		t.info.Stage = transferStageDone
		if t.info.Total > 0 {
			t.info.Done = t.info.Total // 长度已知时收尾到满格；未知就保留实收字节
		}
	case isCanceled(err):
		t.info.State = transferStateCanceled
		t.info.Stage = transferStageDone
	default:
		t.info.State = transferStateFailed
		t.info.Stage = transferStageFailed
		t.info.Error = clipText(strings.TrimSpace(err.Error()), 200)
	}
	t.rate = 0
	t.info.Rate = 0
	t.info.EtaSec = 0
	t.info.UpdatedMs = now.UnixMilli()
}

// snapshot 返回一份可拷贝的对外字段。
func (t *Transfer) snapshot() transferInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	info := t.info
	if info.State == transferStateActive {
		now := time.Now()
		if info.UpdatedMs > 0 {
			info.IdleMs = now.UnixMilli() - info.UpdatedMs
			if info.IdleMs < 0 {
				info.IdleMs = 0
			}
		}
		// 对外速率一律用整体平均（当前阶段起点 → 现在），进度按块到达时也平滑。
		if !t.startAt.IsZero() && now.Sub(t.startAt) > time.Second {
			cur, total := info.Done, info.Total
			if info.Stage == transferStageBrowser {
				cur, total = info.Recv, info.RecvTotal
			}
			if cur > 0 {
				avg := float64(cur) / now.Sub(t.startAt).Seconds()
				info.Rate = int64(avg + 0.5)
				if total > cur && avg > 0 {
					info.EtaSec = int64(float64(total-cur) / avg)
				} else {
					info.EtaSec = 0
				}
			}
		}
	}
	return info
}

func isCanceled(err error) bool {
	return errors.Is(err, context.Canceled) ||
		strings.Contains(err.Error(), "context canceled") ||
		strings.Contains(err.Error(), "已取消")
}

// ---- 速率 ----

// ramp 用 (lastBytes,lastSample) → (done,now) 的斜率做一次 EWMA 平滑。
func (t *Transfer) ramp(done int64, now time.Time) {
	if t.lastSample.IsZero() {
		t.lastSample, t.lastBytes = now, done
		if t.startAt.IsZero() {
			t.startAt = now
		}
		return
	}
	t.rate = emaRate(t.rate, t.lastBytes, done, now.Sub(t.lastSample))
	t.lastSample, t.lastBytes = now, done
	t.info.Rate = int64(t.rate + 0.5)
	if done < t.info.Total && t.rate > 0 {
		t.info.EtaSec = int64(float64(t.info.Total-done) / t.rate)
	} else {
		t.info.EtaSec = 0
	}
}

// rampRecv 同 ramp，只是计数器换成 Recv（浏览器那一程）。
func (t *Transfer) rampRecv(done int64, now time.Time) {
	if t.lastSample.IsZero() {
		t.lastSample, t.lastBytes = now, done
		t.lastRecv = done
		if t.startAt.IsZero() {
			t.startAt = now
		}
		return
	}
	t.rate = emaRate(t.rate, t.lastRecv, done, now.Sub(t.lastSample))
	t.lastSample, t.lastRecv = now, done
	t.info.Rate = int64(t.rate + 0.5)
	if t.info.Recv < t.info.RecvTotal && t.rate > 0 {
		t.info.EtaSec = int64(float64(t.info.RecvTotal-t.info.Recv) / t.rate)
	} else {
		t.info.EtaSec = 0
	}
}

func emaRate(prev float64, from, to int64, dt time.Duration) float64 {
	if dt <= 0 {
		return prev
	}
	inst := float64(to-from) / dt.Seconds()
	if inst < 0 {
		inst = 0
	}
	if prev <= 0 {
		return inst
	}
	return prev*(1-transferRateAlpha) + inst*transferRateAlpha
}

// resetRateAt 清空速率采样，from 是新一段的计数起点。
func (t *Transfer) resetRateAt(from int64) {
	t.rate = 0
	t.startAt = time.Now()
	t.lastSample = time.Time{}
	t.lastBytes = from
	t.info.Rate = 0
	t.info.EtaSec = 0
}

func (t *Transfer) touch(now time.Time) {
	t.info.UpdatedMs = now.UnixMilli()
}

// ---- 注册表 ----

// transferHub 是注册表本体（实现 fileops.Hub）。
type transferHub struct {
	mu    sync.Mutex
	items map[string]*Transfer
}

func newTransferHub() *transferHub {
	return &transferHub{items: map[string]*Transfer{}}
}

// Begin 实现 fileops.Sink 的登记入口（引擎侧经 ctx 拿到 Hub 后调用）。
func (h *transferHub) Begin(spec fileops.SinkSpec) fileops.Sink {
	return h.begin(spec)
}

// begin 登记（或复用）一条传输记录。spec.ID 为空或非法时服务端生成；
// 同 ID 仍在进行时沿用原记录，避免浏览器重试把进度抹回 0。
func (h *transferHub) begin(spec fileops.SinkSpec) *Transfer {
	id := spec.ID
	if id == "" || !transferIDRe.MatchString(id) {
		id = fileops.NewTransferID("t")
	}
	now := time.Now()
	name := spec.Name
	if name == "" {
		name = spec.Path
	}
	// 展示名一律取尾名：各条生产路径（HTTP handler / 引擎内部）不用各自记得剥目录。
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	if name == "" {
		name = spec.Path
	}
	total := spec.Total
	if total < 0 {
		total = 0
	}
	t := &Transfer{info: transferInfo{
		ID: id, Kind: spec.Kind, Card: spec.Card, Path: spec.Path, Name: name,
		Total: total, Stage: transferStageTransfer, State: transferStateActive,
		CreatedMs: now.UnixMilli(), UpdatedMs: now.UnixMilli(),
	}}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.items == nil {
		h.items = map[string]*Transfer{}
	}
	if old, ok := h.items[id]; ok && old.snapshot().State == transferStateActive {
		return old
	}
	h.items[id] = t
	h.pruneLocked(now)
	return t
}

// pruneLocked 清掉过期的已结束记录（正在跑的不删）。调用方需持 h.mu。
func (h *transferHub) pruneLocked(now time.Time) {
	type entry struct {
		id      string
		created int64
	}
	finished := make([]entry, 0, len(h.items))
	for id, t := range h.items {
		info := t.snapshot()
		if info.State == transferStateActive {
			continue
		}
		if now.Sub(time.UnixMilli(info.UpdatedMs)) > transferFinishedTTL {
			delete(h.items, id)
			continue
		}
		finished = append(finished, entry{id: id, created: info.CreatedMs})
	}
	if len(finished) <= maxTransferRecords {
		return
	}
	slices.SortFunc(finished, func(a, b entry) int { return int(a.created - b.created) })
	for _, e := range finished[:len(finished)-maxTransferRecords] {
		delete(h.items, e.id)
	}
}

func (h *transferHub) get(id string) *Transfer {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.items[id]
}

// list 返回全部记录的快照（顺带清理过期项）：进行中的排前面。
func (h *transferHub) list() []transferInfo {
	now := time.Now()
	h.mu.Lock()
	h.pruneLocked(now)
	out := make([]transferInfo, 0, len(h.items))
	for _, t := range h.items {
		out = append(out, t.snapshot())
	}
	h.mu.Unlock()
	slices.SortFunc(out, func(a, b transferInfo) int {
		if (a.State == transferStateActive) != (b.State == transferStateActive) {
			if a.State == transferStateActive {
				return -1
			}
			return 1
		}
		return int(b.CreatedMs - a.CreatedMs)
	})
	return out
}

// clearFinished 删除所有已结束（完成/失败/取消）的记录，进行中的保留。
func (h *transferHub) clearFinished() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for id, t := range h.items {
		if t.snapshot().State != transferStateActive {
			delete(h.items, id)
			n++
		}
	}
	return n
}

// cancel 停掉一条进行中的传输。引擎在下一块刹车，所以这里先把状态定下来，
// 免得界面盯着一条 0 字节的僵尸等到超时。
func (h *transferHub) cancel(id string) bool {
	t := h.get(id)
	if t == nil {
		return false
	}
	t.mu.Lock()
	cancel := t.cancel
	active := t.info.State == transferStateActive
	t.mu.Unlock()
	if !active || cancel == nil {
		return false
	}
	t.End(context.Canceled)
	cancel()
	return true
}

// ---- HTTP ----

// transferIDHeader 让 UI 在发起请求那一刻就自带传输 id：大文件上传的响应可能要
// 几十分钟才回来，等响应头再开始盯进度没有意义。个别只读入口走查询参数
// （?transferId=）也认，便于 <img> 之类的无头请求复用同一条进度。
const transferIDHeader = "X-Transfer-Id"

// errTransferAbort 是兜底收尾：handler 提前 return（校验失败、panic）时把记录定成
// 失败，免得界面盯着一条永远 active 的僵尸直到 TTL 过期。
var errTransferAbort = errors.New("传输未完成")

func transferID(r *http.Request) string {
	if id := strings.TrimSpace(r.Header.Get(transferIDHeader)); id != "" {
		return id
	}
	// 只读 header/query：这里 ParseForm 会提前吞掉 multipart 请求体。
	return strings.TrimSpace(r.URL.Query().Get("transferId"))
}

// newTransferSpec 组装注册表条目；展示名由注册表从 path 取尾名。
func newTransferSpec(r *http.Request, kind, card, remotePath string, total int64) fileops.SinkSpec {
	return fileops.SinkSpec{ID: transferID(r), Kind: kind, Card: card, Path: remotePath, Total: total}
}

// handleTransfers 处理 GET /api/transfers：当前与近期传输。
func (s *Server) handleTransfers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "transfers": s.transfers.list()})
}

// handleTransferCancel 处理 POST /api/transfers/cancel {id}。
// 浏览器侧通常同时 abort 了那个请求；这里保证即使请求已脱离浏览器也能停。
func (s *Server) handleTransferCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": s.transfers.cancel(strings.TrimSpace(req.ID))})
}

// handleTransferClear 处理 POST /api/transfers/clear：清空已结束的传输记录。
func (s *Server) handleTransferClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "cleared": s.transfers.clearFinished()})
}

// beginTransfer 登记一条传输并给它一个可单独取消的子 ctx。
// ctx 往下传给引擎（否则取消只能等单请求超时）；Hub 一并挂上，
// 这样引擎内部再触发的子传输（后续阶段新增）也能登记进来。
func (s *Server) beginTransfer(ctx context.Context, spec fileops.SinkSpec) (context.Context, *Transfer) {
	t := s.transfers.begin(spec)
	cctx, cancel := context.WithCancel(fileops.WithHub(ctx, s.transfers))
	t.AttachCancel(cancel)
	return cctx, t
}

// startTransfer 登记一条由 HTTP 请求驱动的传输。
// 子 ctx 随请求结束自动取消（引擎的分块循环据此刹车）；这里的 goroutine
// 只负责收尾：handler 忘了 End（提前 return、panic）也不会留一条 active 僵尸。
func (s *Server) startTransfer(r *http.Request, spec fileops.SinkSpec) (context.Context, *Transfer) {
	ctx, t := s.beginTransfer(r.Context(), spec)
	go func() {
		<-r.Context().Done()
		t.End(context.Canceled)
	}()
	return ctx, t
}

// countingBody 给请求体包一层，统计"浏览器 → 本机"已收字节。
// 必须在 ParseMultipartForm 之前替换，否则那一程的量已经溜过去了。
type countingBody struct {
	io.ReadCloser
	recv int64
	fn   func(done int64)
}

func (c *countingBody) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if n > 0 {
		c.recv += int64(n)
		c.fn(c.recv)
	}
	return n, err
}

// trackRequestBody 让 t 反映浏览器上传进度（长度取 Content-Length）。
func trackRequestBody(r *http.Request, t *Transfer) {
	if r.Body == nil || r.ContentLength <= 0 {
		return
	}
	body := r.Body
	total := r.ContentLength
	t.SetBrowserProgress(0, total)
	r.Body = &countingBody{ReadCloser: body, fn: func(n int64) {
		t.SetBrowserProgress(n, total)
	}}
}
