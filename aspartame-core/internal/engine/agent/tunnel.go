package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aspartame/internal/engine/proto"
	"aspartame/internal/httpx"
)

// EventSink 接收隧道事件日志（供 UI 轮询展示）。
type EventSink func(line string)

// Tunnel 是一个运行中的 Agent 隧道：本地监听 SOCKS5/HTTP 代理，把流量经 agent 转发。
type Tunnel struct {
	URL  string
	Lang string
	Caps Caps

	env    *Envelope
	client *http.Client
	ln     net.Listener

	localPort int
	stateless bool
	proxy     string
	// notFoundStreak 连续 404 计数：agent 文件被删除/覆盖后，旧隧道会一直轮询
	// 失效地址（每 3s 一次 404 刷屏）。连续命中 5 次即自动停止隧道。
	notFoundStreak int32
	// fast 表示 PHP agent：wire 上固定用无头 fast envelope（CTR + 16B tag），
	// 同时用于 M 轮询调优。其他语言 agent 固定走 CBC/base64 慢包。
	fast bool

	mu       sync.Mutex
	channels map[int32]*Channel
	nextCID  int32

	slots    chan struct{}
	closeCh  chan struct{}
	closeOne sync.Once

	totalRequests atomic.Int64
	frameLogs     atomic.Int64

	frameMu     sync.Mutex
	frame       *proto.FrameTrim
	noDataSleep time.Duration
	bytesOut    atomic.Int64
	bytesIn     atomic.Int64
	activeCh    atomic.Int64
	lowLatency  atomic.Bool
	started     time.Time

	logMu sync.Mutex
	logs  []string
	sink  EventSink
}

// Channel 是隧道中的一路远端连接。
type Channel struct {
	id       int32
	fromPeer chan []byte
	eofOnce  sync.Once
	eofFlag  atomic.Bool

	target   string
	proto    string
	opened   time.Time
	bytesOut atomic.Int64
	bytesIn  atomic.Int64
}

func newChannel(id int32) *Channel {
	return &Channel{id: id, fromPeer: make(chan []byte, 128)}
}

// markEOF 把 EOF 作为哨兵排在已投递数据之后（而不是直接关闭一个
// 独立的 eofCh）：'M' 回复允许同一路同时带数据和 EOF，先关信号会让
// recvLoop 随机抢到 EOF，把对端最后一段响应丢掉。
func (c *Channel) markEOF() {
	c.eofOnce.Do(func() {
		c.eofFlag.Store(true)
		select {
		case c.fromPeer <- nil:
		default: // 缓冲满：recvLoop 写空最后一块后会看到 eofFlag 自行退出
		}
	})
}

func (c *Channel) isEOF() bool { return c.eofFlag.Load() }

func (c *Channel) deliver(b []byte) bool {
	if c.eofFlag.Load() {
		return false
	}
	start := time.Now()
	queueBefore := len(c.fromPeer)
	select {
	case c.fromPeer <- b:
		logSlowAgent("deliver", c.id, time.Since(start),
			"tx", len(b), "queueBefore", queueBefore, "queueLen", len(c.fromPeer), "queueCap", cap(c.fromPeer), "result", "ok")
		return true
	case <-time.After(10 * time.Second):
		logSlowAgent("deliver", c.id, time.Since(start),
			"tx", len(b), "queueBefore", queueBefore, "queueLen", len(c.fromPeer), "queueCap", cap(c.fromPeer), "result", "timeout")
		return false
	}
}

// LocalPort 返回本地监听端口。
func (t *Tunnel) LocalPort() int { return t.localPort }

// Running 返回隧道是否在运行。
func (t *Tunnel) Running() bool {
	select {
	case <-t.closeCh:
		return false
	default:
		return true
	}
}

// ActiveChannels 返回当前活跃通道数。
func (t *Tunnel) ActiveChannels() int { return int(t.activeCh.Load()) }

// TotalRequests 返回累计请求数。
func (t *Tunnel) TotalRequests() int64 { return t.totalRequests.Load() }

// TotalBytes 返回累计双向字节数。
func (t *Tunnel) TotalBytes() int64 { return t.bytesIn.Load() + t.bytesOut.Load() }

// Uptime 返回运行时长。
func (t *Tunnel) Uptime() time.Duration { return time.Since(t.started) }

// SetLowLatency 切换共享接收泵到低延迟轮询（数据库等交互式 TCP 协议用）。
// 代价是空闲时 HTTP 轮询频率变高；关闭后恢复默认节流。
func (t *Tunnel) SetLowLatency(v bool) { t.lowLatency.Store(v) }

// Logs 返回事件日志快照。
func (t *Tunnel) Logs() []string {
	t.logMu.Lock()
	defer t.logMu.Unlock()
	out := make([]string, len(t.logs))
	copy(out, t.logs)
	return out
}

func (t *Tunnel) logf(format string, args ...any) {
	line := time.Now().Format("15:04:05.000") + " " + fmt.Sprintf(format, args...)
	t.logMu.Lock()
	t.logs = append(t.logs, line)
	if len(t.logs) > 400 {
		t.logs = t.logs[len(t.logs)-400:]
	}
	t.logMu.Unlock()
	if t.sink != nil {
		t.sink(line)
	}
}

// StartOptions 是启动参数。
type StartOptions struct {
	URL           string
	AESKeyBase64  string
	IVBase64      string
	HMACKeyBase64 string
	Port          int // 首选端口（0 = 随机）
	MaxChannels   int // 0 = 默认 128
	Mode          string
	Lang          string
	Sink          EventSink
	Proxy         *httpx.ProxyConfig // 卡片代理（RB6）；nil/不可用 = 直连
}

// Start 启动隧道：绑定本地端口 + 能力握手 + 接受循环 + 多路轮询（stateful）。
func Start(opts StartOptions) (*Tunnel, error) {
	env, err := NewEnvelope(opts.AESKeyBase64, opts.IVBase64, opts.HMACKeyBase64)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.URL) == "" {
		return nil, fmt.Errorf("agent URL 为空")
	}
	maxCh := opts.MaxChannels
	if maxCh <= 0 {
		maxCh = 128
	}
	mode := strings.ToUpper(strings.TrimSpace(opts.Mode))
	if mode == "" || mode == "AUTO" {
		mode = "AUTO"
	}

	lang := strings.TrimSpace(opts.Lang)
	if lang == "" {
		lang = LangFromURL(opts.URL)
	}

	ln, port, err := bindLocal(opts.Port)
	if err != nil {
		return nil, err
	}
	proxyDesc := "直连"
	if opts.Proxy != nil && opts.Proxy.Usable() {
		proxyDesc = opts.Proxy.Describe()
	}
	t := &Tunnel{
		URL:         opts.URL,
		proxy:       proxyDesc,
		Lang:        lang,
		fast:        strings.EqualFold(lang, "PHP"),
		env:         env,
		client:      newHTTPClient(opts.Proxy),
		ln:          ln,
		localPort:   port,
		channels:    map[int32]*Channel{},
		nextCID:     1000,
		slots:       make(chan struct{}, maxCh),
		closeCh:     make(chan struct{}),
		started:     time.Now(),
		sink:        opts.Sink,
		noDataSleep: 100 * time.Millisecond,
	}

	// 能力握手（失败不致命：保持乐观默认，日志提示）
	caps := t.probeCapabilities()
	t.Caps = caps
	if strings.Contains(strings.ToLower(caps.Impl), "asp-relay") {
		// relay 的 M 是立即返回：缩短空闲轮询，降低下行延迟（代价是更多 M 请求）
		t.noDataSleep = 25 * time.Millisecond
	}
	if mode == "STATELESS" {
		t.stateless = true
	} else if mode == "STATEFUL" {
		t.stateless = false
	} else {
		t.stateless = !caps.Stateful
	}
	t.logf("隧道启动: 本地端口 %d, agent=%s stateful=%v fast=%v maxch=%d impl=%s",
		port, shortURL(opts.URL), caps.Stateful, t.fast, caps.MaxChannels, caps.Impl)
	t.logf("代理类型: SOCKS5 + HTTP；仅转发 TCP，UDP/ICMP 不会经过此隧道")
	if !caps.Reachable {
		t.logf("警告: agent 无响应（检查 URL/密钥/出网），隧道仍已监听")
	}

	go t.acceptLoop()
	if !t.stateless {
		go t.hubLoop()
	}
	return t, nil
}

// Close 停止隧道。
func (t *Tunnel) Close() {
	t.closeOne.Do(func() {
		close(t.closeCh)
		_ = t.ln.Close()
		t.mu.Lock()
		for _, ch := range t.channels {
			ch.markEOF()
		}
		t.channels = map[int32]*Channel{}
		t.mu.Unlock()
		t.logf("隧道已停止: %s", shortURL(t.URL))
	})
}

func bindLocal(preferred int) (net.Listener, int, error) {
	try := []int{}
	if preferred > 0 {
		for i := 0; i < 20; i++ {
			try = append(try, preferred+i)
		}
	}
	try = append(try, 0)
	var lastErr error
	for _, p := range try {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			return ln, ln.Addr().(*net.TCPAddr).Port, nil
		}
		lastErr = err
	}
	return nil, 0, fmt.Errorf("绑定本地端口失败: %v", lastErr)
}

func newHTTPClient(proxy *httpx.ProxyConfig) *http.Client {
	tr := &http.Transport{
		// 代理隧道每帧一个 POST：保持长连接，避免每帧重新 TCP/TLS 握手。
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     5 * time.Minute,
		DisableCompression:  true,
		// 与 httpx 同口径：webshell/agent 目标常用自签证书。
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, // #nosec G402
	}
	if proxy != nil && proxy.Usable() {
		u := proxy.URL()
		if proxy.HasAuth() {
			// 代理认证放进 URL：Go 对明文代理与 CONNECT 都会补 Proxy-Authorization。
			u.User = url.UserPassword(proxy.Username, proxy.Password)
		}
		tr.Proxy = http.ProxyURL(u)
	}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

func gunzipBody(compressed []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(zr)
}

type readBodyTracker struct {
	r io.Reader

	start     time.Time
	lastChunk time.Time
	nowFn     func() time.Time

	firstByte time.Time
	lastByte  time.Time

	chunks int
	bytes  int

	maxChunkGap time.Duration
	minChunk    int
	maxChunk    int

	chunkSizes []int
}

func newReadBodyTracker(r io.Reader, start time.Time) *readBodyTracker {
	return &readBodyTracker{r: r, start: start, lastChunk: start, nowFn: time.Now}
}

func (t *readBodyTracker) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if n > 0 {
		now := t.nowFn()
		if t.firstByte.IsZero() {
			t.firstByte = now
		}
		if !t.lastChunk.IsZero() {
			if gap := now.Sub(t.lastChunk); gap > t.maxChunkGap {
				t.maxChunkGap = gap
			}
		} else {
			t.maxChunkGap = now.Sub(t.start)
		}
		t.lastChunk = now
		t.lastByte = now
		t.chunks++
		t.bytes += n
		if t.minChunk == 0 || n < t.minChunk {
			t.minChunk = n
		}
		if n > t.maxChunk {
			t.maxChunk = n
		}
		if len(t.chunkSizes) < 16 {
			t.chunkSizes = append(t.chunkSizes, n)
		}
	}
	return n, err
}

func (t *readBodyTracker) firstByteElapsed() time.Duration {
	if t.firstByte.IsZero() {
		return 0
	}
	return t.firstByte.Sub(t.start)
}

func (t *readBodyTracker) lastByteElapsed() time.Duration {
	if t.lastByte.IsZero() {
		return 0
	}
	return t.lastByte.Sub(t.start)
}

func (t *readBodyTracker) avgChunkSize() int {
	if t.chunks == 0 {
		return 0
	}
	return t.bytes / t.chunks
}

// call 发送一帧并解析回复。
func (t *Tunnel) call(op byte, cid int32, body []byte) (*Reply, error) {
	callStart := time.Now()
	plain := Frame(op, cid, body)
	useFast := t.fast
	var (
		payload     []byte
		contentType = "text/plain"
		err         error
	)
	wrapStart := time.Now()
	if useFast {
		payload, err = t.env.WrapFast(plain)
		contentType = "application/octet-stream"
	} else {
		var s string
		s, err = t.env.Wrap(plain)
		payload = []byte(s)
	}
	wrapElapsed := time.Since(wrapStart)
	if err != nil {
		return nil, err
	}
	// ASP 无状态后端用表单字段传帧：Request.Form 由 ASP 原生解析，
	// 比 VBScript 逐字节 BinaryRead 快一个数量级。
	if strings.EqualFold(t.Lang, "ASP") {
		payload = []byte("d=" + url.QueryEscape(string(payload)))
		contentType = "application/x-www-form-urlencoded"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	// 伪装成普通浏览器请求；显式 keep-alive，避免每帧新建连接。
	req.Header.Set("User-Agent", httpx.DefaultUserAgent)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("Connection", "keep-alive")
	req.Close = false
	start := time.Now()
	t.totalRequests.Add(1)
	httpDoStart := time.Now()
	resp, err := t.client.Do(req)
	httpDoElapsed := time.Since(httpDoStart)
	if err != nil {
		t.logFrame(op, cid, len(body), 0, 0, 0, start, err)
		return nil, err
	}
	defer resp.Body.Close()
	readBodyStart := time.Now()
	bodyReader := newReadBodyTracker(io.LimitReader(resp.Body, 32<<20), readBodyStart)
	wireRaw, err := io.ReadAll(bodyReader)
	readBodyElapsed := time.Since(readBodyStart)
	if err != nil {
		t.logFrame(op, cid, len(body), 0, resp.StatusCode, 0, start, err)
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		preview := strings.TrimSpace(string(wireRaw))
		if len(preview) > 300 {
			preview = preview[:300] + "…"
		}
		err := fmt.Errorf("agent HTTP %d: %s", resp.StatusCode, preview)
		if preview == "" {
			err = fmt.Errorf("agent HTTP %d", resp.StatusCode)
		}
		if resp.StatusCode == http.StatusNotFound {
			if n := atomic.AddInt32(&t.notFoundStreak, 1); n >= 5 {
				slog.Warn("agent: 隧道持续 404（agent 文件可能已删除或被重新上传覆盖），自动停止", "url", t.URL)
				go t.Close()
			}
		}
		t.logFrame(op, cid, len(body), len(wireRaw), resp.StatusCode, 0, start, err)
		return nil, err
	}
	atomic.StoreInt32(&t.notFoundStreak, 0)
	raw := wireRaw
	transportDecodeElapsed := time.Duration(0)
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		transportDecodeStart := time.Now()
		raw, err = gunzipBody(wireRaw)
		transportDecodeElapsed = time.Since(transportDecodeStart)
		if err != nil {
			t.logFrame(op, cid, len(body), len(wireRaw), resp.StatusCode, 0, start, err)
			return nil, err
		}
	}
	var plainReply []byte
	unwrapStart := time.Now()
	if useFast {
		plainReply, err = t.env.UnwrapFast(raw)
	} else {
		plainReply, err = t.unwrapSlow(raw)
	}
	unwrapElapsed := time.Since(unwrapStart)
	if err != nil {
		t.logFrame(op, cid, len(body), len(raw), resp.StatusCode, 0, start, err)
		return nil, err
	}
	parseReplyStart := time.Now()
	reply, perr := ParseReply(plainReply)
	parseReplyElapsed := time.Since(parseReplyStart)
	plen := 0
	if reply != nil {
		plen = len(reply.Payload)
	}
	logFrameStart := time.Now()
	t.logFrame(op, cid, len(body), plen, resp.StatusCode, reply.Status, start, perr)
	logFrameElapsed := time.Since(logFrameStart)
	if op == OpMulti {
		callElapsed := time.Since(callStart)
		if callElapsed >= agentSlowThreshold {
			unaccountedElapsed := callElapsed - wrapElapsed - httpDoElapsed - readBodyElapsed - transportDecodeElapsed -
				unwrapElapsed - parseReplyElapsed - logFrameElapsed
			if unaccountedElapsed < 0 {
				unaccountedElapsed = 0
			}
			readBodyKiBPerSec := 0.0
			if readBodyElapsed > 0 {
				readBodyKiBPerSec = float64(len(wireRaw)) / 1024 / readBodyElapsed.Seconds()
			}
			transferEncoding := strings.Join(resp.TransferEncoding, ",")
			contentLengthHeader := resp.Header.Get("Content-Length")
			xAccelBuffering := resp.Header.Get("X-Accel-Buffering")
			cacheControl := resp.Header.Get("Cache-Control")
			contentEncoding := resp.Header.Get("Content-Encoding")
			server := resp.Header.Get("Server")
			logAgentDiag("M.callBreakdown", cid,
				"callElapsed", callElapsed.Round(time.Millisecond),
				"wrapElapsed", wrapElapsed.Round(time.Millisecond),
				"httpDoElapsed", httpDoElapsed.Round(time.Millisecond),
				"readBodyElapsed", readBodyElapsed.Round(time.Millisecond),
				"readBodyFirstByteElapsed", bodyReader.firstByteElapsed().Round(time.Millisecond),
				"readBodyLastByteElapsed", bodyReader.lastByteElapsed().Round(time.Millisecond),
				"readBodyMaxChunkGap", bodyReader.maxChunkGap.Round(time.Millisecond),
				"readBodyChunkCount", bodyReader.chunks,
				"readBodyMinChunkSize", bodyReader.minChunk,
				"readBodyMaxChunkSize", bodyReader.maxChunk,
				"readBodyAvgChunkSize", bodyReader.avgChunkSize(),
				"readBodyChunkSizesSample", bodyReader.chunkSizes,
				"readBodyKiBPerSec", readBodyKiBPerSec,
				"transportDecodeElapsed", transportDecodeElapsed.Round(time.Millisecond),
				"contentLength", resp.ContentLength,
				"contentLengthHeader", contentLengthHeader,
				"transferEncoding", transferEncoding,
				"contentEncoding", contentEncoding,
				"xAccelBuffering", xAccelBuffering,
				"cacheControl", cacheControl,
				"server", server,
				"contentType", resp.Header.Get("Content-Type"),
				"httpProto", resp.Proto,
				"unwrapElapsed", unwrapElapsed.Round(time.Millisecond),
				"parseReplyElapsed", parseReplyElapsed.Round(time.Millisecond),
				"logFrameElapsed", logFrameElapsed.Round(time.Millisecond),
				"unaccountedElapsed", unaccountedElapsed.Round(time.Millisecond),
				"receivedLen", len(raw), "wireReceivedLen", len(wireRaw), "replyLen", plen,
				"status", reply.Status, "err", perr)
		}
	}
	return reply, perr
}

// unwrapSlow 处理非 fast 信封（base64）。壳文件如果带图片头/页脚，先裁掉
// 前后缀再 base64 解码 + HMAC 校验；第一次定位后缓存长度，后续 O(1)。
func (t *Tunnel) unwrapSlow(raw []byte) ([]byte, error) {
	body := string(raw)
	t.frameMu.Lock()
	ft := t.frame
	t.frameMu.Unlock()
	if ft != nil {
		if framed, ok := ft.Apply(body); ok {
			if plain, err := t.env.Unwrap(framed); err == nil {
				return plain, nil
			}
			t.frameMu.Lock()
			t.frame = nil
			t.frameMu.Unlock()
		}
	}
	if nf, framed, ok := proto.NewFrameTrim(body); ok {
		if plain, err := t.env.Unwrap(framed); err == nil {
			t.frameMu.Lock()
			t.frame = nf
			t.frameMu.Unlock()
			return plain, nil
		}
	}
	return t.env.Unwrap(body)
}

const agentSlowThreshold = 100 * time.Millisecond

func logAgentDiag(stage string, cid int32, attrs ...any) {
	args := []any{"stage", stage, "cid", cid}
	args = append(args, attrs...)
	slog.Debug("agent: 诊断", args...)
}

func logSlowAgent(stage string, cid int32, elapsed time.Duration, attrs ...any) {
	if elapsed < agentSlowThreshold {
		return
	}
	args := []any{"elapsed", elapsed.Round(time.Millisecond)}
	args = append(args, attrs...)
	logAgentDiag(stage, cid, args...)
}

// logFrame 输出一帧的可诊断信息；高频空轮询抽样输出，避免冲掉 UI 日志。
// rx 是解密后的 payload 字节数（不是加密信封的 base64 长度）。
func (t *Tunnel) logFrame(op byte, cid int32, tx, rx, httpStatus int, status byte, start time.Time, err error) {
	// 空闲 M 只有 2 字节 found=0 header；不能把 rx=2 套到 OP_FUSED，
	// 否则会误过滤真实的 2 字节响应。
	idleMulti := op == OpMulti && rx == 2
	quiet := err == nil && (((op == OpMulti || op == OpFused) && rx == 0) || idleMulti)
	n := t.frameLogs.Add(1)
	if quiet && n%40 != 0 {
		return
	}
	elapsed := time.Since(start).Round(time.Millisecond)
	if err != nil {
		t.logf("[frame] op=%c cid=%d tx=%dB http=%d err=%v", op, cid, tx, httpStatus, err)
		slog.Debug("agent: 帧失败", "url", t.URL, "lang", t.Lang, "stateless", t.stateless,
			"op", string(op), "cid", cid, "tx", tx, "http", httpStatus, "err", err)
		return
	}
	t.logf("[frame] op=%c cid=%d tx=%dB rx=%dB status=%d http=%d elapsed=%s", op, cid, tx, rx, status, httpStatus, elapsed)
	slog.Debug("agent: 帧", "url", t.URL, "lang", t.Lang, "stateless", t.stateless,
		"op", string(op), "cid", cid, "tx", tx, "rx", rx, "status", status,
		"http", httpStatus, "elapsed", elapsed, "proxy", t.proxy)
}

func (t *Tunnel) probeCapabilities() Caps {
	r, err := t.call(OpHandshake, 0, nil)
	if err != nil {
		t.logf("握手失败: %v", err)
		return Caps{Reachable: false, Stateful: true, MaxChannels: 64, Impl: "?", Raw: ""}
	}
	banner := string(r.Payload)
	caps := ParseCaps(banner)
	if caps.Reachable && !caps.Stateful && strings.TrimSpace(caps.Diag) != "" {
		diag := strings.Join(strings.Fields(caps.Diag), " ")
		if len(diag) > 300 {
			diag = diag[:300] + "…"
		}
		t.logf("握手成功但 relay 未启动: %s", diag)
	}
	return caps
}

// Open 打开一路远端连接，返回通道。
func (t *Tunnel) Open(target string) (*Channel, error) {
	select {
	case t.slots <- struct{}{}:
	case <-t.closeCh:
		return nil, fmt.Errorf("隧道已停止")
	case <-time.After(30 * time.Second):
		return nil, fmt.Errorf("通道数已达上限（%d）", cap(t.slots))
	}
	body := append([]byte(target), 0)
	r, err := t.call(OpOpen, 0, body)
	if err != nil {
		<-t.slots
		return nil, err
	}
	if r.Status != StatusOK {
		<-t.slots
		if r.Status == StatusError {
			return nil, fmt.Errorf("OPEN 失败: %s", strings.TrimSpace(string(r.Payload)))
		}
		return nil, fmt.Errorf("OPEN 失败 (status=%d)", r.Status)
	}
	// 两种服务端编码都要支持：JSP/ASP 把新 cid 放在 4 字节 payload 里；
	// PHP 前端为了复用 reply 帧，把 cid 放在 cid 槽、payload 为空。
	cid := openCID(r)
	if cid == 0 {
		<-t.slots
		return nil, fmt.Errorf("OPEN 失败: 服务端没有返回通道 id")
	}
	ch := newChannel(cid)
	ch.target = target
	ch.proto = "TCP"
	ch.opened = time.Now()
	t.mu.Lock()
	t.channels[cid] = ch
	t.mu.Unlock()
	t.activeCh.Add(1)
	t.logf("[%s] OPEN target=%s cid=%d", ch.proto, target, cid)
	return ch, nil
}

// openCID 从 OPEN 回复里取新通道 id：优先 payload 的 4 字节（JSP/ASP），
// 否则用回复帧的 cid 槽（PHP 前端）。
func openCID(r *Reply) int32 {
	if len(r.Payload) >= 4 {
		if cid := int32(uint32(r.Payload[0])<<24 | uint32(r.Payload[1])<<16 |
			uint32(r.Payload[2])<<8 | uint32(r.Payload[3])); cid != 0 {
			return cid
		}
	}
	return r.CID
}

// getChannel 返回指定通道（无锁快照）。
func (t *Tunnel) getChannel(cid int32) *Channel {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.channels[cid]
}

func (t *Tunnel) activeCIDs() []int32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]int32, 0, len(t.channels))
	for cid := range t.channels {
		out = append(out, cid)
	}
	return out
}

// Send 向远端写入数据。
func (t *Tunnel) Send(cid int32, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	r, err := t.call(OpSend, cid, data)
	if err != nil {
		return err
	}
	if r.Status != StatusOK {
		return fmt.Errorf("SEND status=%d", r.Status)
	}
	t.bytesOut.Add(int64(len(data)))
	return nil
}

// CloseChannel 关闭远端通道。
func (t *Tunnel) CloseChannel(cid int32) {
	closeStart := time.Now()
	t.mu.Lock()
	ch, ok := t.channels[cid]
	if ok {
		delete(t.channels, cid)
	}
	t.mu.Unlock()
	if ok {
		queueLenAtClose := len(ch.fromPeer)
		eofAtClose := ch.isEOF()
		ch.markEOF()
		t.activeCh.Add(-1)
		select {
		case <-t.slots:
		default:
		}
		_, _ = t.call(OpClose, cid, nil)
		if queueLenAtClose > 0 {
			logAgentDiag("C.queue", cid,
				"queueLenAtClose", queueLenAtClose, "queueCap", cap(ch.fromPeer), "eofAtClose", eofAtClose,
				"bytesIn", ch.bytesIn.Load(), "bytesOut", ch.bytesOut.Load())
		}
		logSlowAgent("C.total", cid, time.Since(closeStart), "queueLenAtClose", queueLenAtClose, "eofAtClose", eofAtClose)
		dur := time.Duration(0)
		if !ch.opened.IsZero() {
			dur = time.Since(ch.opened).Round(time.Millisecond)
		}
		t.logf("[%s] CLOSE target=%s cid=%d tx=%s rx=%s dur=%s",
			ch.proto, ch.target, cid, fmtB(ch.bytesOut.Load()), fmtB(ch.bytesIn.Load()), dur)
	}
}

// hubLoop 是共享接收泵：周期对所有活跃通道发 'M'，把数据分发给各通道。
func (t *Tunnel) hubLoop() {
	// PHP fast relay 在 M 等待期间会监听前端 listener：有新 S 请求就提前返回，
	// 所以空闲轮询可以拉长到 1s，把 40k+ 的空 M 请求降下来，而不增加
	// 打字延迟。其他 agent 保持 40ms；数据库隧道显式切到 10ms 低延迟。
	basePoll := func() int {
		if t.lowLatency.Load() {
			return 10
		}
		if t.fast {
			return 1000
		}
		return 40
	}
	poll := basePoll()
	var mIter int64
	var mLastStart time.Time
	for {
		select {
		case <-t.closeCh:
			return
		default:
		}
		cids := t.activeCIDs()
		if len(cids) == 0 {
			mLastStart = time.Time{}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		mStart := time.Now()
		mGap := time.Duration(0)
		if !mLastStart.IsZero() {
			mGap = mStart.Sub(mLastStart)
		}
		mLastStart = mStart
		mIter++
		mPoll := poll
		mCIDs := len(cids)
		r, err := t.call(OpMulti, 0, EncodeMultiBody(cids, mPoll))
		mCall := time.Since(mStart)
		if err != nil {
			logSlowAgent("M.call", 0, mCall, "cids", mCIDs, "pollMs", mPoll, "gap", mGap.Round(time.Millisecond), "err", err)
			t.logf("M 轮询失败: %v", err)
			time.Sleep(300 * time.Millisecond)
			continue
		}
		if r.Status != StatusOK {
			logSlowAgent("M.call", 0, mCall, "cids", mCIDs, "pollMs", mPoll, "gap", mGap.Round(time.Millisecond), "status", r.Status)
			time.Sleep(t.noDataSleep)
			continue
		}
		mParseStart := time.Now()
		entries, err := ParseMultiReply(r.Payload)
		mParse := time.Since(mParseStart)
		if err != nil {
			logSlowAgent("M.parse", 0, mParse, "cids", mCIDs, "pollMs", mPoll, "gap", mGap.Round(time.Millisecond), "replyLen", len(r.Payload), "err", err)
			t.logf("M 回复解析失败: %v", err)
			continue
		}
		mReplyLen := len(r.Payload)
		mFound := len(entries)
		mDataBytes := 0
		mEOF := 0
		mDropped := 0
		mUnknown := 0
		mDelivered := 0
		mDeliverStart := time.Now()
		got := false
		for _, e := range entries {
			ch := t.getChannel(e.CID)
			if ch == nil {
				mUnknown++
				continue
			}
			// 先投递数据再收尾：服务端在对端关闭时会把最后一段数据和
			// eof=1 放在同一条 M 条目里（HTTP/1.0、Connection: close 很常见）。
			if len(e.Data) > 0 {
				mDataBytes += len(e.Data)
				t.bytesIn.Add(int64(len(e.Data)))
				if ch.deliver(e.Data) {
					got = true
					mDelivered++
				} else {
					mDropped++
				}
			}
			if e.EOF {
				mEOF++
				ch.markEOF()
			}
		}
		mDeliver := time.Since(mDeliverStart)
		mTotal := time.Since(mStart)
		if got {
			poll = 5
		} else {
			poll = basePoll()
		}
		mSlow := mGap >= agentSlowThreshold || mCall >= agentSlowThreshold || mParse >= agentSlowThreshold ||
			mDeliver >= agentSlowThreshold || mTotal >= agentSlowThreshold
		mPeriodic := mIter%100 == 0
		if mSlow || mPeriodic {
			logAgentDiag("M.phase", 0,
				"iter", mIter, "cids", mCIDs, "pollMs", mPoll, "gap", mGap.Round(time.Millisecond),
				"callElapsed", mCall.Round(time.Millisecond), "parseElapsed", mParse.Round(time.Millisecond),
				"deliverElapsed", mDeliver.Round(time.Millisecond), "totalElapsed", mTotal.Round(time.Millisecond),
				"replyLen", mReplyLen, "found", mFound, "dataBytes", mDataBytes, "eof", mEOF,
				"delivered", mDelivered, "dropped", mDropped, "unknown", mUnknown, "got", got, "nextPollMs", poll,
				"slow", mSlow, "periodic", mPeriodic)
		}
	}
}

func shortURL(u string) string {
	if len(u) <= 60 {
		return u
	}
	return u[:57] + "..."
}

func fmtB(n int64) string {
	const k = 1024
	switch {
	case n < k:
		return fmt.Sprintf("%dB", n)
	case n < k*k:
		return fmt.Sprintf("%.1fKB", float64(n)/k)
	case n < k*k*k:
		return fmt.Sprintf("%.2fMB", float64(n)/(k*k))
	default:
		return fmt.Sprintf("%.2fGB", float64(n)/(k*k*k))
	}
}

// Handshake 对指定 agent 做一次能力探测（对等 web /api/agent/handshake）。
func Handshake(url, aesB64, ivB64, hmacB64 string, proxy *httpx.ProxyConfig) Caps {
	env, err := NewEnvelope(aesB64, ivB64, hmacB64)
	if err != nil {
		return Caps{Reachable: false, Stateful: true, MaxChannels: 64, Impl: "?"}
	}
	lang := LangFromURL(url)
	t := &Tunnel{URL: url, Lang: lang, env: env, client: newHTTPClient(proxy), logs: nil,
		fast: strings.EqualFold(lang, "PHP")}
	return t.probeCapabilities()
}

// LangFromURL 从 agent 文件名推断语言；API 的 handshake 只带 URL/密钥，
// 不带卡片语言。PHP agent 走 fast envelope，推错会导致握手 400/500。
func LangFromURL(rawURL string) string {
	s := rawURL
	if i := strings.IndexByte(s, '?'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s = s[:i]
	}
	i := strings.LastIndexByte(s, '.')
	if i < 0 {
		return ""
	}
	switch strings.ToLower(s[i:]) {
	case ".php", ".phtml", ".pht":
		return "PHP"
	case ".jsp", ".jspx":
		return "JSP"
	case ".asp":
		return "ASP"
	case ".aspx":
		return "ASPX"
	case ".ashx":
		return "ASHX"
	case ".asmx":
		return "ASMX"
	default:
		return ""
	}
}
