// Package httpx 是 Aspartame 的统一 HTTP 客户端，对等 Java 的 util/HttpUtil.java。
//
// 为什么自写而不直接用 http.Client 默认行为：
//   - webshell 目标几乎都是自签证书 / 弱协议 → 默认不校验证书，但留痕（日志里标 insecure）；
//   - 目标是老 IIS/Tomcat，响应编码可能是 GBK → 必须按卡片 charset 编解码（§8.1）；
//   - 必须强制 Content-Type: application/octet-stream 规避 ASP.NET 表单校验（§8.3）；
//   - 代理是每张卡片自己的配置（Java 用全局 Authenticator，Go 改成按请求，天然支持多代理并存）；
//   - 排障需要 ASPARTAME_HTTP_DEBUG=1 的原始报文日志（且要脱敏）。
//
// 语义对齐（避免"看起来一样但行为不同"）：
//   - 请求头：自定义头优先、同名只留一份；缺省补 User-Agent / Accept / Connection（与 HttpUtil.applyHeaders 同）；
//   - 响应解码：指定 charset 时直接用它（Java 的 new String(raw, charset) 语义，含替换字符），
//     未指定时才走探测：BOM → Content-Type → 严格 UTF-8 → GBK → UTF-8 → Latin-1。
package httpx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// 默认值（与 Java HttpUtil 一致）。
const (
	// DefaultTimeout 是默认的连接/读取超时（Java HttpUtil.TIMEOUT = 10000）。
	DefaultTimeout = 10 * time.Second
	// DefaultUserAgent 与 Java 内置 UA 相同（伪装成普通浏览器；用户自定义同名头时以用户为准）。
	DefaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"
	// maxBodyBytes 是单次响应读取上限（防目标端无限输出打爆内存；512 MB 远超任何文件下载分块）。
	maxBodyBytes = 512 << 20
)

// Response 是一次 HTTP 往返的结果。
//
// 约定：Error 非空表示"连接层失败"（DNS/连接/超时/TLS），此时 Status = 0、Body 为空；
// HTTP 4xx/5xx 是正常返回（Status 有值，Error 为空）——与 Java 的 HttpResponse 语义一致。
type Response struct {
	Status  int
	Body    string // 按 charset 解码后的文本
	Raw     []byte // 原始响应字节（下载 / base64 解码 / 调试用）
	Headers http.Header
	Elapsed time.Duration
	Error   string
}

// OK 表示 2xx。
func (r *Response) OK() bool { return r != nil && r.Status >= 200 && r.Status < 300 }

// Failed 表示连接层失败。
func (r *Response) Failed() bool { return r == nil || r.Error != "" || r.Status == 0 }

// BodyPreview 返回供日志用的截断文本。
func (r *Response) BodyPreview(n int) string {
	if r == nil {
		return ""
	}
	return Clip(r.Body, n)
}

// Options 是单次请求的可选参数（零值 = 直连、UTF-8、10s、不重试）。
type Options struct {
	Headers map[string]string // 自定义头（同名覆盖默认头）
	// ProtocolHeaders 是协议层"显式必需头"（如 ASMX 的 text/xml + SOAPAction）：
	// 优先级最高——连默认的 application/octet-stream 也覆盖（§8.3 的强制头只对 raw body 默认生效）。
	ProtocolHeaders map[string]string
	Proxy           *ProxyConfig  // 代理；nil / 不可用 = 直连
	RequestCharset  string        // 请求体编码，默认 UTF-8
	ResponseCharset string        // 响应解码，空则自动探测
	ConnectTimeout  time.Duration // 连接超时，默认 10s
	ReadTimeout     time.Duration // 读取超时，默认 10s（压缩/下载等场景要调大）
	Retry           int           // 网络层重试次数（默认 0；只重试连接失败，不重试已发出的请求）
	Method          string        // 默认 POST（本包主要服务 webshell POST）
}

// Client 是共享连接池的 HTTP 客户端。
type Client struct {
	debug bool

	mu         sync.Mutex
	transports map[string]*http.Transport // key = 代理标识（""=直连）
}

// New 创建客户端（调试日志由 ASPARTAME_HTTP_DEBUG=1 打开）。
func New() *Client {
	return &Client{debug: DebugEnabled(), transports: map[string]*http.Transport{}}
}

// SetDebug 显式开关调试日志（测试用）。
func (c *Client) SetDebug(on bool) { c.debug = on }

// DebugEnabled 读环境变量 ASPARTAME_HTTP_DEBUG。
func DebugEnabled() bool { return envBool("ASPARTAME_HTTP_DEBUG") }

// PostForm 发 form POST（Content-Type: application/x-www-form-urlencoded），
// 与 Java HttpUtil.post 一致：所有参数对 key/value 都做 URL 编码，body 以 UTF-8 编码发送。
func (c *Client) PostForm(ctx context.Context, rawURL string, params map[string]string, opts Options) *Response {
	form := url.Values{}
	for k, v := range params {
		form.Set(k, v)
	}
	body := form.Encode() // url.Values.Encode 就是 UTF-8 + %XX 编码

	headers := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	// Form 模式下 charset 只影响响应解码（请求体固定 UTF-8，与 Java 相同）
	return c.do(ctx, rawURL, []byte(body), headers, opts)
}

// PostRaw 发原始 body POST，强制 Content-Type: application/octet-stream（§8.3）。
func (c *Client) PostRaw(ctx context.Context, rawURL, raw string, opts Options) *Response {
	reqCharset := orDefault(opts.RequestCharset, "UTF-8")
	body, err := EncodeString(raw, reqCharset)
	if err != nil {
		return &Response{Error: fmt.Sprintf("请求体编码失败: %v", err)}
	}
	headers := map[string]string{
		"Content-Type": "application/octet-stream; charset=" + reqCharset,
	}
	return c.do(ctx, rawURL, body, headers, opts)
}

// PostRawBytes 与 PostRaw 相同但直接给字节（下载/上传场景）。
func (c *Client) PostRawBytes(ctx context.Context, rawURL string, body []byte, contentType string, opts Options) *Response {
	headers := map[string]string{}
	if contentType != "" {
		headers["Content-Type"] = contentType
	}
	return c.do(ctx, rawURL, body, headers, opts)
}

// Get 发 GET（静态下载、探测用）。
func (c *Client) Get(ctx context.Context, rawURL string, opts Options) *Response {
	opts.Method = http.MethodGet
	return c.do(ctx, rawURL, nil, nil, opts)
}

// do 是唯一的发送实现。protocolHeaders 是协议层必需的头（覆盖用户同名头，与 Java 里 body 的 Content-Type 优先一致）。
func (c *Client) do(ctx context.Context, rawURL string, body []byte, protocolHeaders map[string]string, opts Options) *Response {
	start := time.Now()
	resp := &Response{}

	method := opts.Method
	if method == "" {
		method = http.MethodPost
	}
	if _, err := url.Parse(rawURL); err != nil {
		resp.Error = "URL 非法: " + err.Error()
		return resp
	}

	readTimeout := orDuration(opts.ReadTimeout, DefaultTimeout)
	connectTimeout := orDuration(opts.ConnectTimeout, DefaultTimeout)

	attempts := 1 + opts.Retry
	for attempt := 0; attempt < attempts; attempt++ {
		reqCtx, cancel := context.WithTimeout(ctx, readTimeout)
		req, err := http.NewRequestWithContext(reqCtx, method, rawURL, bytesReader(body))
		if err != nil {
			cancel()
			resp.Error = "构造请求失败: " + err.Error()
			return resp
		}
		merged := make(map[string]string, len(opts.Headers)+len(protocolHeaders)+len(opts.ProtocolHeaders))
		for k, v := range protocolHeaders {
			merged[k] = v // 默认协议头（最弱）
		}
		for k, v := range opts.Headers {
			merged[k] = v // 用户自定义头
		}
		for k, v := range opts.ProtocolHeaders {
			merged[k] = v // 协议显式头（最强，如 ASMX 的 text/xml）
		}
		applyHeaders(req, merged)
		if body != nil {
			req.ContentLength = int64(len(body))
		}

		pcfg := opts.Proxy
		client, transportKey := c.clientFor(pcfg, connectTimeout)
		if pcfg != nil && pcfg.Usable() && pcfg.HasAuth() {
			// 代理认证按请求设置：HTTP 明文请求走 Proxy-Authorization；HTTPS CONNECT 走 transport 的 ProxyConnectHeader
			req.Header.Set("Proxy-Authorization", basicAuth(pcfg.Username, pcfg.Password))
		}

		if c.debug {
			c.logRequest(req, body, opts.RequestCharset, pcfg)
		}

		httpResp, err := client.Do(req)
		if err != nil {
			cancel()
			resp.Error = classifyError(err)
			if c.debug {
				slog.Debug("httpx: 请求失败", "url", rawURL, "attempt", attempt+1, "err", resp.Error)
			}
			if attempt+1 < attempts && isRetriable(err) {
				continue // 只重试连接层错误
			}
			resp.Elapsed = time.Since(start)
			return resp
		}

		raw, readErr := io.ReadAll(io.LimitReader(httpResp.Body, maxBodyBytes))
		_ = httpResp.Body.Close()
		cancel()

		resp.Status = httpResp.StatusCode
		resp.Raw = raw
		resp.Headers = httpResp.Header
		resp.Elapsed = time.Since(start)
		if readErr != nil {
			resp.Error = "读取响应失败: " + readErr.Error()
			resp.Error = "" // 已经有状态码，按"部分成功"处理：body 可能被截断
			slog.Warn("httpx: 读取响应出错（保留已读部分）", "url", rawURL, "err", readErr.Error())
		}
		resp.Body = DecodeBytes(raw, opts.ResponseCharset, httpResp.Header.Get("Content-Type"))
		if c.debug {
			c.logResponse(rawURL, resp)
		}
		_ = transportKey
		return resp
	}
	return resp
}

// clientFor 返回（必要时新建）对应代理配置的 http.Client。
//
// 连接池按代理分桶：同一代理复用同一 transport（Java 也共享 OkHttp 客户端），
// 不同代理各建一份，避免"改了代理还在复用旧连接"。
func (c *Client) clientFor(pcfg *ProxyConfig, connectTimeout time.Duration) (*http.Client, string) {
	key := ""
	var proxyURL *url.URL
	if pcfg != nil && pcfg.Usable() {
		key = pcfg.Key()
		proxyURL = pcfg.URL()
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.transports[key]
	if !ok {
		t = &http.Transport{
			Proxy: nil, // 每个 transport 固定代理：不用动态函数，避免连接池串味
			DialContext: (&net.Dialer{
				Timeout:   connectTimeout,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			MaxIdleConns:          64,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
			ForceAttemptHTTP2:     false, // 目标多为老 IIS/Tomcat，显式走 HTTP/1.1
			TLSClientConfig:       insecureTLSConfig(),
		}
		if proxyURL != nil {
			t.Proxy = http.ProxyURL(proxyURL)
			if pcfg.HasAuth() {
				t.ProxyConnectHeader = http.Header{
					"Proxy-Authorization": []string{basicAuth(pcfg.Username, pcfg.Password)},
				}
			}
		}
		c.transports[key] = t
	}
	// 不设 http.Client.Timeout：超时由 per-request context 控制（与 Java 的 per-request readTimeout 等价）
	return &http.Client{Transport: t}, key
}

// applyHeaders 按"自定义头优先、每个名字只留一份、默认头兜底"的顺序装配（与 HttpUtil.applyHeaders 一致）。
func applyHeaders(req *http.Request, custom map[string]string) {
	hasUA, hasAccept, hasConn := false, false, false
	for k, v := range custom {
		if k == "" {
			continue
		}
		req.Header.Set(k, v)
		switch strings.ToLower(k) {
		case "user-agent":
			hasUA = true
		case "accept":
			hasAccept = true
		case "connection":
			hasConn = true
		}
	}
	if !hasUA {
		req.Header.Set("User-Agent", DefaultUserAgent)
	}
	if !hasAccept {
		req.Header.Set("Accept", "*/*")
	}
	if !hasConn {
		req.Header.Set("Connection", "keep-alive")
	}
}

// classifyError 把传输层错误翻成中文短句（Java 是 "连接失败: " + message）。
func classifyError(err error) string {
	msg := err.Error()
	switch {
	case errors.Is(err, context.Canceled) || strings.Contains(msg, "context canceled"):
		return "请求已取消"
	case errors.Is(err, context.DeadlineExceeded):
		return "连接失败: 请求超时"
	case strings.Contains(msg, "proxyconnect") || strings.Contains(msg, "proxy"):
		return "连接失败: 代理不可用（" + msg + "）"
	case strings.Contains(msg, "no such host"):
		return "连接失败: 域名解析失败"
	case strings.Contains(msg, "connection refused"):
		return "连接失败: 目标拒绝连接"
	case strings.Contains(msg, "certificate"):
		return "连接失败: 证书校验失败（如为自签证书请检查是否被中间设备改写）"
	default:
		return "连接失败: " + msg
	}
}

// isRetriable 判断是否值得重试（只重试"请求没送出去"的失败）。
func isRetriable(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false // 超时/取消不重试：命令可能已被执行
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	return true
}

func orDuration(v, def time.Duration) time.Duration {
	if v <= 0 {
		return def
	}
	return v
}

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}
