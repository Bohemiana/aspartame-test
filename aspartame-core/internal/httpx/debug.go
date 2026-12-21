package httpx

import (
	"log/slog"
	"net/http"
	"os"
	"sort"
	"strings"
)

// 调试日志（master-plan §8.3/§8.12 第 8 条）：
//   - 只在 ASPARTAME_HTTP_DEBUG=1 时输出；
//   - 请求/响应体只打前 512 字节预览 + 前 16 字节 hex（与 Java 的 DEBUG_MAX_BODY/DEBUG_MAX_HEX 同量级）；
//   - 敏感字段脱敏：Cookie/Authorization/Proxy-Authorization/X-Asp-Token 只留长度。

const (
	debugMaxBody = 512
	debugMaxHex  = 16
)

// logWarn 是本包的统一告警出口（WarnOnce 用；也便于测试替换）。
var logWarn = func(msg string) { slog.Warn("httpx: " + msg) }

func envBool(name string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

func (c *Client) logRequest(req *http.Request, body []byte, reqCharset string, pcfg *ProxyConfig) {
	var hdrs []string
	for k, vs := range req.Header {
		hdrs = append(hdrs, k+": "+maskHeader(k, strings.Join(vs, ", ")))
	}
	sort.Strings(hdrs)

	slog.Debug("httpx → 请求",
		"method", req.Method,
		"url", maskURL(req.URL.String()),
		"proxy", pcfg.Describe(),
		"headers", strings.Join(hdrs, " | "),
		"charset", orDefault(reqCharset, "UTF-8"),
		"bodyLen", len(body),
		"hex", TruncateHex(body, debugMaxHex),
		"text", Clip(bodyText(body, orDefault(reqCharset, "UTF-8")), debugMaxBody),
	)
}

func (c *Client) logResponse(url string, resp *Response) {
	var hdrs []string
	for k, vs := range resp.Headers {
		hdrs = append(hdrs, k+": "+maskHeader(k, strings.Join(vs, ", ")))
	}
	sort.Strings(hdrs)

	slog.Debug("httpx ← 响应",
		"url", maskURL(url),
		"status", resp.Status,
		"elapsed", resp.Elapsed.String(),
		"headers", strings.Join(hdrs, " | "),
		"bodyLen", len(resp.Raw),
		"hex", TruncateHex(resp.Raw, debugMaxHex),
		"text", Clip(resp.Body, debugMaxBody),
	)
}

// maskHeader 对敏感头只保留长度信息。
func maskHeader(name, value string) string {
	switch strings.ToLower(name) {
	case "cookie", "set-cookie", "authorization", "proxy-authorization", "x-asp-token":
		return "(已脱敏 len=" + itoa(len(value)) + ")"
	default:
		return value
	}
}

// maskURL 去掉 query 里的令牌类参数。
func maskURL(raw string) string {
	i := strings.Index(raw, "?")
	if i < 0 {
		return raw
	}
	base, query := raw[:i], raw[i+1:]
	parts := strings.Split(query, "&")
	for idx, p := range parts {
		kv := strings.SplitN(p, "=", 2)
		if len(kv) == 2 {
			switch strings.ToLower(kv[0]) {
			case "t", "token", "password", "pass", "pwd", "key":
				parts[idx] = kv[0] + "=(已脱敏)"
			}
		}
	}
	return base + "?" + strings.Join(parts, "&")
}

// bodyText 生成请求体的调试预览：先裁剪再解码。
// 早先对完整 body（可能 1MB 二进制分块）做 UTF-8/GBK/GB18030 全量探测后再裁到
// 512 字节，每个上传分块都白算一遍百万字节的编码探测；这里只解码前 512 字节。
func bodyText(b []byte, charset string) string {
	if len(b) > debugMaxBody {
		b = b[:debugMaxBody]
	}
	return DecodeBytes(b, charset, "")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
