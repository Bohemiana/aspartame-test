package proto

import (
	"context"
	"time"

	"aspartame/internal/engine/encryptor"
	"aspartame/internal/httpx"
)

// ASPX/ASHX/ASMX 请求/响应统一用 UTF-8（Java 三个 Protocol 类里的 REQUEST_CHARSET/RESPONSE_CHARSET）。
const (
	CharsetUTF8 = "UTF-8"
	// SOAPAction ASMX 必须的 SOAPAction（SOAP 1.1；SOAP 1.2 会被 IIS 415）。
	SOAPAction = `"http://tempuri.org/Run"`
	// SOAPContentType ASMX 的 Content-Type。
	SOAPContentType = "text/xml; charset=utf-8"
)

// Target 是一次请求的目标上下文（壳/dispatcher 组装，协议子包消费）。
type Target struct {
	URL     string
	Client  *httpx.Client
	Proxy   *httpx.ProxyConfig
	Headers map[string]string
	Timeout time.Duration
	// Charset 是卡片 charset（默认 UTF-8；GBK 卡片在 ASP/加密器路径生效）。
	Charset string

	// Language 是卡片类型（PHP/JSP/ASP/ASPX/ASHX/ASMX，大写）。
	Language string
	// Encryptor 是卡片加密器名（None/Base64/ROT13/XOR/Base58/ASCII/RSA/ECDH/MAGIC…）。
	Encryptor string
	// Password 是卡片密码（FormPost 参数名 / XOR 密码）。
	Password string
	// RSA 是卡片绑定的密钥对（Encryptor == RSA 时必需）。
	RSA *encryptor.Key
}

// CardCharset 返回卡片 charset（空则 UTF-8）。
func (t *Target) CardCharset() string { return orDefault(t.Charset, CharsetUTF8) }

// PostRaw 以 UTF-8 发原始 body（ASPX/ASHX/ASMX —— Java 这三个协议固定 UTF-8）。
func (t *Target) PostRaw(ctx context.Context, body string) *httpx.Response {
	return t.postRawWith(ctx, body, CharsetUTF8, t.Headers)
}

// PostRawCardCharset 以卡片 charset 收发（ASP 明文路径 / 加密器路径 —— Java 用 shellItem.charset）。
func (t *Target) PostRawCardCharset(ctx context.Context, body string) *httpx.Response {
	cs := t.CardCharset()
	return t.postRawWith(ctx, body, cs, t.Headers)
}

// PostRawWithHeaders 与 PostRaw 相同，但协议层显式头（ASMX 的 SOAP 头）拥有最高优先级。
func (t *Target) PostRawWithHeaders(ctx context.Context, body string, headers map[string]string) *httpx.Response {
	c := t.client()
	return c.PostRaw(ctx, t.URL, body, httpx.Options{
		Headers:         t.Headers,
		ProtocolHeaders: headers,
		Proxy:           t.Proxy,
		RequestCharset:  CharsetUTF8,
		ResponseCharset: CharsetUTF8,
		ReadTimeout:     t.Timeout,
	})
}

// PostRawCustomCharset 以指定 charset 发 body 并用同一 charset 解响应（加密器路径需要单独控制）。
func (t *Target) PostRawCustomCharset(ctx context.Context, body, charset string, headers map[string]string) *httpx.Response {
	return t.postRawWith(ctx, body, charset, headers)
}

func (t *Target) postRawWith(ctx context.Context, body, charset string, headers map[string]string) *httpx.Response {
	return t.client().PostRaw(ctx, t.URL, body, httpx.Options{
		Headers:         headers,
		Proxy:           t.Proxy,
		RequestCharset:  charset,
		ResponseCharset: charset, // Java：responseCharset 为空时回落 requestCharset
		ReadTimeout:     t.Timeout,
	})
}

// EncryptorOptions 组装编码器需要的上下文（语言/密码/RSA）。
func (t *Target) EncryptorOptions() encryptor.Options {
	return encryptor.Options{
		Language: lower(t.Language),
		Password: t.Password,
		RSA:      t.RSA,
		URL:      t.URL,
	}
}

func (t *Target) client() *httpx.Client {
	if t.Client != nil {
		return t.Client
	}
	return httpx.New()
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
