package httpx

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

// ProxyConfig 是每张卡片自己的代理设置（对等 Java HttpUtil.ProxyConfig + ProxyUtil）。
//
// 语义与 Java 一致：勾了"启用代理"但地址/端口不合法时**直连**，并且只警告一次
// （Java 的 isUsable/unusableReason —— 静默直连是最难排查的故障模式，所以一定要留痕）。
type ProxyConfig struct {
	Enabled  bool
	Host     string
	Port     int
	Username string
	Password string
}

// Usable 表示配置完整、可以真的走代理。
func (p *ProxyConfig) Usable() bool {
	return p != nil && p.Enabled && strings.TrimSpace(p.Host) != "" && p.Port > 0
}

// HasAuth 表示需要代理认证。
func (p *ProxyConfig) HasAuth() bool {
	return p != nil && p.Username != "" && p.Password != ""
}

// URL 返回代理 URL（不可用时返回 nil）。
func (p *ProxyConfig) URL() *url.URL {
	if !p.Usable() {
		return nil
	}
	return &url.URL{Scheme: "http", Host: p.Host + ":" + strconv.Itoa(p.Port)}
}

// Key 是连接池分桶键。
func (p *ProxyConfig) Key() string {
	if !p.Usable() {
		return ""
	}
	u := url.URL{Scheme: "http", Host: p.Host + ":" + strconv.Itoa(p.Port), User: url.User(p.Username)}
	return u.String()
}

// Describe 生成人话描述（日志用）。
func (p *ProxyConfig) Describe() string {
	if p == nil || !p.Enabled {
		return "直连（未启用代理）"
	}
	if !p.Usable() {
		return "直连（代理配置无效：" + p.unusableReason() + "）"
	}
	return p.Host + ":" + strconv.Itoa(p.Port)
}

func (p *ProxyConfig) unusableReason() string {
	if p.Host == "" {
		return "已勾选「使用代理」但代理地址为空"
	}
	if p.Port <= 0 {
		return "已勾选「使用代理」但代理端口无效"
	}
	return ""
}

var (
	warnedMu sync.Mutex
	warned   = map[string]bool{}
)

// WarnOnce 保证同一原因只提示一次（Java ProxyConfig.warnOnce 同款）。
func (p *ProxyConfig) WarnOnce() {
	if p == nil || !p.Enabled || p.Usable() {
		return
	}
	msg := p.unusableReason() + " —— 本次请求回退为直连"
	warnedMu.Lock()
	defer warnedMu.Unlock()
	if warned[msg] {
		return
	}
	warned[msg] = true
	logWarn(msg)
}

// NewProxyConfig 从卡片字段构造（端口是字符串，Java 卡片如此）。
func NewProxyConfig(enabled bool, host, port, username, password string) *ProxyConfig {
	pc := &ProxyConfig{Enabled: enabled, Host: strings.TrimSpace(host), Username: username, Password: password}
	if n, err := strconv.Atoi(strings.TrimSpace(port)); err == nil {
		pc.Port = n
	}
	return pc
}

// insecureTLSConfig 关闭证书校验（webshell 目标自签证书是常态，§8.3），但保留 TLS 1.2 下限。
func insecureTLSConfig() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, // #nosec G402 —— 有意为之，见上
		MinVersion:         tls.VersionTLS12,
	}
}

// basicAuth 生成 Basic 认证头值。
func basicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func bytesReader(b []byte) *bytes.Reader {
	if b == nil {
		return bytes.NewReader(nil)
	}
	return bytes.NewReader(b)
}

// Clip 截断长文本供日志/预览使用（Java LogUtil.clip 语义）。
func Clip(s string, n int) string {
	if n <= 0 || len(s) <= n {
		return s
	}
	return fmt.Sprintf("%s…(len=%d)", s[:n], len(s))
}
