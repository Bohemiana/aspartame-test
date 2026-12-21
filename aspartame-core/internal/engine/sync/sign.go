// Package sync 实现"卡片同步"协议：HMAC-SHA256 请求签名（客户端/服务端两侧）与卡片 JSON 编解码。
//
// 口径与 Java 版严格对称（master-plan §3.6 / stage3 细化计划的"口径核实结论"）：
//
//	canonical = METHOD + "\n" + PATH + "\n" + ts + "\n" + nonce + "\n" + sha256Hex(body)
//	头：X-Asp-Key / X-Asp-Ts / X-Asp-Nonce / X-Asp-Sig（小写 hex HMAC-SHA256）
//
// 签名刻意不含 host/端口（换域名、走反代、改端口都不失效）；密钥从不随请求传输。
// 黄金向量见 sync_test.go（与 Java SyncAuthServiceTest / ShellCardCodecTest 同源）。
package sync

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
)

// 签名头名（与 Java 版逐字一致）。
const (
	HeaderKeyID = "X-Asp-Key"
	HeaderTS    = "X-Asp-Ts"
	HeaderNonce = "X-Asp-Nonce"
	HeaderSig   = "X-Asp-Sig"
)

// MaxSkewMillis 时间戳允许偏移（毫秒）；两端都是 5 分钟。
const MaxSkewMillis = 5 * 60 * 1000

// DefaultKeyID 是设置界面/服务端默认使用的密钥标识。
//
// 必须是纯 ASCII（它作为 X-Asp-Key 请求头发送，HTTP 头只允许 latin-1）。
// 注：Java GUI 在 keyId 为空时会发 "默认"（历史怪癖），Go 端统一用 "default"（见偏差记录 #4）。
const DefaultKeyID = "default"

// ToHex 小写 hex（与 Java Character.forDigit 输出一致）。
func ToHex(b []byte) string { return hex.EncodeToString(b) }

// SHA256Hex 计算 s 的 SHA-256 小写 hex（签名串最后一段用）。
func SHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return ToHex(sum[:])
}

// Canonical 拼签名串（顺序与分隔符必须与 Java 逐字节一致）。
func Canonical(method, path string, ts int64, nonce, body string) string {
	return method + "\n" + path + "\n" + strconv.FormatInt(ts, 10) + "\n" + nonce + "\n" + SHA256Hex(body)
}

// Sign 计算 HMAC-SHA256 签名（小写 hex）。
func Sign(secret, method, path string, ts int64, nonce, body string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(Canonical(method, path, ts, nonce, body)))
	return ToHex(mac.Sum(nil))
}

// NewNonce 生成 16 字节随机数的 hex 串（32 字符）。
func NewNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand 失败属于灾难级环境问题（Java SecureRandom 同样不可恢复）
		panic("sync: 安全随机数不可用: " + err.Error())
	}
	return hex.EncodeToString(b)
}
