// Package ecdh 实现 ECDH v2 隧道协议（客户端侧），对等 Java
// service/ecdh/{EcdhCrypto,EcdhHttpClient,EcdhSession,EcdhShellDriver}.java。
//
// # 协议（全部走 POST body 的 base64 帧，不依赖任何自定义 HTTP 头）
//
//	HS  握手请求   body = b64( "HS" || client_pub_raw(65) )        P-256 壳（PHP/JSP/ASPX/旧 ASP）
//	H2  握手请求   body = b64( "H2" || client_u(32) )              X25519 壳（新 ASP）
//	OK  握手响应   body = b64( "OK" || server_pub || sid_hex(32) || nonce(12) || GCM(K, nonce, ack, aad=sid) )
//	C0  命令请求   body = b64( "C0" || sid_hex(32) || nonce(12) || GCM(Kc, nonce, payload, aad=sid) )
//	C1  命令响应   body = b64( "C1" || nonce(12) || GCM(Kc, nonce, response_layout, aad=sid) )
//
//	server_pub：P-256 为 SEC1 未压缩点(65)，X25519 为 u-coordinate(32)。
//	Z = ECDH(sk_c, pk_s)（ASPX 服务端额外先做一次 SHA-256(Z)，见 serverZ）
//	K = HKDF-SHA256(ikm=Z, salt=sid_bytes, info="aspartame-v2", L=32)
//
// 曲线选择：新 ASP 壳用 X25519（VBScript 里比 P-256 少约 2/3 的域运算，上传体积也小
// 11KB）；其余语言仍是 P-256。客户端优先读 ?aspdbg=1 自检里的 CURVE= 行，读不到时
// 对 ASP 卡先发 H2，对端 404（旧壳不认识该 magic）再回退 HS 并缓存选择。
//
// 旧壳（PHP/JSP/ASPX 及旧 ASP）：ack="OK"，C1 plaintext = response || HMAC-SHA256(hmac_key, sid || response)。
//
// ASP v2.6 棘轮壳：ack="OK2"，每条命令后服务端轮换会话密钥；C1 plaintext =
// response || auth_tag(32) || next_key(32)，auth_tag = HMAC-SHA256(hmac_key, sid || nonce || next_key)。
// 客户端解密后用 next_key 替换当前密钥，旧钥清零；服务端只保留 current + previous 两把，
// 因此事后拿到服务端内存也解不开更早的抓包（previous 覆盖丢包重试的最近一条）。
//
// # 与 Java 的两处有意差异
//
//  1. 旧会话缓存落 store.shell_sessions（master-plan §4.4），进程重启后仍可复用；
//     Java 只在内存里（重启即重握）。落盘的只有 sid 与派生会话密钥，且受 TTL(240s)/uses(48) 约束。
//     **棘轮会话不落盘**（磁盘/WAL 残留旧钥会破坏"旧包不可解"）。
//  2. 帧解析与 440 重试逻辑保持同语义，但**不做** Java 里的递归自调用（那会 StackOverflow），
//     Go 用显式 attempt 循环 + context。
package ecdh

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"aspartame/internal/engine/proto/frames"
)

// 协议常量（与 Java EcdhCrypto 一字不差）。
const (
	// SymmKeyLen 是默认会话密钥长度（AES-256）。
	SymmKeyLen = 32
	// SymmKeyLen128 是 Java 6 无 Unlimited Strength JCE 时的回退密钥长度（AES-128）。
	SymmKeyLen128 = 16
	// GCMNonceLen 是 GCM nonce 长度。
	GCMNonceLen = 12
	// GCMTagLen 是 GCM tag 长度（128 bit）。
	GCMTagLen = 16
	// SessionIDLen 是会话 ID 字节数（hex 后 32 字符）。
	SessionIDLen = 16
	// HKDFInfo 是 HKDF 的 info 串（改这个等于换协议）。
	HKDFInfo = "aspartame-v2"
	// HMACTagLen 是响应完整性 tag 长度（被拼在响应明文尾部）。
	HMACTagLen = 32
)

// ValidSymmKeyLen 返回服务端自检声明的会话密钥长度是否可接受。
func ValidSymmKeyLen(n int) bool { return n == SymmKeyLen || n == SymmKeyLen128 }

// 帧 magic（2 字节，与服务端模板逐字节对应）。
var (
	MagicHS = []byte("HS")
	MagicOK = []byte("OK")
	MagicC0 = []byte("C0")
	MagicC1 = []byte("C1")
)

// AckRatchet 是 ASP v2.6 棘轮壳的握手 ack 明文（旧壳为 "OK"）。
const AckRatchet = "OK2"

// 帧最小长度（Java MIN_OK_FRAME / MIN_C1_FRAME）。
const (
	MinOKFrame = 2 + 65 + 32 + 12 + 16
	MinC1Frame = 2 + 12 + 16
)

// 会话复用上限：客户端提前于服务端（服务端 64 / 300s），避免踩线吃 440。
const (
	MaxUsesClient = 48
	TTLClientMs   = 240_000

	// ASP v2.6 棘轮壳每条命令换钥，服务端上限放宽到 128；客户端提前到 120，
	// TTL 提前到 280s（服务端 300s），把 5~10 秒的 VBScript 握手摊到更多命令上。
	MaxUsesRatchet = 120
	TTLRatchetMs   = 280_000
)

// B64 / Unb64 是协议里统一的 base64（标准表，无换行）。
func B64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// Unb64 解码 base64（空串 → 空切片）。
func Unb64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return []byte{}, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// Hex 小写十六进制。
func Hex(b []byte) string { return hex.EncodeToString(b) }

// Unhex 解析十六进制（长度必须偶数，非法字符报错）。
func Unhex(s string) ([]byte, error) { return hex.DecodeString(strings.TrimSpace(s)) }

// RandomBytes 生成 n 字节随机数。
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("生成随机数失败: %w", err)
	}
	return b, nil
}

// SHA256 摘要（nil → 空输入摘要）。
func SHA256(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

// HMACSHA256 计算 HMAC。
func HMACSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// ConstantTimeEq 常量时间比较。
func ConstantTimeEq(a, b []byte) bool { return hmac.Equal(a, b) }

// GenerateEphemeral 生成 P-256 临时密钥对。
func GenerateEphemeral() (*ecdh.PrivateKey, error) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("生成 P-256 密钥失败: %w", err)
	}
	return priv, nil
}

// EncodePub 把公钥编码成 SEC 1 未压缩点：0x04 || X(32) || Y(32)（共 65 字节）。
func EncodePub(pub *ecdh.PublicKey) []byte { return pub.Bytes() }

// DecodePub 解析 SEC 1 未压缩点。
func DecodePub(sec1 []byte) (*ecdh.PublicKey, error) {
	if len(sec1) != 65 || sec1[0] != 0x04 {
		return nil, fmt.Errorf("无效的 SEC1 未压缩点（长度 %d，首字节 0x%02x）", len(sec1), firstByte(sec1))
	}
	pub, err := ecdh.P256().NewPublicKey(sec1)
	if err != nil {
		return nil, fmt.Errorf("解析 P-256 公钥失败: %w", err)
	}
	return pub, nil
}

// ECDH 计算共享秘密 Z（32 字节）。
func ECDH(priv *ecdh.PrivateKey, peer *ecdh.PublicKey) ([]byte, error) {
	z, err := priv.ECDH(peer)
	if err != nil {
		return nil, fmt.Errorf("ECDH 计算失败: %w", err)
	}
	return z, nil
}

// ---- 曲线选择 ----

// MagicH2 是 X25519 握手请求的 magic（新 ASP 壳）。
var MagicH2 = []byte("H2")

// X25519PubLen 是 X25519 公钥（u-coordinate）字节数。
const X25519PubLen = 32

// MinOKFrameX25519 = "OK" || server_pub(32) || sid_hex(32) || nonce(12) || tag(16)。
const MinOKFrameX25519 = 2 + X25519PubLen + SessionIDLen*2 + GCMNonceLen + GCMTagLen

// Curve 是握手曲线。零值 P-256 保持旧路径默认。
type Curve int

const (
	// CurveP256 是 secp256r1（PHP/JSP/ASPX 壳与旧 ASP 壳）。
	CurveP256 Curve = iota
	// CurveX25519 是 Curve25519（新 ASP 壳）。
	CurveX25519
)

func (c Curve) String() string {
	if c == CurveX25519 {
		return "x25519"
	}
	return "p256"
}

// PubLen 返回该曲线公钥字节数。
func (c Curve) PubLen() int {
	if c == CurveX25519 {
		return X25519PubLen
	}
	return 65
}

// MinOKFrame 返回该曲线握手响应帧的最小长度。
func (c Curve) MinOKFrame() int {
	if c == CurveX25519 {
		return MinOKFrameX25519
	}
	return MinOKFrame
}

// GenerateEphemeralFor 按曲线生成临时密钥对。
func GenerateEphemeralFor(curve Curve) (*ecdh.PrivateKey, error) {
	if curve == CurveX25519 {
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("生成 X25519 密钥失败: %w", err)
		}
		return priv, nil
	}
	return GenerateEphemeral()
}

// DecodePubFor 按曲线解析服务端公钥。
func DecodePubFor(curve Curve, raw []byte) (*ecdh.PublicKey, error) {
	if curve == CurveX25519 {
		if len(raw) != X25519PubLen {
			return nil, fmt.Errorf("无效的 X25519 公钥长度 %d", len(raw))
		}
		pub, err := ecdh.X25519().NewPublicKey(raw)
		if err != nil {
			return nil, fmt.Errorf("解析 X25519 公钥失败: %w", err)
		}
		return pub, nil
	}
	return DecodePub(raw)
}

// HSRequestFrameFor 构造握手请求帧（含 magic）。
func HSRequestFrameFor(curve Curve, clientPub []byte) []byte {
	if curve == CurveX25519 {
		out := make([]byte, 0, 2+X25519PubLen)
		out = append(out, MagicH2...)
		return append(out, clientPub...)
	}
	return HSRequestFrame(clientPub)
}

// HKDF 派生会话密钥（RFC 5869；salt 为空时按 Java 语义退化成 32 个 0）。
func HKDF(ikm, salt []byte, info string, length int) ([]byte, error) {
	if len(salt) == 0 {
		salt = make([]byte, 32)
	}
	out, err := hkdf.Key(sha256.New, ikm, salt, info, length)
	if err != nil {
		return nil, fmt.Errorf("HKDF 派生失败: %w", err)
	}
	return out, nil
}

// XORSeal 是 ECDH_XOR 壳在无 openssl 时使用的 HMAC-SHA256 密钥流加密（XOR）。
// 布局与 GCM 一致：返回 ct || tag(16)；密钥派生/标签输入与 PHP 模板逐字节对齐。
func XORSeal(key, nonce, aad, plain []byte) []byte {
	encKey := HMACSHA256(key, []byte("aspa-xor-enc"))
	macKey := HMACSHA256(key, []byte("aspa-xor-mac"))
	ct := make([]byte, len(plain))
	prefix := make([]byte, 0, len(nonce)+4)
	prefix = append(prefix, nonce...)
	var ctr [4]byte
	for i := 0; i < len(plain); i += 32 {
		binary.BigEndian.PutUint32(ctr[:], uint32(i/32))
		ks := HMACSHA256(encKey, append(prefix, ctr[:]...))
		for j := 0; j < 32 && i+j < len(plain); j++ {
			ct[i+j] = plain[i+j] ^ ks[j]
		}
	}
	tagInput := make([]byte, 0, len(aad)+len(nonce)+len(ct))
	tagInput = append(tagInput, aad...)
	tagInput = append(tagInput, nonce...)
	tagInput = append(tagInput, ct...)
	tag := HMACSHA256(macKey, tagInput)[:16]
	return append(ct, tag...)
}

// XOROpen 校验并解密 XORSeal 的输出；tag 不符返回错误。
func XOROpen(key, nonce, aad, body []byte) ([]byte, error) {
	if len(body) < 16 {
		return nil, errors.New("xor: 密文过短")
	}
	ct := body[:len(body)-16]
	tag := body[len(body)-16:]
	macKey := HMACSHA256(key, []byte("aspa-xor-mac"))
	tagInput := make([]byte, 0, len(aad)+len(nonce)+len(ct))
	tagInput = append(tagInput, aad...)
	tagInput = append(tagInput, nonce...)
	tagInput = append(tagInput, ct...)
	want := HMACSHA256(macKey, tagInput)[:16]
	if !ConstantTimeEq(tag, want) {
		return nil, errors.New("xor: HMAC tag 校验失败")
	}
	encKey := HMACSHA256(key, []byte("aspa-xor-enc"))
	pt := make([]byte, len(ct))
	prefix := make([]byte, 0, len(nonce)+4)
	prefix = append(prefix, nonce...)
	var ctr [4]byte
	for i := 0; i < len(ct); i += 32 {
		binary.BigEndian.PutUint32(ctr[:], uint32(i/32))
		ks := HMACSHA256(encKey, append(prefix, ctr[:]...))
		for j := 0; j < 32 && i+j < len(ct); j++ {
			pt[i+j] = ct[i+j] ^ ks[j]
		}
	}
	return pt, nil
}

// AESGCMEncrypt 用 AES-128/256-GCM 加密（aad 为空时不做 AAD）。
func AESGCMEncrypt(key, nonce, aad, plain []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plain, aad), nil
}

// AESGCMDecrypt 解密（tag 校验失败会返回错误，绝不静默）。
func AESGCMDecrypt(key, nonce, aad, ciphertext []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	out, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("AES-GCM 解密失败（tag 校验不过）: %w", err)
	}
	return out, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if !ValidSymmKeyLen(len(key)) {
		return nil, fmt.Errorf("会话密钥长度必须是 %d 或 %d 字节，实际 %d", SymmKeyLen, SymmKeyLen128, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("初始化 AES 失败: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("初始化 GCM 失败: %w", err)
	}
	return gcm, nil
}

// ---- 帧封装 ----

// HSRequestFrame = "HS" || pk_c(65)。
func HSRequestFrame(clientPub []byte) []byte {
	out := make([]byte, 0, 2+65)
	out = append(out, MagicHS...)
	return append(out, clientPub...)
}

// CmdRequestFrame = "C0" || sid_hex(32) || nonce(12) || ct。
func CmdRequestFrame(sidHex string, nonce, ciphertext []byte) []byte {
	out := make([]byte, 0, 2+32+len(nonce)+len(ciphertext))
	out = append(out, MagicC0...)
	out = append(out, sidHex...)
	out = append(out, nonce...)
	return append(out, ciphertext...)
}

// ---- 响应帧解封装 ----

// UnwrapFrame 从服务端响应里提取一帧（对等 Java EcdhHttpClient.unwrapFrame）。
//
// 兼容三种形态（新单份 / 老双份+填充 / v2.0 手工 chunked），实现见 frames 包。
func UnwrapFrame(rawBody string, magic []byte, minBytes int) ([]byte, error) {
	return frames.Unwrap(rawBody, magic, minBytes)
}

// Preview 截断文本（日志/错误信息用）。
func Preview(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func firstByte(b []byte) byte {
	if len(b) == 0 {
		return 0
	}
	return b[0]
}
