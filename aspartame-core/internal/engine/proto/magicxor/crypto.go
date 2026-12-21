// Package magicxor 实现 MAGIC_XOR 隧道协议（客户端侧）。
//
// MAGIC_XOR = MAGIC 的密钥演化（每命令棘轮 + 一次性 DH 换根）叠加 ECDH_XOR 的
// 轻量对称层：没有 AES、没有定长填充、没有 SID、没有 LEN 字段、没有 window-1。
//
// # 威胁模型（与 MAGIC v3 一致，改协议前先读）
//
// 防守方在任意时刻拿到【shell 文件 + 全部 pcap + 当前会话状态下】时，不得解密出
// 早于当前那一步的任何命令/输出：
//   - 只有 DH 公钥 C/S 上线；链值 K、Z、私钥 x/y 永不上线；
//   - 每条命令后双方本地推进 K_{i+1} = HMAC-SHA256(K_i, "s")，旧值擦除；
//   - 每 MaxUsesServer 条命令强制换根：客户端发起一次性 DH，双方用
//     K_new = MIX(KEY, ROOT) 重新起链。当前状态持有者没有 x/y 算不出 Z，
//     过不了换根，因此最多解到下一次换根。
//   - 长期 KEY 只做握手认证与换根混合，不派生任何保密密钥。
//   - 不抗重放/抗篡改/抗中间人（4 字节 tag 只做帧自检），与 MAGIC 一致。
//
// # 帧布局（全部 base64 后作为 POST body；没有明文类型字节）
//
//	握手请求 = R(16) || C(256) || T(4)   T = HMAC(KEY, "h0" || R || C)[:4]
//	握手响应 = R'(16)|| S(256) || T(4)   T = HMAC(KEY, "h1" || R' || S)[:4]
//	命令请求 = R(16) || CT || T(4)       T = HMAC(K_mac, "c" || R || CT)[:4]
//	命令响应 = R'(16)|| CT'|| T'(4)      T'= HMAC(K_mac, "p" || R' || CT')[:4]
//
//	CT = HMAC-SHA256 密钥流（每 32 字节一块：KS_i = HMAC(K_enc, R || be32(i))）
//
// 握手帧固定 276 字节；命令帧长度 = 20 + 明文长度。服务端先按 276 试握手 tag，
// 失败再按命令解析，因此不需要类型字节。
//
// Classic ASP 变体（sendASP）：有限域 DH 换成 X25519——C/S 为 32 字节 u 坐标，
// 握手帧 52 字节，服务端先按 52 试握手 tag。ROOT/MixRoot 公式与上表相同，
// 只是 Z/C/S 的线长从 256 变 32；不支持拼接换根（走单独握手）。
//
// # 派生
//
//	K_enc = SHA256(K || "e")     K_mac = SHA256(K || "m")
//	K_{i+1} = HMAC-SHA256(K_i, "s")
//	ROOT  = SHA256(Z || KEY || C || S || R || R' || "r")
//	K_new = HMAC-SHA256(HMAC(KEY,"x") || HMAC(ROOT,"x"), "y")
//
// 换根基准固定为 KEY（不混入旧链）：任何一次握手都会原地重置目标端状态，
// 因此响应丢失/链失步都能靠"重握手"自愈，不会出现新旧基准对不上的死锁。
// 旧链值即用即毁，且无法由新链反推，历史不可回解这一性质不受影响。
package magicxor

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	magic1 "aspartame/internal/engine/proto/magic"
)

// 协议常量。
const (
	// KeyLen 长期认证密钥长度（32 字节，只来自卡片 hmacKeyBase64）。
	KeyLen = 32
	// NonceLen 帧内随机数 R 的长度（同时是密钥流的 nonce）。
	NonceLen = 16
	// PubLen DH 公钥/共享秘密的固定线上长度（2048 位大端）。
	PubLen = 256
	// TagLen 帧 tag 截断长度。
	TagLen = 4
	// HandshakeLen 握手帧固定长度（R + C/S + T）。
	HandshakeLen = NonceLen + PubLen + TagLen
	// PubLenX25519 / HandshakeLenX25519 是 Classic ASP 变体的线长（X25519 u 坐标）。
	PubLenX25519       = 32
	HandshakeLenX25519 = NonceLen + PubLenX25519 + TagLen
	// PubLenP256 / HandshakeLenP256 是 C# 变体的线长（P-256 SEC1 公钥 65B，握手帧 85B；Z 为 32B X 坐标）。
	PubLenP256       = 65
	SharedLenP256    = 32
	HandshakeLenP256 = NonceLen + PubLenP256 + TagLen
	// MinFrameLen 命令帧最小长度（R + T，明文可为空）。
	MinFrameLen = NonceLen + TagLen

	// MaxUsesServer 服务端在多少条命令后强制换根。
	MaxUsesServer = 16
	// MaxUsesClient 客户端提前换根的条数。
	MaxUsesClient = 12
	// ASP 变体的放宽上限：64 条或 4MiB 明文（先到者）换根；服务端硬顶 M2_MAX_USES=80。
	ASPMaxUsesClient  = 64
	ASPMaxBytesClient = 4 << 20
	// TTLClientMs 客户端提前换根的 TTL（毫秒）。
	TTLClientMs = 90_000
)

// 标签串（冻结，不要改）。
const (
	LabelHandshake0 = "h0"
	LabelHandshake1 = "h1"
	LabelCommand    = "c"
	LabelResponse   = "p"
	LabelEnc        = "e"
	LabelMac        = "m"
	LabelStep       = "s"
	LabelRoot       = "r"
	LabelMix        = "x"
	LabelMixStep    = "y"
)

// ErrTagMismatch 表示帧 tag 不匹配。
var ErrTagMismatch = errors.New("MAGIC_XOR tag 不匹配")

// B64 标准 base64（无换行）。
func B64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// Unb64 解码 base64。
func Unb64(s string) ([]byte, error) { return magic1.Unb64(s) }

// Hex 小写十六进制。
func Hex(b []byte) string { return hex.EncodeToString(b) }

// Unhex 解析十六进制。
func Unhex(s string) ([]byte, error) { return hex.DecodeString(s) }

// RandomBytes 生成 n 字节随机数。
func RandomBytes(n int) ([]byte, error) { return magic1.RandomBytes(n) }

// SHA256 摘要。
func SHA256(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

// HMACSHA256 完整 HMAC-SHA256。
func HMACSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// ConstantTimeEq 常量时间比较；长度不同直接 false。
func ConstantTimeEq(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	return hmac.Equal(a, b)
}

// DeriveEncKey K_enc = SHA256(K || "e")。
func DeriveEncKey(k []byte) []byte { return SHA256(concat(k, []byte(LabelEnc))) }

// DeriveMacKey K_mac = SHA256(K || "m")。
func DeriveMacKey(k []byte) []byte { return SHA256(concat(k, []byte(LabelMac))) }

// Step K_{i+1} = HMAC-SHA256(K_i, "s")。
func Step(k []byte) []byte { return HMACSHA256(k, []byte(LabelStep)) }

// DeriveRoot ROOT = SHA256(Z || KEY || C || S || R || R' || "r")。
// Z/C/S 必须是固定 256 字节大端。
func DeriveRoot(z, key, c, s, r, r2 []byte) ([]byte, error) {
	if len(z) != PubLen || len(c) != PubLen || len(s) != PubLen {
		return nil, fmt.Errorf("MAGIC_XOR 换根: Z/C/S 必须是 %d 字节", PubLen)
	}
	if len(key) != KeyLen || len(r) != NonceLen || len(r2) != NonceLen {
		return nil, errors.New("MAGIC_XOR 换根: KEY/R/R' 长度不对")
	}
	return SHA256(concat(z, key, c, s, r, r2, []byte(LabelRoot))), nil
}

// DeriveRootX25519 是 ASP 变体的换根派生：公式与 DeriveRoot 相同，
// 只是 Z/C/S 改为 X25519 的 32 字节 u 坐标。
func DeriveRootX25519(z, key, c, s, r, r2 []byte) ([]byte, error) {
	if len(z) != PubLenX25519 || len(c) != PubLenX25519 || len(s) != PubLenX25519 {
		return nil, fmt.Errorf("MAGIC_XOR ASP 换根: Z/C/S 必须是 %d 字节", PubLenX25519)
	}
	if len(key) != KeyLen || len(r) != NonceLen || len(r2) != NonceLen {
		return nil, errors.New("MAGIC_XOR ASP 换根: KEY/R/R' 长度不对")
	}
	return SHA256(concat(z, key, c, s, r, r2, []byte(LabelRoot))), nil
}

// DeriveRootP256 是 C# 变体的换根派生：公式与 DeriveRoot 相同，只是
// Z 为 P-256 共享秘密经 CNG 默认 SHA-256 KDF 后的值（32 字节，调用方先做 SHA256(原始X)，
// 见 handshakeCngP256）、C/S 为 SEC1 未压缩公钥（65 字节）。
func DeriveRootP256(z, key, c, s, r, r2 []byte) ([]byte, error) {
	if len(z) != SharedLenP256 || len(c) != PubLenP256 || len(s) != PubLenP256 {
		return nil, fmt.Errorf("换根: Z/C/S 必须是 %d/%d/%d 字节", SharedLenP256, PubLenP256, PubLenP256)
	}
	if len(key) != KeyLen || len(r) != NonceLen || len(r2) != NonceLen {
		return nil, errors.New("换根: KEY/R/R' 长度不对")
	}
	return SHA256(concat(z, key, c, s, r, r2, []byte(LabelRoot))), nil
}

// P256Public 由 32 字节私钥算 P-256 公钥（SEC1 未压缩形式，65 字节，C# 壳走 CNG）。
func P256Public(priv []byte) ([]byte, error) {
	if len(priv) != SharedLenP256 {
		return nil, fmt.Errorf("P-256 私钥必须是 %d 字节", SharedLenP256)
	}
	k, err := ecdh.P256().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

// P256Shared 计算共享秘密 X 坐标（32 字节）；对端公钥非法（长度/前缀/不在曲线上）时返回 error。
func P256Shared(priv, peerPub []byte) ([]byte, error) {
	if len(priv) != SharedLenP256 || len(peerPub) != PubLenP256 {
		return nil, fmt.Errorf("P-256 私钥/公钥必须是 %d/%d 字节", SharedLenP256, PubLenP256)
	}
	peer, err := ecdh.P256().NewPublicKey(peerPub)
	if err != nil {
		return nil, err
	}
	k, err := ecdh.P256().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return k.ECDH(peer)
}

// X25519Public 由 32 字节私钥算公钥 u 坐标（Classic ASP 握手用）。
func X25519Public(priv []byte) ([]byte, error) {
	if len(priv) != PubLenX25519 {
		return nil, fmt.Errorf("X25519 私钥必须是 %d 字节", PubLenX25519)
	}
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

// X25519Shared 计算共享秘密 Z；对端为低阶点时返回 error。
func X25519Shared(priv, peerPub []byte) ([]byte, error) {
	if len(priv) != PubLenX25519 || len(peerPub) != PubLenX25519 {
		return nil, fmt.Errorf("X25519 私钥/公钥必须是 %d 字节", PubLenX25519)
	}
	peer, err := ecdh.X25519().NewPublicKey(peerPub)
	if err != nil {
		return nil, err
	}
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return k.ECDH(peer)
}

// MixRoot K_new = HMAC(HMAC(KEY,"x") || HMAC(ROOT,"x"), "y")。
func MixRoot(base, root []byte) ([]byte, error) {
	if len(base) != KeyLen || len(root) != sha256.Size {
		return nil, errors.New("MAGIC_XOR 换根: 基准键或 ROOT 长度不对")
	}
	left := HMACSHA256(base, []byte(LabelMix))
	right := HMACSHA256(root, []byte(LabelMix))
	return HMACSHA256(concat(left, right), []byte(LabelMixStep)), nil
}

// CommandTag T = HMAC(K_mac, label || R || CT)[:4]。
func CommandTag(kMac []byte, label string, r, ct []byte) []byte {
	return HMACSHA256(kMac, concat([]byte(label), r, ct))[:TagLen]
}

// HandshakeTag T = HMAC(KEY, label || R || C/S)[:4]。
func HandshakeTag(key []byte, label string, r, pub []byte) []byte {
	return HMACSHA256(key, concat([]byte(label), r, pub))[:TagLen]
}

// KeystreamXOR 用 HMAC-SHA256 密钥流加/解密：
// KS_i = HMAC(k, nonce || be32(i))，每块 32 字节。
func KeystreamXOR(key, nonce, data []byte) []byte {
	out := make([]byte, len(data))
	prefix := make([]byte, len(nonce)+4)
	copy(prefix, nonce)
	var ctr [4]byte
	for off := 0; off < len(data); off += sha256.Size {
		binary.BigEndian.PutUint32(ctr[:], uint32(off/sha256.Size))
		copy(prefix[len(nonce):], ctr[:])
		ks := HMACSHA256(key, prefix)
		for i := 0; i < sha256.Size && off+i < len(data); i++ {
			out[off+i] = data[off+i] ^ ks[i]
		}
	}
	return out
}

// SealCommand 组装一帧命令/响应（R 随机）。
func SealCommand(kEnc, kMac []byte, label string, plain []byte) ([]byte, error) {
	r, err := RandomBytes(NonceLen)
	if err != nil {
		return nil, err
	}
	return SealCommandWithNonce(kEnc, kMac, label, plain, r)
}

// SealCommandWithNonce 与 SealCommand 相同，但使用调用方给的 R（测试/复现帧用）。
func SealCommandWithNonce(kEnc, kMac []byte, label string, plain, r []byte) ([]byte, error) {
	if len(r) != NonceLen {
		return nil, fmt.Errorf("MAGIC_XOR R 必须是 %d 字节", NonceLen)
	}
	ct := KeystreamXOR(kEnc, r, plain)
	frame := make([]byte, 0, len(r)+len(ct)+TagLen)
	frame = append(frame, r...)
	frame = append(frame, ct...)
	frame = append(frame, CommandTag(kMac, label, r, ct)...)
	return frame, nil
}

// SplitCommandFrame 把帧拆成 R / CT / T。
func SplitCommandFrame(frame []byte) (r, ct, tag []byte, err error) {
	if len(frame) < MinFrameLen {
		return nil, nil, nil, fmt.Errorf("MAGIC_XOR 帧太短: %d", len(frame))
	}
	return frame[:NonceLen], frame[NonceLen : len(frame)-TagLen], frame[len(frame)-TagLen:], nil
}

// VerifyCommandTag 校验命令/响应 tag。
func VerifyCommandTag(kMac []byte, label string, r, ct, tag []byte) bool {
	return ConstantTimeEq(tag, CommandTag(kMac, label, r, ct))
}

// OpenCommand 校验 tag 并解密。
func OpenCommand(frame, kEnc, kMac []byte, label string) ([]byte, error) {
	r, ct, tag, err := SplitCommandFrame(frame)
	if err != nil {
		return nil, err
	}
	if !VerifyCommandTag(kMac, label, r, ct, tag) {
		return nil, ErrTagMismatch
	}
	return KeystreamXOR(kEnc, r, ct), nil
}

// SealHandshakeRequest 组装握手请求 R||C||T（C = 2^x mod p）。
func SealHandshakeRequest(key []byte, p, x *big.Int) (frame, c, r []byte, err error) {
	r, err = RandomBytes(NonceLen)
	if err != nil {
		return nil, nil, nil, err
	}
	return sealHandshakeRequestWithNonce(key, p, x, r)
}

func sealHandshakeRequestWithNonce(key []byte, p, x *big.Int, r []byte) (frame, c, rr []byte, err error) {
	if len(key) != KeyLen || len(r) != NonceLen {
		return nil, nil, nil, errors.New("MAGIC_XOR 握手请求参数长度不对")
	}
	c = magic1.PublicValue(p, x)
	frame = make([]byte, 0, HandshakeLen)
	frame = append(frame, r...)
	frame = append(frame, c...)
	frame = append(frame, HandshakeTag(key, LabelHandshake0, r, c)...)
	return frame, c, r, nil
}

// OpenHandshakeRequest 校验并拆出握手请求的 R/C。
func OpenHandshakeRequest(frame, key []byte, p *big.Int) (r, c []byte, err error) {
	if len(frame) != HandshakeLen {
		return nil, nil, fmt.Errorf("MAGIC_XOR 握手请求长度错误: %d", len(frame))
	}
	r = frame[:NonceLen]
	c = frame[NonceLen : NonceLen+PubLen]
	tag := frame[NonceLen+PubLen:]
	if !ConstantTimeEq(tag, HandshakeTag(key, LabelHandshake0, r, c)) {
		return nil, nil, ErrTagMismatch
	}
	if err := magic1.ValidatePeerPub(p, c); err != nil {
		return nil, nil, err
	}
	return r, c, nil
}

// SealHandshakeResponse 组装握手响应 R'||S||T。
func SealHandshakeResponse(key, r, s []byte) ([]byte, error) {
	if len(key) != KeyLen || len(r) != NonceLen || len(s) != PubLen {
		return nil, errors.New("MAGIC_XOR 握手响应参数长度不对")
	}
	frame := make([]byte, 0, HandshakeLen)
	frame = append(frame, r...)
	frame = append(frame, s...)
	frame = append(frame, HandshakeTag(key, LabelHandshake1, r, s)...)
	return frame, nil
}

// OpenHandshakeResponse 校验并拆出握手响应的 R'/S。
func OpenHandshakeResponse(frame, key []byte, p *big.Int) (r, s []byte, err error) {
	if len(frame) != HandshakeLen {
		return nil, nil, fmt.Errorf("MAGIC_XOR 握手响应长度错误: %d", len(frame))
	}
	r = frame[:NonceLen]
	s = frame[NonceLen : NonceLen+PubLen]
	tag := frame[NonceLen+PubLen:]
	if !ConstantTimeEq(tag, HandshakeTag(key, LabelHandshake1, r, s)) {
		return nil, nil, ErrTagMismatch
	}
	if err := magic1.ValidatePeerPub(p, s); err != nil {
		return nil, nil, err
	}
	return r, s, nil
}

// ParsePrimeHex 解析生成器写进壳里的 DH 素数（位数随语言：JSP 1024、其余 2048）。
func ParsePrimeHex(s string) (*big.Int, error) { return magic1.ParsePrimeHex(s) }

// SharedSecret 计算 Z = peer^x mod p（固定 256 字节大端）。
func SharedSecret(p *big.Int, peerPub []byte, x *big.Int) ([]byte, error) {
	return magic1.SharedSecret(p, peerPub, x)
}

// RandomScalar 生成 256 位随机指数（>1）。
func RandomScalar() (*big.Int, error) { return magic1.RandomScalar() }

// Preview 截断文本（日志/错误信息用）。
func Preview(s string, max int) string { return magic1.Preview(s, max) }

func concat(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
