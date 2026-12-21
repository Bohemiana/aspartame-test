// Package magic 实现 MAGIC 隧道协议（客户端侧）。PHP 使用 multisession.go 的 v3
// 多会话（每个 scope 一个 SID/链，状态文件在 sys_get_temp_dir()，换根同 SID 原地覆盖）；
// 其它语言使用本文件的 v2 单链。v1 的 "M0/M1/M2/M3"、
// 明文 SID、长期密钥派生会话密钥以及写 ks.dat 的做法已全部删除，v1 壳直接失效。
//
// # 威胁模型（决定取舍，改协议前先读）
//
// 防守方在任意时刻拿到【shell 文件 + 全部 pcap + 当前会话密钥载体】时，
// 不得解密出"早于当前那一步"的任何命令/输出。为此：
//   - 只有 DH 公钥 C/S 上线；链值 K、Z、客户端私钥 x、服务端私钥 y 永不上线；
//   - 每条命令后双方本地推进链值 K_{i+1} = HMAC-SHA256(K_i, "aspa-step")；
//   - 定期用一次性 DH 换根，并把旧链值混入新根（没有旧链就无法接上）；
//   - 不尝试抗重放/抗篡改/抗中间人；这些明确不在威胁模型内。
//
// # 帧布局（非 PHP v2 单链；全部 base64 后作为 POST body；没有明文类型头、没有明文 SID、没有计数器）
//
// PHP v3 的命令帧另有 16 字节 SID 前缀（公开值，tag 覆盖 SID），握手/拼接帧见
// multisession.go。
//
//	握手请求 = R(16) || C(256) || T(4)      T = HMAC(KEY, "aspa-hs0" || R || C)[:4]
//	握手响应 = R'(16)|| S(256) || T(4)      T = HMAC(KEY, "aspa-hs1" || R' || S)[:4]
//	命令请求 = R(16) || CT || T(4)          T = HMAC(K_mac_i, "aspa-cmd" || R || CT)[:4]
//	命令响应 = R'(16)|| CT'|| T'(4)         T'= HMAC(K_mac_i, "aspa-rsp" || R' || CT')[:4]
//
//	CT = AES-256-CTR(K_enc_i, IV=R, LEN(2,BE) || 明文 || 随机填充)
//	LEN 是真实明文长度；帧总长度向上取整到 {64,128,256,512,1024,2048,4096}，
//	超过 4096 的负载（文件分块）按 4096 的整数倍对齐。
//
// # 派生（KEY 只用于认证，不参与任何承载保密性的派生）
//
//	K_enc_i = SHA256(K_i || "aspa-e")
//	K_mac_i = SHA256(K_i || "aspa-m")
//	K_{i+1} = HMAC-SHA256(K_i, "aspa-step")
//	ROOT    = SHA256(Z || KEY || C || S || R || R' || "aspa-root")   // Z/C/S 固定 256 字节大端
//	K_new   = HMAC-SHA256(HMAC(K_prev,"aspa-mix") || HMAC(ROOT,"aspa-mix"), "aspa-step2")
//
// 换根时 K_prev 是双方当前链值（首次部署没有旧链时用 KEY 作为种子）；新链写回载体后
// 旧链不再保留，只有窗口 1 需要的一把 K_{i-1} 例外（见下）。
//
// # 轮换与窗口 1（非 PHP 单链；PHP v3 见 multisession.go 的 128 条/4 MiB 拼接换根）
//
//	服务端 16 次 / 120s；客户端 12 次 / 90s 提前换根。
//	服务端在成功解密、准备响应时推进（响应仍用请求那一把 K）；客户端收到有效响应后推进。
//	响应丢失时客户端会落后一步：服务端额外保存 K_{i-1}，下一次命令只允许用 K_{i-1}
//	校验一次 tag；同一把旧链第二次出现直接 440。这个窗口固定最多多泄露 1 条命令，
//	不许扩大成通用宽限。
//
// # 每语言载体
//
//	PHP   v3 多会话：每个 scope 一个 SID/临时文件（sys_get_temp_dir()/.m<壳标识><SID>）
//	      仅存该会话的 K_cur/K_prev；命令先推进再执行；链每 128 条/4 MiB 把
//	      新 DH 握手拼进触发命令（同 SID 原地覆盖），旧壳退回单独握手；sweep 24h
//	JSP   static ConcurrentMap（进程内存；不写 ks.dat）
//	.NET  static Dictionary + lock（进程内存；不写 ks.dat）
//	ASP   X25519 变体：握手帧 52 字节（C/S 为 32 字节 u 坐标），单独握手
//	      （基准恒为 KEY，不混旧链、不拼接）、状态只存 Application 内存
//	      （cur|prev|uses|ts，不落盘），窗口 1 与其它语言一致。
//
// # 两条不能退回 v1 的结论
//
//  1. 轮换公开标识符（SID/帧头/计数器）没有意义：它们本来就随 pcap 永久可见，
//     公开值换得再勤也不能阻止防守方把历史流量归到一起。真正要换的只有链值。
//  2. 密钥一旦完整上线，它的寿命就等于 pcap 的寿命。所以链值/Z/私钥一律不落线上，
//     上线只允许 DH 公钥；长期 KEY 只做握手认证与换根混合，不派生会话保密密钥。
package magic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// 协议常量。
const (
	// KeyLen 长期认证密钥长度（32 字节，只来自卡片 hmacKeyBase64）。
	KeyLen = 32
	// NonceLen 帧内随机数 R 的长度（同时是 AES-CTR 初始计数器）。
	NonceLen = 16
	// PubLen DH 公钥/共享秘密的固定线上长度（2048 位大端）。
	PubLen = 256
	// TagLen 帧 tag 截断长度。
	TagLen = 4
	// PlainLenBytes LEN 字段长度（4 字节大端，MAGIC v3）。
	PlainLenBytes = 4
	// MaxPlainLen 单帧明文上限（4 字节 LEN 的无符号上限）。
	MaxPlainLen = 0xFFFFFFFF
	// MinCmdFrame 命令帧最小长度（R + LEN + T）。
	MinCmdFrame = NonceLen + PlainLenBytes + TagLen
	// HandshakeFrameLen 握手帧固定长度（R + C/S + T）。
	HandshakeFrameLen = NonceLen + PubLen + TagLen
	// PubLenX25519 / HandshakeFrameLenX25519 是 Classic ASP 变体的线长（X25519 u 坐标，握手帧 52B）。
	PubLenX25519            = 32
	HandshakeFrameLenX25519 = NonceLen + PubLenX25519 + TagLen
	// PubLenP256 / HandshakeFrameLenP256 是 C# 变体的线长（P-256 SEC1 公钥 65B，握手帧 85B；Z 为 32B X 坐标）。
	PubLenP256            = 65
	SharedLenP256         = 32
	HandshakeFrameLenP256 = NonceLen + PubLenP256 + TagLen
	// PrimeBits 非 JSP 生成时的默认 DH 素数位数；JSP 为 1024（生成器侧常量）。
	PrimeBits = 2048

	// MaxUsesServer 服务端在多少条命令后强制换根。
	MaxUsesServer = 16
	// TTLServersMs 服务端链值最长寿命（毫秒）。
	TTLServersMs = 120_000
	// MaxUsesClient 客户端提前换根的条数。
	MaxUsesClient = 12
	// ASP 变体的放宽上限：64 条或 4MiB 明文（先到者）换根；服务端硬顶 MG_MAX_USES=80。
	ASPMaxUsesClient  = 64
	ASPMaxBytesClient = 4 << 20
	// TTLClientMs 客户端提前换根的 TTL（毫秒）。
	TTLClientMs = 90_000
)

// 标签串（冻结，不要改）。
const (
	LabelCommand    = "aspa-cmd"
	LabelResponse   = "aspa-rsp"
	LabelHandshake0 = "aspa-hs0"
	LabelHandshake1 = "aspa-hs1"
	LabelEnc        = "aspa-e"
	LabelMac        = "aspa-m"
	LabelStep       = "aspa-step"
	LabelRoot       = "aspa-root"
	LabelMix        = "aspa-mix"
	LabelRootStep   = "aspa-step2"
)

// frameBuckets 是命令帧总长度的填充档位。超过 4096 的负载按 4096 整数倍对齐
// （文件分块最大 2MB，必须能通过；帧格式与 tag 不变）。
var frameBuckets = []int{64, 128, 256, 512, 1024, 2048, 4096}

// ErrTagMismatch 表示帧 tag 不匹配。
var ErrTagMismatch = errors.New("MAGIC tag 不匹配")

// B64 标准 base64（无换行）。
func B64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// Unb64 解码 base64（空串 → 空切片；忽略首尾空白）。
func Unb64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return []byte{}, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// Hex 小写十六进制。
func Hex(b []byte) string { return hex.EncodeToString(b) }

// Unhex 解析十六进制。
func Unhex(s string) ([]byte, error) { return hex.DecodeString(strings.TrimSpace(s)) }

// RandomBytes 生成 n 字节随机数。
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("生成随机数失败: %w", err)
	}
	return b, nil
}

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

// DeriveEncKey K_enc = SHA256(K || "aspa-e")。
func DeriveEncKey(k []byte) []byte { return SHA256(concat(k, []byte(LabelEnc))) }

// DeriveMacKey K_mac = SHA256(K || "aspa-m")。
func DeriveMacKey(k []byte) []byte { return SHA256(concat(k, []byte(LabelMac))) }

// Step K_{i+1} = HMAC-SHA256(K_i, "aspa-step")。
func Step(k []byte) []byte { return HMACSHA256(k, []byte(LabelStep)) }

// DeriveRoot ROOT = SHA256(Z || KEY || C || S || R || R' || "aspa-root")。
// Z/C/S 必须是固定 256 字节大端（由 FixedBytes 生成）。
func DeriveRoot(z, key, c, s, r, r2 []byte) ([]byte, error) {
	if len(z) != PubLen || len(c) != PubLen || len(s) != PubLen {
		return nil, fmt.Errorf("MAGIC 换根: Z/C/S 必须是 %d 字节", PubLen)
	}
	if len(key) != KeyLen || len(r) != NonceLen || len(r2) != NonceLen {
		return nil, errors.New("MAGIC 换根: KEY/R/R' 长度不对")
	}
	return SHA256(concat(z, key, c, s, r, r2, []byte(LabelRoot))), nil
}

// DeriveRootX25519 是 ASP 变体的换根派生：公式与 DeriveRoot 相同，
// 只是 Z/C/S 改为 X25519 的 32 字节 u 坐标。
func DeriveRootX25519(z, key, c, s, r, r2 []byte) ([]byte, error) {
	if len(z) != PubLenX25519 || len(c) != PubLenX25519 || len(s) != PubLenX25519 {
		return nil, fmt.Errorf("MAGIC ASP 换根: Z/C/S 必须是 %d 字节", PubLenX25519)
	}
	if len(key) != KeyLen || len(r) != NonceLen || len(r2) != NonceLen {
		return nil, errors.New("MAGIC ASP 换根: KEY/R/R' 长度不对")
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

// MixRoot K_new = HMAC(HMAC(K_prev,"aspa-mix") || HMAC(ROOT,"aspa-mix"), "aspa-step2")。
func MixRoot(kPrev, root []byte) ([]byte, error) {
	if len(kPrev) != KeyLen || len(root) != sha256.Size {
		return nil, errors.New("MAGIC 换根: 旧链值或 ROOT 长度不对")
	}
	left := HMACSHA256(kPrev, []byte(LabelMix))
	right := HMACSHA256(root, []byte(LabelMix))
	return HMACSHA256(concat(left, right), []byte(LabelRootStep)), nil
}

// CommandTag T = HMAC(K_mac, label || R || CT)[:4]。
func CommandTag(kMac []byte, label string, r, ct []byte) []byte {
	return HMACSHA256(kMac, concat([]byte(label), r, ct))[:TagLen]
}

// HandshakeTag T = HMAC(KEY, label || R || C/S)[:4]。
func HandshakeTag(key []byte, label string, r, pub []byte) []byte {
	return HMACSHA256(key, concat([]byte(label), r, pub))[:TagLen]
}

// AESCTR 用 AES-256-CTR 加/解密（等价 Java "AES/CTR/NoPadding" + IvParameterSpec）。
func AESCTR(key, iv, in []byte) ([]byte, error) {
	if len(key) != KeyLen {
		return nil, fmt.Errorf("AES 密钥长度必须是 %d 字节，实际 %d", KeyLen, len(key))
	}
	if len(iv) != aes.BlockSize {
		return nil, fmt.Errorf("CTR IV 必须是 %d 字节，实际 %d", aes.BlockSize, len(iv))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("初始化 AES 失败: %w", err)
	}
	out := make([]byte, len(in))
	cipher.NewCTR(block, iv).XORKeyStream(out, in)
	return out, nil
}

// PaddedLen 返回帧总长度的填充值。前 4096 字节遵循冻结档位；更大负载按 4096
// 整数倍对齐（文件分块必须能走这条隧道）。
func PaddedLen(total int) (int, error) {
	if total < MinCmdFrame {
		return 0, fmt.Errorf("MAGIC 帧太短: %d", total)
	}
	for _, b := range frameBuckets {
		if total <= b {
			return b, nil
		}
	}
	return ((total + 4095) / 4096) * 4096, nil
}

// IsValidFrameLen 判断长度是否是合法的命令帧总长度。
func IsValidFrameLen(n int) bool {
	if n < MinCmdFrame {
		return false
	}
	for _, b := range frameBuckets {
		if n == b {
			return true
		}
	}
	return n > 4096 && n%4096 == 0
}

// SealCommand 组装一帧命令/响应（R 随机）。label 用 LabelCommand / LabelResponse。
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
		return nil, fmt.Errorf("MAGIC R 必须是 %d 字节", NonceLen)
	}
	if uint64(len(plain)) > MaxPlainLen {
		return nil, fmt.Errorf("MAGIC 单帧明文超过 %d 字节（当前 %d）", uint64(MaxPlainLen), len(plain))
	}
	blockLen := PlainLenBytes + len(plain)
	base := NonceLen + blockLen + TagLen
	total, err := PaddedLen(base)
	if err != nil {
		return nil, err
	}
	block := make([]byte, total-NonceLen-TagLen)
	binary.BigEndian.PutUint32(block[:PlainLenBytes], uint32(len(plain)))
	copy(block[PlainLenBytes:], plain)
	if pad := block[blockLen:]; len(pad) > 0 {
		if _, err := rand.Read(pad); err != nil {
			return nil, fmt.Errorf("生成填充失败: %w", err)
		}
	}
	ct, err := AESCTR(kEnc, r, block)
	if err != nil {
		return nil, err
	}
	frame := make([]byte, 0, total)
	frame = append(frame, r...)
	frame = append(frame, ct...)
	frame = append(frame, CommandTag(kMac, label, r, ct)...)
	return frame, nil
}

// SplitCommandFrame 把帧拆成 R / CT / T，并校验长度档位。
func SplitCommandFrame(frame []byte) (r, ct, tag []byte, err error) {
	if len(frame) < MinCmdFrame {
		return nil, nil, nil, fmt.Errorf("MAGIC 帧太短: %d", len(frame))
	}
	if !IsValidFrameLen(len(frame)) {
		return nil, nil, nil, fmt.Errorf("MAGIC 帧长度不在填充档位: %d", len(frame))
	}
	return frame[:NonceLen], frame[NonceLen : len(frame)-TagLen], frame[len(frame)-TagLen:], nil
}

// VerifyCommandTag 校验命令/响应 tag。
func VerifyCommandTag(kMac []byte, label string, r, ct, tag []byte) bool {
	return ConstantTimeEq(tag, CommandTag(kMac, label, r, ct))
}

// OpenCommand 校验 tag、解密并取出 LEN 指定的明文。
func OpenCommand(frame, kEnc, kMac []byte, label string) ([]byte, error) {
	r, ct, tag, err := SplitCommandFrame(frame)
	if err != nil {
		return nil, err
	}
	if !VerifyCommandTag(kMac, label, r, ct, tag) {
		return nil, ErrTagMismatch
	}
	block, err := AESCTR(kEnc, r, ct)
	if err != nil {
		return nil, err
	}
	if len(block) < PlainLenBytes {
		return nil, errors.New("MAGIC 解密后不足 LEN 字段")
	}
	n64 := int64(binary.BigEndian.Uint32(block[:PlainLenBytes]))
	if n64 > int64(len(block)-PlainLenBytes) {
		return nil, fmt.Errorf("MAGIC LEN=%d 超过帧内可用明文 %d", n64, len(block)-PlainLenBytes)
	}
	n := int(n64)
	out := make([]byte, n)
	copy(out, block[PlainLenBytes:PlainLenBytes+n])
	return out, nil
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
		return nil, nil, nil, errors.New("MAGIC 握手请求参数长度不对")
	}
	c = PublicValue(p, x)
	frame = make([]byte, 0, HandshakeFrameLen)
	frame = append(frame, r...)
	frame = append(frame, c...)
	frame = append(frame, HandshakeTag(key, LabelHandshake0, r, c)...)
	return frame, c, r, nil
}

// OpenHandshakeRequest 校验并拆出握手请求的 R/C。
func OpenHandshakeRequest(frame, key []byte, p *big.Int) (r, c []byte, err error) {
	if len(frame) != HandshakeFrameLen {
		return nil, nil, fmt.Errorf("MAGIC 握手请求长度错误: %d", len(frame))
	}
	r = frame[:NonceLen]
	c = frame[NonceLen : NonceLen+PubLen]
	tag := frame[NonceLen+PubLen:]
	if !ConstantTimeEq(tag, HandshakeTag(key, LabelHandshake0, r, c)) {
		return nil, nil, ErrTagMismatch
	}
	if err := ValidatePeerPub(p, c); err != nil {
		return nil, nil, err
	}
	return r, c, nil
}

// SealHandshakeResponse 组装握手响应 R'||S||T。
func SealHandshakeResponse(key, r, s []byte) ([]byte, error) {
	if len(key) != KeyLen || len(r) != NonceLen || len(s) != PubLen {
		return nil, errors.New("MAGIC 握手响应参数长度不对")
	}
	frame := make([]byte, 0, HandshakeFrameLen)
	frame = append(frame, r...)
	frame = append(frame, s...)
	frame = append(frame, HandshakeTag(key, LabelHandshake1, r, s)...)
	return frame, nil
}

// OpenHandshakeResponse 校验并拆出握手响应的 R'/S。
func OpenHandshakeResponse(frame, key []byte, p *big.Int) (r, s []byte, err error) {
	if len(frame) != HandshakeFrameLen {
		return nil, nil, fmt.Errorf("MAGIC 握手响应长度错误: %d", len(frame))
	}
	r = frame[:NonceLen]
	s = frame[NonceLen : NonceLen+PubLen]
	tag := frame[NonceLen+PubLen:]
	if !ConstantTimeEq(tag, HandshakeTag(key, LabelHandshake1, r, s)) {
		return nil, nil, ErrTagMismatch
	}
	if err := ValidatePeerPub(p, s); err != nil {
		return nil, nil, err
	}
	return r, s, nil
}

// ParsePrimeHex 解析生成器写进壳里的 DH 素数（十六进制，位数随语言：JSP 1024、其余 2048）。
func ParsePrimeHex(s string) (*big.Int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("MAGIC 缺少 magicPrimeHex")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("MAGIC magicPrimeHex 不是合法 hex: %w", err)
	}
	p := new(big.Int).SetBytes(b)
	if p.Cmp(big.NewInt(3)) < 0 {
		return nil, errors.New("MAGIC 素数不合法")
	}
	return p, nil
}

// PrimeToHex 把素数写成十六进制（按字节对齐）。
func PrimeToHex(p *big.Int) string {
	if p == nil {
		return ""
	}
	size := (p.BitLen() + 7) / 8
	if size == 0 {
		size = 1
	}
	return hex.EncodeToString(p.FillBytes(make([]byte, size)))
}

// RandomScalar 生成 256 位随机指数（>1）。
func RandomScalar() (*big.Int, error) {
	b, err := RandomBytes(32)
	if err != nil {
		return nil, err
	}
	x := new(big.Int).SetBytes(b)
	if x.Cmp(big.NewInt(2)) < 0 {
		x.SetInt64(2)
	}
	return x, nil
}

// PublicValue 返回固定 256 字节大端的 g^x mod p（g=2）。
func PublicValue(p, x *big.Int) []byte {
	if p == nil || x == nil {
		return make([]byte, PubLen)
	}
	v := new(big.Int).Exp(big.NewInt(2), x, p)
	return FixedBytes(v, PubLen)
}

// SharedSecret 返回固定 256 字节大端的 peer^x mod p。
func SharedSecret(p *big.Int, peerPub []byte, x *big.Int) ([]byte, error) {
	if len(peerPub) != PubLen {
		return nil, fmt.Errorf("MAGIC 对端公钥必须是 %d 字节", PubLen)
	}
	peer := new(big.Int).SetBytes(peerPub)
	if err := ValidatePeerPub(p, peerPub); err != nil {
		return nil, err
	}
	z := new(big.Int).Exp(peer, x, p)
	return FixedBytes(z, PubLen), nil
}

// ValidatePeerPub 校验 1 < peer < p-1。
func ValidatePeerPub(p *big.Int, peerPub []byte) error {
	if p == nil || len(peerPub) != PubLen {
		return errors.New("MAGIC 对端公钥长度不合法")
	}
	peer := new(big.Int).SetBytes(peerPub)
	one := big.NewInt(1)
	if peer.Cmp(one) <= 0 || peer.Cmp(new(big.Int).Sub(p, one)) >= 0 {
		return errors.New("MAGIC 对端公钥不在 (2, p-1) 范围内")
	}
	return nil
}

// FixedBytes 把非负大整数写成固定 size 字节大端（不足左侧补零）。
func FixedBytes(v *big.Int, size int) []byte {
	out := make([]byte, size)
	if v == nil || v.Sign() == 0 {
		return out
	}
	b := v.Bytes()
	if len(b) >= size {
		copy(out, b[len(b)-size:])
		return out
	}
	copy(out[size-len(b):], b)
	return out
}

// ParseFixed 把大端字节解析成非负大整数。
func ParseFixed(b []byte) *big.Int { return new(big.Int).SetBytes(b) }

// Preview 截断文本（日志/错误信息用）。
func Preview(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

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
