// Package agent 是 AAP/2 Agent 隧道客户端（对等 GUI AgentTunnelClient/AgentHttpClient/AgentTunnelManager）：
// 客户端在本地监听 SOCKS5（并兼容 HTTP 代理），把流量经部署在目标上的 agent（PHP/JSP/ASP/ASPX/ASHX/ASMX）转发进内网。
//
// 线协议（与 shells/agent/*.tmpl 服务端逐字节一致）：
//
//	请求 body = base64( AES-CBC(key, 固定 iv, plain) || HMAC-SHA256(hmacKey, plain) )
//	响应 body = base64( iv2(16) || AES-CBC(key, iv2, plain_out) || HMAC-SHA256(hmacKey, plain_out) )
//
// 明文帧：op(1) || cid(4, BE) || body；回复帧：op(1) || cid(4) || status(1) || payload。
// op：'H' 握手 / 'O' 打开 / 'S' 裸写 / 'X' 融合(写+轮询) / 'M' 多路轮询 / 'C' 关闭。
// status：0=ok 1=eof 2=无数据 3=错误（payload 为错误文本）。
package agent

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

// 操作码。
const (
	OpHandshake byte = 'H'
	OpOpen      byte = 'O'
	OpSend      byte = 'S'
	OpFused     byte = 'X'
	OpMulti     byte = 'M'
	OpClose     byte = 'C'
)

// 回复状态码。
const (
	StatusOK     byte = 0
	StatusEOF    byte = 1
	StatusNoData byte = 2
	StatusError  byte = 3
)

// PollWriteOnly 是 'X' 的 pollMs 哨兵：只写不读。
const PollWriteOnly = 0xffff

// Caps 是握手的 agent 能力（banner: "AAP/2 stateful=1 maxch=64 impl=jsp"）。
type Caps struct {
	Reachable   bool
	Stateful    bool
	MaxChannels int
	Impl        string
	Raw         string
	// Diag 是 PHP 端 relay 启动失败时的日志尾部（banner 里的 err=base64url）。
	Diag string
	// TargetInFrame 表示无状态 agent 的 'X' 帧自带 target（ASP 无状态后端）：
	// body = target\0 + poll(2B) + payload，不需要先 OPEN 建通道。
	TargetInFrame bool
}

// ParseCaps 解析握手 banner（缺字段时保持乐观默认，与 Java 一致）。
func ParseCaps(banner string) Caps {
	c := Caps{Reachable: strings.TrimSpace(banner) != "", Stateful: true, MaxChannels: 64, Impl: "?"}
	c.Raw = banner
	if !c.Reachable {
		return c
	}
	for _, tok := range strings.Fields(banner) {
		switch {
		case strings.HasPrefix(tok, "stateful="):
			v := strings.TrimPrefix(tok, "stateful=")
			c.Stateful = v == "1" || strings.EqualFold(v, "true")
		case strings.HasPrefix(tok, "maxch="):
			if n, err := strconv.Atoi(strings.TrimPrefix(tok, "maxch=")); err == nil && n > 0 {
				c.MaxChannels = n
			}
		case strings.HasPrefix(tok, "impl="):
			c.Impl = strings.TrimPrefix(tok, "impl=")
		case strings.HasPrefix(tok, "target="):
			c.TargetInFrame = strings.TrimPrefix(tok, "target=") == "1"
		case strings.HasPrefix(tok, "err="):
			if b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(tok, "err=")); err == nil {
				c.Diag = strings.TrimSpace(string(b))
			}
		}
	}
	return c
}

// Envelope 是请求/响应的加解密上下文（AES-CBC + HMAC-SHA256）。
type Envelope struct {
	Key     []byte // 16/24/32 字节（生成器默认 16 = AES-128，兼容旧 JDK）
	IV      []byte // 16 字节（请求固定 IV）
	HMACKey []byte // 32 字节
}

// NewEnvelope 从 base64 密钥串构造信封并校验长度。
func NewEnvelope(aesB64, ivB64, hmacB64 string) (*Envelope, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(aesB64))
	if err != nil {
		return nil, fmt.Errorf("AES key 不是合法 base64: %v", err)
	}
	switch len(key) {
	case 16, 24, 32:
	default:
		return nil, fmt.Errorf("AES key 长度必须是 16/24/32 字节, 当前 %d", len(key))
	}
	iv, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ivB64))
	if err != nil || len(iv) != 16 {
		return nil, fmt.Errorf("IV 必须是 16 字节 base64")
	}
	mac, err := base64.StdEncoding.DecodeString(strings.TrimSpace(hmacB64))
	if err != nil || len(mac) != 32 {
		return nil, fmt.Errorf("HMAC key 必须是 32 字节 base64")
	}
	return &Envelope{Key: key, IV: iv, HMACKey: mac}, nil
}

// Wrap 加密请求体：base64( AES-CBC(固定IV) || HMAC(plain) )。
func (e *Envelope) Wrap(plain []byte) (string, error) {
	ct, err := aesCBCEncrypt(e.Key, e.IV, plain)
	if err != nil {
		return "", err
	}
	tag := hmacSHA256(e.HMACKey, plain)
	buf := make([]byte, 0, len(ct)+len(tag))
	buf = append(buf, ct...)
	buf = append(buf, tag...)
	return base64.StdEncoding.EncodeToString(buf), nil
}

// Unwrap 解密响应体：base64( iv2 || ct || HMAC(plain) )。
func (e *Envelope) Unwrap(body string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(body))
	if err != nil {
		return nil, fmt.Errorf("响应不是合法 base64: %v", err)
	}
	if len(raw) < 16+16+32 {
		return nil, fmt.Errorf("响应长度异常: %d", len(raw))
	}
	iv2 := raw[:16]
	ct := raw[16 : len(raw)-32]
	tag := raw[len(raw)-32:]
	plain, err := aesCBCDecrypt(e.Key, iv2, ct)
	if err != nil {
		return nil, fmt.Errorf("AES 解密失败: %v", err)
	}
	if !hmac.Equal(hmacSHA256(e.HMACKey, plain), tag) {
		return nil, fmt.Errorf("响应 HMAC 校验失败（密钥不匹配?）")
	}
	return plain, nil
}

// WrapFast 是 AAP/2 fast envelope：nonce(16) || AES-128-CTR(plain) || tag(16)。
// 不做 base64、不做 PKCS7 padding；直接在 HTTP body 里传二进制。
// tag = HMAC-SHA256(hmacKey, plain)[:16]（截断 16 字节，兼顾完整性和开销）。
func (e *Envelope) WrapFast(plain []byte) ([]byte, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("生成 nonce 失败: %v", err)
	}
	block, err := aes.NewCipher(e.Key)
	if err != nil {
		return nil, fmt.Errorf("AES 初始化失败: %v", err)
	}
	ct := make([]byte, len(plain))
	cipher.NewCTR(block, nonce).XORKeyStream(ct, plain)
	tag := hmacSHA256(e.HMACKey, plain)[:16]
	out := make([]byte, 0, 16+len(ct)+16)
	out = append(out, nonce...)
	out = append(out, ct...)
	out = append(out, tag...)
	return out, nil
}

// UnwrapFast 解密 fast envelope 响应。
func (e *Envelope) UnwrapFast(raw []byte) ([]byte, error) {
	if len(raw) < 16+16 {
		return nil, fmt.Errorf("响应长度异常: %d", len(raw))
	}
	nonce := raw[:16]
	ct := raw[16 : len(raw)-16]
	tag := raw[len(raw)-16:]
	block, err := aes.NewCipher(e.Key)
	if err != nil {
		return nil, fmt.Errorf("AES 初始化失败: %v", err)
	}
	plain := make([]byte, len(ct))
	cipher.NewCTR(block, nonce).XORKeyStream(plain, ct)
	if !hmac.Equal(hmacSHA256(e.HMACKey, plain)[:16], tag) {
		return nil, fmt.Errorf("响应 HMAC 校验失败（密钥不匹配?）")
	}
	return plain, nil
}

// Frame 组装明文请求帧。
func Frame(op byte, cid int32, body []byte) []byte {
	out := make([]byte, 5+len(body))
	out[0] = op
	binary.BigEndian.PutUint32(out[1:5], uint32(cid))
	copy(out[5:], body)
	return out
}

// Reply 是解析后的明文回复帧。
type Reply struct {
	Op      byte
	CID     int32
	Status  byte
	Payload []byte
}

// ParseReply 解析明文回复帧。
func ParseReply(plain []byte) (*Reply, error) {
	if len(plain) < 6 {
		return nil, fmt.Errorf("回复帧过短: %d", len(plain))
	}
	return &Reply{
		Op:      plain[0],
		CID:     int32(binary.BigEndian.Uint32(plain[1:5])),
		Status:  plain[5],
		Payload: plain[6:],
	}, nil
}

// MultiEntry 是 'M' 回复中的一路数据条目。
type MultiEntry struct {
	CID  int32
	EOF  bool
	Data []byte
}

// EncodeMultiBody 组装 'M' 请求体：[n 2B][cid 4B]*n [pollMs 2B]。
func EncodeMultiBody(cids []int32, pollMs int) []byte {
	out := make([]byte, 0, 2+4*len(cids)+2)
	out = append(out, byte(len(cids)>>8), byte(len(cids)))
	for _, cid := range cids {
		out = append(out, byte(uint32(cid)>>24), byte(uint32(cid)>>16), byte(uint32(cid)>>8), byte(cid))
	}
	out = append(out, byte(pollMs>>8), byte(pollMs))
	return out
}

// ParseMultiReply 解析 'M' 回复 payload：[found 2B] + n*([cid 4B][eof 1B][len 4B][data])。
func ParseMultiReply(payload []byte) ([]MultiEntry, error) {
	if len(payload) < 2 {
		return nil, fmt.Errorf("M 回复过短")
	}
	found := int(binary.BigEndian.Uint16(payload[:2]))
	off := 2
	out := make([]MultiEntry, 0, found)
	for i := 0; i < found; i++ {
		if off+9 > len(payload) {
			return out, fmt.Errorf("M 条目头截断")
		}
		e := MultiEntry{
			CID: int32(binary.BigEndian.Uint32(payload[off : off+4])),
			EOF: payload[off+4] != 0,
		}
		n := int(binary.BigEndian.Uint32(payload[off+5 : off+9]))
		off += 9
		if n < 0 || off+n > len(payload) {
			return out, fmt.Errorf("M 条目数据截断")
		}
		e.Data = append([]byte(nil), payload[off:off+n]...)
		off += n
		out = append(out, e)
	}
	return out, nil
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func aesCBCEncrypt(key, iv, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	padded := pkcs7Pad(plain, block.BlockSize())
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return out, nil
}

func aesCBCDecrypt(key, iv, ct []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(ct) == 0 || len(ct)%block.BlockSize() != 0 {
		return nil, fmt.Errorf("密文长度异常: %d", len(ct))
	}
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ct)
	return pkcs7Unpad(out, block.BlockSize())
}

func pkcs7Pad(b []byte, size int) []byte {
	n := size - len(b)%size
	out := make([]byte, len(b)+n)
	copy(out, b)
	for i := len(b); i < len(out); i++ {
		out[i] = byte(n)
	}
	return out
}

func pkcs7Unpad(b []byte, size int) ([]byte, error) {
	if len(b) == 0 {
		return nil, fmt.Errorf("空明文")
	}
	n := int(b[len(b)-1])
	if n == 0 || n > size || n > len(b) {
		return nil, fmt.Errorf("PKCS7 填充非法")
	}
	for _, c := range b[len(b)-n:] {
		if int(c) != n {
			return nil, fmt.Errorf("PKCS7 填充不一致")
		}
	}
	return b[:len(b)-n], nil
}
