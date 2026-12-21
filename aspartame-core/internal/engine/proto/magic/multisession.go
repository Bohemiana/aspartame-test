package magic

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

// MAGIC v3: per-client session IDs, 4-byte LEN, and in-place re-roots.
//
// Every client/session gets its own 16-byte SID and ratchet chain on the target
// (one small state file per scope). Handshake is done once per session; commands
// stay one HTTP request and only advance the chain with HMAC. Every N commands
// or B plaintext bytes the client piggybacks a fresh DH handshake onto the
// triggering command: the target overwrites the same state file with the new
// root, the response stays under the old chain key, and the next command uses
// the new root. v2.2/v2.3 shells (2-byte LEN) are no longer compatible with v3. State
// files idle for 24h are swept.
//
//	HS req  = SID(16) || R(16) || C(256) || T(4)
//	HS resp = R2(16) || S(256) || T(4)
//	cmd req = SID(16) || R(16) || CT || T(4)
//	cmd rsp = R2(16) || CT2 || T2(4)
//	T/T2/T' = HMAC(key, label || SID || R || CT)[:4]
const (
	SIDLen = 16

	HandshakeV22Len     = SIDLen + NonceLen + PubLen + TagLen // 292
	HandshakeV22RespLen = NonceLen + PubLen + TagLen          // 276
	MinCmdV22Request    = SIDLen + NonceLen + PlainLenBytes + TagLen
	MinCmdV22Response   = NonceLen + PlainLenBytes + TagLen
)

func v22Tag(k []byte, label string, sid, r, ct []byte) []byte {
	return HMACSHA256(k, concat([]byte(label), sid, r, ct))[:TagLen]
}

// SealHandshakeRequestV22 builds SID||R||C||T. The caller owns the SID:
// same-scope retries pass the existing one so the target overwrites the same
// state file instead of leaking a new one.
func SealHandshakeRequestV22(key []byte, p, x *big.Int, sid []byte) (frame, c, r []byte, err error) {
	if len(key) != KeyLen || len(sid) != SIDLen {
		return nil, nil, nil, errors.New("MAGIC v3 握手请求参数长度不对")
	}
	r, err = RandomBytes(NonceLen)
	if err != nil {
		return nil, nil, nil, err
	}
	c = PublicValue(p, x)
	frame = make([]byte, 0, HandshakeV22Len)
	frame = append(frame, sid...)
	frame = append(frame, r...)
	frame = append(frame, c...)
	frame = append(frame, v22Tag(key, LabelHandshake0, sid, r, c)...)
	return frame, c, r, nil
}

// OpenHandshakeRequestV22 verifies SID||R||C||T.
func OpenHandshakeRequestV22(frame, key []byte, p *big.Int) (sid, r, c []byte, err error) {
	if len(frame) != HandshakeV22Len {
		return nil, nil, nil, fmt.Errorf("MAGIC v3 握手请求长度错误: %d", len(frame))
	}
	sid = frame[:SIDLen]
	r = frame[SIDLen : SIDLen+NonceLen]
	c = frame[SIDLen+NonceLen : SIDLen+NonceLen+PubLen]
	tag := frame[SIDLen+NonceLen+PubLen:]
	if !ConstantTimeEq(tag, v22Tag(key, LabelHandshake0, sid, r, c)) {
		return nil, nil, nil, ErrTagMismatch
	}
	if err := ValidatePeerPub(p, c); err != nil {
		return nil, nil, nil, err
	}
	return sid, r, c, nil
}

// SealHandshakeResponseV22 builds R2||S||T for the given SID.
func SealHandshakeResponseV22(key, sid, r, s []byte) ([]byte, error) {
	if len(key) != KeyLen || len(sid) != SIDLen || len(r) != NonceLen || len(s) != PubLen {
		return nil, errors.New("MAGIC v3 握手响应参数长度不对")
	}
	frame := make([]byte, 0, HandshakeV22RespLen)
	frame = append(frame, r...)
	frame = append(frame, s...)
	frame = append(frame, v22Tag(key, LabelHandshake1, sid, r, s)...)
	return frame, nil
}

// OpenHandshakeResponseV22 verifies R2||S||T for the given SID.
func OpenHandshakeResponseV22(frame, key []byte, p *big.Int, sid []byte) (r, s []byte, err error) {
	if len(frame) != HandshakeV22RespLen {
		return nil, nil, fmt.Errorf("MAGIC v3 握手响应长度错误: %d", len(frame))
	}
	r = frame[:NonceLen]
	s = frame[NonceLen : NonceLen+PubLen]
	tag := frame[NonceLen+PubLen:]
	if !ConstantTimeEq(tag, v22Tag(key, LabelHandshake1, sid, r, s)) {
		return nil, nil, ErrTagMismatch
	}
	if err := ValidatePeerPub(p, s); err != nil {
		return nil, nil, err
	}
	return r, s, nil
}

// SealCommandV22 builds a request (SID||R||CT||T) or response (R2||CT2||T2).
func SealCommandV22(kEnc, kMac []byte, label string, sid, plain []byte, request bool) ([]byte, error) {
	if len(sid) != SIDLen {
		return nil, fmt.Errorf("MAGIC v3 SID 必须是 %d 字节", SIDLen)
	}
	if uint64(len(plain)) > MaxPlainLen {
		return nil, fmt.Errorf("MAGIC v3 单帧明文超过 %d 字节（当前 %d）", uint64(MaxPlainLen), len(plain))
	}
	r, err := RandomBytes(NonceLen)
	if err != nil {
		return nil, err
	}
	blockLen := PlainLenBytes + len(plain)
	head := NonceLen
	if request {
		head += SIDLen
	}
	base := head + blockLen + TagLen
	total, err := PaddedLen(base)
	if err != nil {
		return nil, err
	}
	block := make([]byte, total-head-TagLen)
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
	if request {
		frame = append(frame, sid...)
	}
	frame = append(frame, r...)
	frame = append(frame, ct...)
	frame = append(frame, v22Tag(kMac, label, sid, r, ct)...)
	return frame, nil
}

// OpenCommandV22 verifies and decrypts a request/response frame.
func OpenCommandV22(frame, kEnc, kMac []byte, label string, sid []byte, request bool) ([]byte, error) {
	off := 0
	if request {
		off = SIDLen
	}
	if len(frame) < off+MinCmdV22Response || !IsValidFrameLen(len(frame)) {
		return nil, fmt.Errorf("MAGIC v3 帧长度不合法: %d", len(frame))
	}
	if !request {
		// response has no SID; length must be a valid command bucket
	} else if len(frame) < MinCmdV22Request {
		return nil, fmt.Errorf("MAGIC v3 请求帧太短: %d", len(frame))
	}
	r := frame[off : off+NonceLen]
	ct := frame[off+NonceLen : len(frame)-TagLen]
	tag := frame[len(frame)-TagLen:]
	if !ConstantTimeEq(tag, v22Tag(kMac, label, sid, r, ct)) {
		return nil, ErrTagMismatch
	}
	block, err := AESCTR(kEnc, r, ct)
	if err != nil {
		return nil, err
	}
	if len(block) < PlainLenBytes {
		return nil, errors.New("MAGIC v3 解密后不足 LEN 字段")
	}
	n64 := int64(binary.BigEndian.Uint32(block[:PlainLenBytes]))
	if n64 > int64(len(block)-PlainLenBytes) {
		return nil, fmt.Errorf("MAGIC v3 LEN=%d 超过帧内可用明文 %d", n64, len(block)-PlainLenBytes)
	}
	n := int(n64)
	out := make([]byte, n)
	copy(out, block[PlainLenBytes:PlainLenBytes+n])
	return out, nil
}
