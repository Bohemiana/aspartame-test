package magicxor

import "time"

// Session 是 MAGIC_XOR 的一条链。棘轮不允许并发推进，调用方必须
// （Client 已做到）把整个"握手 + 命令往返"放在同一把锁内。
type Session struct {
	k        []byte
	uses     int
	lastUsed time.Time
	noRotate bool
	// rotateUses/rotateBytes>0 时覆盖默认轮换上限（ASP 变体放宽用）；0=用 MaxUsesClient 且不按字节换根。
	rotateUses  int
	rotateBytes int64
	bytes       int64 // 本条链已发送明文累计字节（NoteBytes 记录）
}

// NewSession 创建一条普通链（一次性 DH 换根后的 K）。
func NewSession(k []byte) *Session {
	s := &Session{lastUsed: time.Now()}
	s.setKey(k)
	return s
}

// NewASPSession 创建纯棘轮会话（K_1 来自链根）。仅保留兼容：
// MAGIC_XOR 的 Classic ASP 已改走 X25519 换根（NewSession，noRotate=false）。
func NewASPSession(root []byte) *Session {
	s := &Session{lastUsed: time.Now(), noRotate: true}
	s.setKey(root)
	return s
}

func (s *Session) setKey(k []byte) {
	s.wipeKey()
	s.k = append([]byte(nil), k...)
}

// KCur 返回当前链值（调用方不得修改）。
func (s *Session) KCur() []byte { return s.k }

// Uses 已成功使用的次数。
func (s *Session) Uses() int { return s.uses }

// ShouldRotate 是否需要在发下一条命令前换根（默认 12 次 / 90s；
// ASP 变体覆盖为 64 次 / 4MiB / 90s，见 handshakeASP）。
// noRotate 的旧纯棘轮兼容会话返回 false；正常 DH 会话照常轮换。
func (s *Session) ShouldRotate(now time.Time) bool {
	if s.noRotate || s.k == nil {
		return false
	}
	limit := MaxUsesClient
	if s.rotateUses > 0 {
		limit = s.rotateUses
	}
	if s.uses >= limit {
		return true
	}
	if s.rotateBytes > 0 && s.bytes >= s.rotateBytes {
		return true
	}
	return now.Sub(s.lastUsed) >= time.Duration(TTLClientMs)*time.Millisecond
}

// NoteBytes 累计本条链已发送明文（供按字节换根；rotateBytes<=0 时仅记录不用）。
func (s *Session) NoteBytes(n int64) {
	if n > 0 {
		s.bytes += n
	}
}

// Advance 成功往返后推进链值：K_{i+1}=HMAC(K_i,"s")，旧值擦除。
func (s *Session) Advance(now time.Time) {
	if s.k == nil {
		return
	}
	next := Step(s.k)
	s.wipeKey()
	s.k = next
	s.uses++
	if now.IsZero() {
		now = time.Now()
	}
	s.lastUsed = now
}

// Wipe 擦除会话里的所有密钥字节并清空状态。
func (s *Session) Wipe() {
	s.wipeKey()
	s.k = nil
	s.uses = 0
	s.bytes = 0
	s.lastUsed = time.Time{}
}

func (s *Session) wipeKey() {
	for i := range s.k {
		s.k[i] = 0
	}
}
