package magic

import (
	"time"
)

// Session 是 MAGIC v3 客户端的一条链。棘轮不允许并发推进，调用方必须
// （Client 已做到）把整个"握手 + 命令往返"放在同一把锁内。
//
// K_cur 是当前链值；K_prev 只用于与服务端的窗口 1 对齐语义（客户端通常
// 不直接用 K_prev 解密），并在推进/销毁时被覆写擦除。
type Session struct {
	kCur, kPrev []byte
	uses        int
	lastUsed    time.Time
	prevUsed    bool // 仅服务端状态机使用；客户端保留字段便于测试/诊断
	noRotate    bool // ASP 纯棘轮：没有 DH，不能换根
	// rotateUses/rotateBytes>0 时覆盖默认轮换上限（ASP 变体放宽用）；0=用 MaxUsesClient 且不按字节换根。
	rotateUses  int
	rotateBytes int64
	bytes       int64 // 本条链已发送明文累计字节（NoteBytes 记录）
}

// NewSession 创建普通 v2 会话（首次握手时 kPrev 也要有值，后续换根会覆盖）。
func NewSession(k, kPrev []byte) *Session {
	s := &Session{lastUsed: time.Now()}
	s.setKeys(k, kPrev)
	if s.kPrev == nil {
		s.kPrev = append([]byte(nil), s.kCur...)
	}
	return s
}

// NewASPSession 创建纯棘轮会话（K_1 来自链根）。仅保留兼容：
// Classic ASP 已改走 X25519 换根（NewSession，noRotate=false）。
func NewASPSession(root []byte) *Session {
	s := &Session{lastUsed: time.Now(), noRotate: true}
	s.setKeys(root, root)
	return s
}

func (s *Session) setKeys(k, prev []byte) {
	if s.kCur != nil {
		wipe(s.kCur)
	}
	if s.kPrev != nil {
		wipe(s.kPrev)
	}
	s.kCur = append([]byte(nil), k...)
	if len(prev) > 0 {
		s.kPrev = append([]byte(nil), prev...)
	} else {
		s.kPrev = nil
	}
}

// KCur 返回当前链值（调用方不得修改）。
func (s *Session) KCur() []byte { return s.kCur }

// KPrev 返回上一把链值（调用方不得修改）。
func (s *Session) KPrev() []byte { return s.kPrev }

// Uses 已成功使用的次数。
func (s *Session) Uses() int { return s.uses }

// LastUsed 最近一次成功往返/握手时间。
func (s *Session) LastUsed() time.Time { return s.lastUsed }

// ShouldRotate 是否需要在发下一条命令前换根（默认 12 次 / 90s；
// ASP 变体覆盖为 64 次 / 4MiB / 90s，见 handshakeASP）。
// noRotate 的旧纯棘轮兼容会话返回 false；正常 DH 会话（含 ASP 的 X25519）照常轮换。
func (s *Session) ShouldRotate(now time.Time) bool {
	if s.noRotate || s.kCur == nil {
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

// Advance 成功往返后推进链值：K_{i+1}=HMAC(K_i,"aspa-step")，旧值擦除。
// K_prev 保留一份拷贝（服务端窗口 1 语义对客户端侧诊断有用）。
func (s *Session) Advance(now time.Time) {
	if s.kCur == nil {
		return
	}
	if s.kPrev != nil {
		wipe(s.kPrev)
	}
	s.kPrev = append([]byte(nil), s.kCur...)
	next := Step(s.kCur)
	wipe(s.kCur)
	s.kCur = next
	s.uses++
	s.prevUsed = false
	if now.IsZero() {
		now = time.Now()
	}
	s.lastUsed = now
}

// Touch 刷新最近使用时间（握手成功后调用）。
func (s *Session) Touch(now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	s.lastUsed = now
}

// Wipe 擦除会话里的所有密钥字节并清空状态（对齐 Java Arrays.fill 语义）。
func (s *Session) Wipe() {
	if s.kCur != nil {
		wipe(s.kCur)
	}
	if s.kPrev != nil {
		wipe(s.kPrev)
	}
	s.kCur, s.kPrev = nil, nil
	s.uses = 0
	s.bytes = 0
	s.prevUsed = false
	s.lastUsed = time.Time{}
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
