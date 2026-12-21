package ecdh

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"aspartame/internal/engine/proto"
)

// Session 是一次 ECDH 会话的客户端状态（对等 Java EcdhSession）。
//
// 与 Java 的两处设计差异：
//  1. 旧会话的密钥不做就地清零（避免 Java EcdhSessionEvictRaceRepro 那种在途命令
//     读到半截密钥的竞态），摘除后由 GC 回收。ASP v2.6 棘轮会话例外：命令在 cmdMu
//     内串行执行，轮换时旧钥可以安全清零；它也不落盘，进程重启即重握。
//  2. 旧会话状态可直接从 store.shell_sessions 还原（sid + K + uses + last_seen）；
//     棘轮会话只驻内存。
type Session struct {
	sidHex  string
	key     atomic.Pointer[[]byte] // 读无锁（Reusable/Key），写只在 cmdMu 内
	ratchet bool

	// cmdMu 只保护棘轮会话：Key 读取、C0/C1 往返和密钥轮换均在其内完成。
	cmdMu sync.Mutex

	// createdAt 仅用于日志/调试。
	createdAt time.Time
	uses      atomic.Int32
	lastUsed  atomic.Int64 // UnixNano
	singleUse atomic.Bool

	// maxUses/ttl 由 SetRatchet 在发布前设置；发布后只读。
	maxUses int
	ttl     time.Duration
}

// NewSession 构造会话（uses/lastUsed 从持久化记录还原；零值 = 0/now）。
func NewSession(sidHex string, key []byte, uses int, lastUsed time.Time) *Session {
	s := &Session{
		sidHex:    sidHex,
		createdAt: time.Now(),
		maxUses:   MaxUsesClient,
		ttl:       time.Duration(TTLClientMs) * time.Millisecond,
	}
	if key != nil {
		s.key.Store(&key)
	}
	if uses > 0 {
		s.uses.Store(int32(uses))
	}
	if lastUsed.IsZero() {
		lastUsed = time.Now()
	}
	s.lastUsed.Store(lastUsed.UnixNano())
	return s
}

// SIDHex 返回会话 ID（32 字符小写 hex）。
func (s *Session) SIDHex() string { return s.sidHex }

// Key 返回会话密钥（调用方不得修改）。棘轮会话必须在 LockCommands 内调用。
func (s *Session) Key() []byte {
	p := s.key.Load()
	if p == nil {
		return nil
	}
	return *p
}

// SetRatchet 标记对端为 ASP v2.6 棘轮壳（握手 ack 为 "OK2"）。
// 棘轮会话每命令换钥，可以把 uses/TTL 放宽，减少 VBScript 握手的次数。
func (s *Session) SetRatchet(v bool) {
	s.ratchet = v
	if v {
		s.maxUses = MaxUsesRatchet
		s.ttl = time.Duration(TTLRatchetMs) * time.Millisecond
	}
}

// Ratchet 是否为棘轮会话。握手完成后只读。
func (s *Session) Ratchet() bool { return s.ratchet }

// LockCommands / UnlockCommands 串行化同一棘轮会话的 C0/C1 往返。
func (s *Session) LockCommands()   { s.cmdMu.Lock() }
func (s *Session) UnlockCommands() { s.cmdMu.Unlock() }

// LockCommandsContext 在 wait 内尝试获取命令锁；超时/ctx 取消返回 false。
func (s *Session) LockCommandsContext(ctx context.Context, wait time.Duration) bool {
	return proto.LockContext(ctx, &s.cmdMu, wait)
}

// Rotate 用下一把密钥替换当前密钥并清零旧钥；长度非法返回 false。
// 调用方必须持有 LockCommands。
func (s *Session) Rotate(next []byte) bool {
	if !ValidSymmKeyLen(len(next)) {
		return false
	}
	old := s.key.Load()
	s.key.Store(&next)
	if old != nil {
		for i := range *old {
			(*old)[i] = 0
		}
	}
	return true
}

// Uses 已使用次数。
func (s *Session) Uses() int { return int(s.uses.Load()) }

// LastUsed 最近一次成功使用时间。
func (s *Session) LastUsed() time.Time { return time.Unix(0, s.lastUsed.Load()) }

// Reusable 复用条件（与 Java isReusable 同语义）：key 有效 + 未标单次 + 未超 TTL + 未超 uses 上限。
// 不满足任一条调用方直接重握，不发 C0 试探（省一个 440 往返）。
func (s *Session) Reusable() bool {
	p := s.key.Load()
	if p == nil {
		return false
	}
	return ValidSymmKeyLen(len(*p)) && !s.singleUse.Load() &&
		time.Since(s.LastUsed()) < s.ttl &&
		s.Uses() < s.maxUses
}

// AcquireUse C0 发送前占位（Java acquireUse 同款；并发命令各自 nonce 不同）。
func (s *Session) AcquireUse() int { return int(s.uses.Add(1)) }

// Touch C0 成功后推进滑动窗口（与服务端 last_seen 对齐）。
func (s *Session) Touch() { s.lastUsed.Store(time.Now().UnixNano()) }

// MarkSingleUse 标记"对端是老 shell（单次即焚）"，此后不再复用。
func (s *Session) MarkSingleUse() { s.singleUse.Store(true) }

// IsSingleUse 是否已被标记为单次会话。
func (s *Session) IsSingleUse() bool { return s.singleUse.Load() }

// CreatedAt 会话创建时间（日志用）。
func (s *Session) CreatedAt() time.Time { return s.createdAt }
