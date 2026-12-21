package auth

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// Sessions 是进程内会话表：内存态、重启即失效（§8.12 第 7 条）。
// 过期策略固定（登录起算），不做滑动续期：改密码/退出/重启都会让旧会话立即失效。
type Sessions struct {
	mu  sync.Mutex
	ttl time.Duration
	m   map[string]time.Time // session id → 过期时刻
	now func() time.Time     // 测试可注入
}

// NewSessions 创建会话表；ttl <= 0 时用 12 小时默认值。
func NewSessions(ttl time.Duration) *Sessions {
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	return &Sessions{ttl: ttl, m: map[string]time.Time{}, now: time.Now}
}

// Issue 新建会话并返回会话 ID（32 字节随机 hex）。
func (s *Sessions) Issue() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	id := hex.EncodeToString(buf)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gcLocked()
	s.m[id] = s.now().Add(s.ttl)
	return id, nil
}

// Valid 判断会话是否存在且未过期。
func (s *Sessions) Valid(id string) bool {
	if id == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.m[id]
	if !ok {
		return false
	}
	if s.now().After(exp) {
		delete(s.m, id)
		return false
	}
	return true
}

// Revoke 吊销单个会话（退出登录）。
func (s *Sessions) Revoke(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
}

// RevokeAllExcept 吊销除 keep 之外的全部会话（改密码后调用）。
func (s *Sessions) RevokeAllExcept(keep string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.m {
		if id != keep {
			delete(s.m, id)
		}
	}
}

// RevokeAll 吊销全部会话。
func (s *Sessions) RevokeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m = map[string]time.Time{}
}

// TTL 返回当前会话有效期。
func (s *Sessions) TTL() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ttl
}

// SetTTL 修改会话有效期（只影响之后新建的会话）。
func (s *Sessions) SetTTL(ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ttl = ttl
}

// Count 返回未过期会话数（测试/排障用）。
func (s *Sessions) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gcLocked()
	return len(s.m)
}

func (s *Sessions) gcLocked() {
	now := s.now()
	for id, exp := range s.m {
		if now.After(exp) {
			delete(s.m, id)
		}
	}
}

// Limiter 是登录失败限速器：按 key（来源 IP）在滑动窗口内计数，超限拒绝。
type Limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	m      map[string][]time.Time
	now    func() time.Time
}

// NewLimiter 创建限速器；max <= 0 时用 5 次，window <= 0 时用 1 分钟。
func NewLimiter(max int, window time.Duration) *Limiter {
	if max <= 0 {
		max = 5
	}
	if window <= 0 {
		window = time.Minute
	}
	return &Limiter{max: max, window: window, m: map[string][]time.Time{}, now: time.Now}
}

// Blocked 报告 key 当前是否被拒绝，以及预计还需等待多久。
func (l *Limiter) Blocked(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	events := l.pruneLocked(key)
	if len(events) < l.max {
		return false, 0
	}
	retry := events[0].Add(l.window).Sub(l.now())
	if retry < 0 {
		return false, 0
	}
	return true, retry
}

// Fail 记录一次失败。
func (l *Limiter) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.m[key] = append(l.pruneLocked(key), l.now())
}

// Reset 清零（登录成功后调用）。
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, key)
}

func (l *Limiter) pruneLocked(key string) []time.Time {
	cutoff := l.now().Add(-l.window)
	events := l.m[key]
	kept := events[:0]
	for _, t := range events {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.m, key)
		return nil
	}
	l.m[key] = kept
	return kept
}
