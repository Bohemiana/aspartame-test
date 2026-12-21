// Package terminal 是交互式终端的业务层（对等 Java view/dialog/TerminalWindow.java 的服务端侧）。
//
// 职责：会话（cwd / 目标 OS / 身份）、cd 特判与 cwd 追踪、普通命令包装（cd "cwd" && cmd）、
// TAB 补全（Linux：路径命令走 ls，普通命令走 compgen/ls；Windows 不补全）、输出清洗。
//
// 不碰网络：传输在 internal/api（WebSocket /api/ws/terminal）；命令翻译走 engine.Exec
// （command.Payload）；Windows 目标的用户命令先过 command.WindowsCommand。
//
// 会话驻内存（不落库）：断线重连凭 session id 恢复 cwd；TTL 30 分钟清理。
package terminal

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"aspartame/internal/engine/connection"
	"aspartame/internal/engine/shell"
	"aspartame/internal/model"
)

// ExecFunc 一次 shell 往返（由 engine 注入：翻译 + 分发）。
type ExecFunc func(ctx context.Context, card *model.Card, cmd string, timeout time.Duration) *shell.Response

// CwdFunc 解析目标工作目录（由 engine 注入 fileops.Workspace；失败回落 pwd/cd）。
type CwdFunc func(ctx context.Context, card *model.Card) (string, error)

// NativeFunc 是终端常用命令的 Java 原生执行器（由 engine 注入 fileops/Probe）。
// handled=false 表示未识别/命令太复杂，调用方回退到 shell（JMX 常驻或一次性）。
type NativeFunc func(ctx context.Context, card *model.Card, cwd, cmd string) (out, newCwd string, handled bool, err error)

const (
	// TimeoutExec 是终端命令的超时（比默认 10s 放宽：终端常用于 find/df 等慢命令）。
	TimeoutExec = 60 * time.Second
	// TimeoutQuick 是初始化类短命令（whoami/pwd/cd）的超时。
	TimeoutQuick = 15 * time.Second
	// idleTTL 是会话闲置回收时长。
	idleTTL = 30 * time.Minute
	// maxCandidates 是补全候选上限（Java 无上限；防大目录打爆消息）。
	maxCandidates = 200
)

// Manager 管理终端会话（并发安全）。
type Manager struct {
	run        ExecFunc
	resolveCwd CwdFunc
	native     NativeFunc

	mu       sync.Mutex
	sessions map[string]*Session
	stop     chan struct{}
	now      func() time.Time
}

// New 创建 Manager 并启动闲置清理。
func New(run ExecFunc, resolveCwd CwdFunc) *Manager {
	m := &Manager{
		run:        run,
		resolveCwd: resolveCwd,
		sessions:   map[string]*Session{},
		stop:       make(chan struct{}),
		now:        time.Now,
	}
	go m.janitor()
	return m
}

// Close 停止清理协程（进程退出/测试用；幂等）。
func (m *Manager) Close() {
	select {
	case <-m.stop:
	default:
		close(m.stop)
	}
}

// SetNative 注入常用命令的 Java 原生执行器（dir/cd/type/del/...）。
func (m *Manager) SetNative(f NativeFunc) { m.native = f }

func (m *Manager) janitor() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-t.C:
			cut := m.now().Add(-idleTTL)
			m.mu.Lock()
			for id, s := range m.sessions {
				s.mu.Lock()
				idle := s.lastSeen.Before(cut)
				s.mu.Unlock()
				if idle {
					delete(m.sessions, id)
				}
			}
			m.mu.Unlock()
		}
	}
}

// Create 新建会话并初始化（cwd / 身份 / OS；初始化失败全部回落，不阻断）。
func (m *Manager) Create(ctx context.Context, card *model.Card) *Session {
	windows := connection.DetectOS(card).IsWindows()
	s := &Session{
		ID:       newID(),
		CardName: cardNameOf(card),
		windows:  windows,
		created:  m.now(),
		lastSeen: m.now(),
	}
	// 终端会话 ID 同时作为 JSP 常驻 Shell 的 key：同一终端断线重连复用同一个
	// 目标 cmd.exe；不同终端互不干扰。
	sctx := shell.WithJSPKey(ctx, s.ID)
	s.cwd = m.initialCwd(sctx, card, windows)
	// 优先用 Java 原生 whoami（AsProbe），避免为了显示用户名就启动常驻 cmd。
	if m.native != nil {
		if out, _, handled, err := m.native(sctx, card, s.cwd, "whoami"); handled && err == nil {
			s.user = firstNonEmptyLine(out)
		}
	}
	if s.user == "" {
		if user := m.shortCommand(sctx, card, "whoami"); user != "" {
			s.user = user
		}
	}
	m.mu.Lock()
	m.sessions[s.ID] = s
	m.mu.Unlock()

	return s
}

// Resume 恢复会话（存在且卡片匹配时 touch 并返回 true）。
func (m *Manager) Resume(id string, card *model.Card) (*Session, bool) {
	if strings.TrimSpace(id) == "" {
		return nil, false
	}
	m.mu.Lock()
	s, ok := m.sessions[id]
	m.mu.Unlock()
	if !ok {
		return nil, false
	}
	if card != nil && s.CardName != cardNameOf(card) {
		return nil, false
	}
	s.mu.Lock()
	s.lastSeen = m.now()
	s.mu.Unlock()
	return s, true
}

// initialCwd：fileops.Workspace → 失败回落 pwd/cd → 再失败 "."。
func (m *Manager) initialCwd(ctx context.Context, card *model.Card, windows bool) string {
	if m.resolveCwd != nil {
		if dir, err := m.resolveCwd(ctx, card); err == nil && strings.TrimSpace(dir) != "" {
			return strings.TrimSpace(dir)
		}
	}
	cmd := "pwd"
	if windows {
		cmd = "cd"
	}
	if out, err := m.execRaw(ctx, card, cmd, TimeoutQuick); err == nil {
		if line := firstNonEmptyLine(out); line != "" {
			return line
		}
	}
	return "."
}

// execRaw 执行一条系统命令并返回原始输出（翻译由注入的 run 完成）。
func (m *Manager) execRaw(ctx context.Context, card *model.Card, cmd string, timeout time.Duration) (string, error) {
	if m.run == nil {
		return "", fmt.Errorf("终端执行器未注入")
	}
	resp := m.run(ctx, card, cmd, timeout)
	if resp == nil {
		return "", fmt.Errorf("空响应")
	}
	body := resp.Body
	if body == "" {
		body = resp.RawBody
	}
	if resp.Err != nil && resp.Status != 404 {
		return body, resp.Err
	}
	if resp.Status != 0 && !resp.OK && resp.Status != 404 {
		return body, fmt.Errorf("HTTP请求失败: %d", resp.Status)
	}
	return body, nil
}

// shortCommand 执行短命令并取首个非空行（whoami 等）。
func (m *Manager) shortCommand(ctx context.Context, card *model.Card, cmd string) string {
	out, err := m.execRaw(ctx, card, cmd, TimeoutQuick)
	if err != nil && strings.TrimSpace(out) == "" {
		return ""
	}
	return firstNonEmptyLine(out)
}

func cardNameOf(card *model.Card) string {
	if card == nil {
		return ""
	}
	return card.Name
}

// newID 生成会话 id（8 字节 hex）。
func newID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("t%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}
