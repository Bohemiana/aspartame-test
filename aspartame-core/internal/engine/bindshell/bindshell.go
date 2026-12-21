// Package bindshell 是「SYSTEM 持久会话（bind shell）」的框架。
//
// 安全边界（重要）：
//   - 本包当前**不包含任何执行代码**：不监听端口、不上传 exe、不调用 exec、
//     不对目标发起任何请求；
//   - 只提供计划校验、风险提示和会话模型，供 UI/API 先把流程和数据结构定下来；
//   - 未来若开放，必须显式实现 Launcher 并把 Enabled 改为 true，默认保持禁用。
//
// 之所以先把框架单独隔开：bind shell 会在目标上留下监听端口与常驻进程，
// 比一次性的Potato 提权更容易被 EDR/管理员发现，不适合和现有提权流程混在一起默认开启。
package bindshell

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Enabled 是执行端总开关。当前版本固定为 false。
const Enabled = false

// ErrDisabled 表示执行端尚未开放（框架阶段）。
var ErrDisabled = errors.New("Bind Shell 执行端未启用（框架预留，当前版本不会启动监听或上传文件）")

// Plan 是一次 bind shell 的目标参数（框架阶段只用于校验/展示）。
type Plan struct {
	Card    string `json:"card"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Exe     string `json:"exe"`
	Command string `json:"command"`
	Note    string `json:"note,omitempty"`
}

// Warning 是计划阶段返回的风险提示。
type Warning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Planned 是校验后的计划（会返回给前端展示，但不执行）。
type Planned struct {
	Plan
	Warnings  []Warning `json:"warnings"`
	CreatedAt string    `json:"createdAt"`
	Enabled   bool      `json:"enabled"`
}

// Session 是未来会话的只读模型（框架阶段不会产生）。
type Session struct {
	ID        string `json:"id"`
	Card      string `json:"card"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Exe       string `json:"exe"`
	Command   string `json:"command"`
	Status    string `json:"status"`
	CreatedAt string `json:"createdAt"`
}

// Launcher 是未来执行端需要实现的接口；当前没有任何实现。
type Launcher interface {
	Start(ctx context.Context, p Plan) (Session, error)
	Stop(ctx context.Context, sessionID string) error
}

// Manager 持有会话（当前恒为空）并提供计划校验。
type Manager struct {
	mu       sync.Mutex
	sessions map[string]Session
	launcher Launcher
}

// NewManager 创建框架管理器；launcher 当前传 nil。
func NewManager(launcher Launcher) *Manager {
	return &Manager{sessions: map[string]Session{}, launcher: launcher}
}

// Normalize 校验并补齐默认值，同时生成风险评估。
func Normalize(p Plan) (Plan, []Warning, error) {
	p.Card = strings.TrimSpace(p.Card)
	p.Host = strings.TrimSpace(p.Host)
	p.Exe = strings.TrimSpace(p.Exe)
	p.Command = strings.TrimSpace(p.Command)
	p.Note = strings.TrimSpace(p.Note)

	if p.Card == "" {
		return p, nil, errors.New("缺少卡片名")
	}
	if p.Host == "" {
		return p, nil, errors.New("缺少目标地址")
	}
	if len(p.Host) > 255 || strings.ContainsAny(p.Host, " \t\r\n/\\?#") {
		return p, nil, errors.New("目标地址不合法")
	}
	if p.Port == 0 {
		p.Port = 4444
	}
	if p.Port < 1 || p.Port > 65535 {
		return p, nil, fmt.Errorf("监听端口不合法: %d", p.Port)
	}
	if p.Exe == "" {
		p.Exe = "nc.exe"
	}
	if p.Command == "" {
		p.Command = "cmd.exe"
	}
	if strings.ContainsAny(p.Exe+p.Command, "\r\n") {
		return p, nil, errors.New("程序/命令不能包含换行")
	}

	warnings := []Warning{
		{Code: "detect", Message: "监听端口与常驻进程极易被 EDR/管理员发现；这是默认不启用该能力的主要原因"},
		{Code: "firewall", Message: "目标防火墙、安全组或 NAT 可能拦截入站连接"},
		{Code: "cleanup", Message: "会话结束后需要手动结束监听进程并关闭端口，否则会留下痕迹"},
		{Code: "disabled", Message: "执行端未启用：当前只会生成计划，不会启动监听、上传 exe 或执行命令"},
	}
	return p, warnings, nil
}

// Plan 校验参数并返回计划（纯本地，无任何网络/目标端操作）。
func (m *Manager) Plan(p Plan) (Planned, error) {
	p, warnings, err := Normalize(p)
	if err != nil {
		return Planned{}, err
	}
	return Planned{
		Plan:      p,
		Warnings:  warnings,
		CreatedAt: time.Now().Format(time.RFC3339),
		Enabled:   Enabled,
	}, nil
}

// List 返回当前会话（框架阶段恒为空）。
func (m *Manager) List() []Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		out = append(out, s)
	}
	return out
}

// Start 是预留执行入口；当前固定返回 ErrDisabled。
func (m *Manager) Start(ctx context.Context, p Plan) (Session, error) {
	if !Enabled {
		return Session{}, ErrDisabled
	}
	// 即使未来打开 Enabled，没有 Launcher 也拒绝执行，避免半成品误启动。
	if m.launcher == nil {
		return Session{}, errors.New("Bind Shell 执行端尚未实现")
	}
	return m.launcher.Start(ctx, p)
}

// Stop 是预留清理入口；当前固定返回 ErrDisabled。
func (m *Manager) Stop(ctx context.Context, sessionID string) error {
	if !Enabled {
		return ErrDisabled
	}
	if m.launcher == nil {
		return errors.New("Bind Shell 执行端尚未实现")
	}
	return m.launcher.Stop(ctx, sessionID)
}
