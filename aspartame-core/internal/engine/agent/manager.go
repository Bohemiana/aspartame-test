package agent

import (
	"sync"
	"time"
)

// Manager 是按 agent URL 索引的隧道管理器（对等 Java AgentTunnelManager；UI 只是视图）。
type Manager struct {
	mu      sync.Mutex
	tunnels map[string]*Tunnel
	started map[string]time.Time
}

// NewManager 构造管理器。
func NewManager() *Manager {
	return &Manager{tunnels: map[string]*Tunnel{}, started: map[string]time.Time{}}
}

// Start 启动（或返回已运行的）隧道。
func (m *Manager) Start(opts StartOptions) (*Tunnel, error) {
	m.mu.Lock()
	if t, ok := m.tunnels[opts.URL]; ok && t.Running() {
		m.mu.Unlock()
		return t, nil
	}
	m.mu.Unlock()

	t, err := Start(opts)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.tunnels[opts.URL] = t
	m.started[opts.URL] = time.Now()
	m.mu.Unlock()
	return t, nil
}

// Stop 停止指定 URL 的隧道。
func (m *Manager) Stop(url string) bool {
	m.mu.Lock()
	t, ok := m.tunnels[url]
	delete(m.tunnels, url)
	delete(m.started, url)
	m.mu.Unlock()
	if !ok {
		return false
	}
	t.Close()
	return true
}

// Get 取运行中的隧道。
func (m *Manager) Get(url string) *Tunnel {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tunnels[url]
}

// TunnelInfo 是隧道状态快照。
type TunnelInfo struct {
	URL            string `json:"url"`
	Running        bool   `json:"running"`
	LocalPort      int    `json:"localPort"`
	Stateful       bool   `json:"stateful"`
	Impl           string `json:"impl"`
	ActiveChannels int    `json:"activeChannels"`
	TotalRequests  int64  `json:"totalRequests"`
	TotalBytes     int64  `json:"totalBytes"`
	UptimeMs       int64  `json:"uptimeMs"`
	Lang           string `json:"lang"`
}

// List 返回全部隧道状态（对等 GET /api/agent/tunnels）。
func (m *Manager) List() []TunnelInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]TunnelInfo, 0, len(m.tunnels))
	for url, t := range m.tunnels {
		out = append(out, TunnelInfo{
			URL:            url,
			Running:        t.Running(),
			LocalPort:      t.LocalPort(),
			Stateful:       t.Caps.Stateful,
			Impl:           t.Caps.Impl,
			ActiveChannels: t.ActiveChannels(),
			TotalRequests:  t.TotalRequests(),
			TotalBytes:     t.TotalBytes(),
			UptimeMs:       t.Uptime().Milliseconds(),
			Lang:           t.Lang,
		})
	}
	return out
}

// StopAll 停止全部隧道（进程退出/测试清理用）。
func (m *Manager) StopAll() {
	m.mu.Lock()
	all := make([]*Tunnel, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		all = append(all, t)
	}
	m.tunnels = map[string]*Tunnel{}
	m.started = map[string]time.Time{}
	m.mu.Unlock()
	for _, t := range all {
		t.Close()
	}
}
