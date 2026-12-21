// agent.go 是 Agent 隧道接口（对等 web AgentController + GUI AgentUploader/AgentTunnelManager）：
// /api/agent/{generate,upload,handshake,tunnel/start,tunnel/stop,tunnels,logs}。
package api

import (
	"log/slog"
	"net/http"
	"os"
	"strings"

	"aspartame/internal/engine/agent"
	"aspartame/internal/engine/fileops"
	"aspartame/internal/engine/generator"
	"aspartame/internal/engine/shell"
	"aspartame/internal/httpx"
	"aspartame/internal/model"
)

// agentProxy 返回跟随卡片代理的配置（RB6，对齐 Java AgentHttpClient 默认跟随卡片代理）。
// 设置 ASPARTAME_AGENT_VIA_PROXY=0/false 可关闭（等价 Java -Daspartame.tunnel.agentViaProxy=false）。
func (s *Server) agentProxy(card *model.Card) *httpx.ProxyConfig {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ASPARTAME_AGENT_VIA_PROXY"))) {
	case "0", "false", "no", "off":
		return nil
	}
	if card == nil {
		return nil
	}
	pc := shell.ProxyOf(card)
	if pc == nil || !pc.Usable() {
		return nil
	}
	return pc
}

// lookupCard 按名称取卡片；空名称/不存在返回 nil（不写响应）。
func (s *Server) lookupCard(r *http.Request, name string) *model.Card {
	if s.store == nil || strings.TrimSpace(name) == "" {
		return nil
	}
	card, err := s.store.GetCardByName(r.Context(), name)
	if err != nil {
		return nil
	}
	return card
}

// agentRequest 是 /api/agent/* 的请求体；upload 可选携带预览过的源码与密钥（保证预览=上传）。
type agentRequest struct {
	Name          string `json:"name"`
	Dir           string `json:"dir"`
	Filename      string `json:"filename"`
	URL           string `json:"url"`
	AESKeyBase64  string `json:"aesKeyBase64"`
	IVBase64      string `json:"ivBase64"`
	HMACKeyBase64 string `json:"hmacKeyBase64"`
	Port          int    `json:"port"`
	MaxChannels   int    `json:"maxChannels"`
	Mode          string `json:"mode"`
	Lang          string `json:"lang"`
	// upload 专用：直接上传该源码（不重新生成，保证与预览/下载一致；对等 webshell upload 的 code 口径）。
	Code string `json:"code"`
}

func strPtr(s string) *string { return &s }

// handleAgentGenerate 处理 POST /api/agent/generate {name?, lang?}：按卡片语言（或手选语言）生成带随机密钥的 agent。
func (s *Server) handleAgentGenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	var req agentRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "请求体不合法: " + err.Error()})
		return
	}
	// RB17：可手选语言（不选卡片也能生成/保存）；有卡片时仍按卡片判定为默认。
	var lang generator.Lang
	card := s.lookupCard(r, req.Name)
	if l := strings.TrimSpace(req.Lang); l != "" {
		parsed, err := generator.ParseLang(l)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "无法识别的 agent 语言: " + l})
			return
		}
		lang = parsed
	} else if card != nil {
		resolved, ok := generator.ResolveAgentLang(card.Type, card.URL)
		if !ok {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "无法判断 agent 语言"})
			return
		}
		lang = resolved
	} else {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "请选择 agent 语言，或先选择一个卡片"})
		return
	}
	gen, err := generator.GenerateAgent(lang)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "生成失败: " + err.Error()})
		return
	}
	agentURL := ""
	if card != nil {
		agentURL = generator.BuildAgentURL(card.URL, gen.Filename)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success":       true,
		"filename":      gen.Filename,
		"agentUrl":      agentURL,
		"aesKeyBase64":  gen.AESKeyBase64,
		"ivBase64":      gen.IVBase64,
		"hmacKeyBase64": gen.HMACKeyBase64,
		"sha256":        gen.SHA256,
		"source":        gen.Source,
		"lang":          string(lang),
	})
}

// handleAgentUpload 处理 POST /api/agent/upload {name, dir?, filename?}：生成并上传 agent，回写卡片 agent 字段。
func (s *Server) handleAgentUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.filesReady(w) {
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	var req agentRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "请求体不合法: " + err.Error()})
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	lang, ok := generator.ResolveAgentLang(card.Type, card.URL)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "无法判断 agent 语言"})
		return
	}
	// 预览=上传：前端把已展示的源码与密钥一起带上，避免"重新生成 → 源码/密钥不配对"（RB1）。
	// 未带 code 时保持旧行为（重新生成），兼容脚本调用。
	var gen *generator.AgentGen
	if strings.TrimSpace(req.Code) != "" {
		if strings.TrimSpace(req.AESKeyBase64) == "" || strings.TrimSpace(req.IVBase64) == "" ||
			strings.TrimSpace(req.HMACKeyBase64) == "" {
			writeJSON(w, http.StatusOK, map[string]any{
				"success": false, "message": "上传源码时需同时提供 aesKeyBase64/ivBase64/hmacKeyBase64（保证与预览一致）",
			})
			return
		}
		gen = &generator.AgentGen{
			Source:        req.Code,
			AESKeyBase64:  req.AESKeyBase64,
			IVBase64:      req.IVBase64,
			HMACKeyBase64: req.HMACKeyBase64,
			Filename:      strings.TrimSpace(req.Filename),
		}
		if gen.Filename == "" {
			gen.Filename = generator.DefaultAgentFilename(lang, "preview")
		}
	} else {
		var gerr error
		gen, gerr = generator.GenerateAgent(lang)
		if gerr != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "生成失败: " + gerr.Error()})
			return
		}
	}
	filename := strings.TrimSpace(req.Filename)
	if filename == "" {
		filename = gen.Filename
	}

	ctx := r.Context()
	dir := strings.TrimSpace(req.Dir)
	if dir == "" {
		if ws, werr := s.engine.Files().Workspace(ctx, card); werr == nil && ws != "" {
			dir = ws
		} else if card.WebshellDir != "" {
			dir = card.WebshellDir
		}
	}
	dir = fileops.StripShellFilename(dir)
	windows := generator.CardLooksWindows(card.OS, card.Type, card.URL)
	remotePath := generator.JoinAgentPath(dir, filename, windows)

	upCtx, t := s.beginTransfer(ctx, newTransferSpec(r, fileops.KindUpload, card.Name, remotePath, int64(len(gen.Source))))
	defer t.End(errTransferAbort)
	up := s.engine.Files().Upload(upCtx, card, remotePath, []byte(gen.Source), true, t.ProgressFunc())
	fileops.EndWith(t, up)
	if !up.Success {
		writeJSON(w, http.StatusOK, map[string]any{
			"success": false, "message": "上传失败: " + up.Message, "remotePath": remotePath,
		})
		return
	}
	agentURL := generator.BuildAgentURL(card.URL, filename)
	// 回写卡片 agent 字段（失败不阻断本次上传，但要留痕：下次打开对话框会读到旧密钥）
	if err := s.store.UpdateCardAgentInfo(ctx, card.Name, model.AgentInfoUpdate{
		URL:           strPtr(agentURL),
		AESKeyBase64:  strPtr(gen.AESKeyBase64),
		IVBase64:      strPtr(gen.IVBase64),
		HMACKeyBase64: strPtr(gen.HMACKeyBase64),
		Lang:          strPtr(string(lang)),
	}); err != nil {
		slog.Warn("agent：卡片 agent 信息回写失败", "card", card.Name, "err", err)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success":       true,
		"message":       "已上传到 " + remotePath,
		"remotePath":    remotePath,
		"agentUrl":      agentURL,
		"filename":      filename,
		"aesKeyBase64":  gen.AESKeyBase64,
		"ivBase64":      gen.IVBase64,
		"hmacKeyBase64": gen.HMACKeyBase64,
		"sha256":        gen.SHA256,
		"source":        gen.Source, // 回显实际上传的源码（与预览一致；脚本调用未带 code 时即新生成内容）
		"lang":          string(lang),
	})
}

// handleAgentHandshake 处理 POST /api/agent/handshake：探测 agent 能力。
func (s *Server) handleAgentHandshake(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	var req agentRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "请求体不合法: " + err.Error()})
		return
	}
	if strings.TrimSpace(req.URL) == "" || req.AESKeyBase64 == "" || req.IVBase64 == "" || req.HMACKeyBase64 == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "缺少 agent URL 或密钥，请先上传代理"})
		return
	}
	card := s.lookupCard(r, req.Name)
	caps := agent.Handshake(req.URL, req.AESKeyBase64, req.IVBase64, req.HMACKeyBase64, s.agentProxy(card))
	out := map[string]any{
		"success":     caps.Reachable,
		"reachable":   caps.Reachable,
		"stateful":    caps.Stateful,
		"fast":        strings.EqualFold(strings.TrimSpace(caps.Impl), "php"),
		"maxChannels": caps.MaxChannels,
		"impl":        caps.Impl,
		"raw":         caps.Raw,
		"detail":      caps.Diag,
	}
	if !caps.Reachable {
		out["message"] = "agent 无响应（检查 URL / 密钥 / 出网）"
	} else if !caps.Stateful && strings.TrimSpace(caps.Diag) != "" {
		out["message"] = "agent relay 未启动: " + trimDiag(caps.Diag)
	}
	writeJSON(w, http.StatusOK, out)
}

// handleAgentTunnelStart 处理 POST /api/agent/tunnel/start：起本地 SOCKS5 隧道。
func (s *Server) handleAgentTunnelStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	var req agentRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "请求体不合法: " + err.Error()})
		return
	}
	if strings.TrimSpace(req.URL) == "" || req.AESKeyBase64 == "" || req.IVBase64 == "" || req.HMACKeyBase64 == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "缺少 agent URL 或密钥，请先上传代理"})
		return
	}
	port := req.Port
	if port == 0 {
		port = 10808
	}
	if port < 1024 || port > 65535 {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "本地端口必须在 1024-65535 之间"})
		return
	}
	maxCh := req.MaxChannels
	if maxCh == 0 {
		maxCh = 128
	}
	if maxCh < 1 || maxCh > 256 {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "最大通道数必须在 1-256 之间"})
		return
	}
	// PHP agent 依赖 PHP CLI 拉起常驻 relay；若 relay 起不来，能力会返回
	// stateful=false。此时隧道只会不断 OPEN 失败，提前给出可操作的错误。
	phpAgent := strings.EqualFold(strings.TrimSpace(req.Lang), "PHP") ||
		strings.HasSuffix(strings.ToLower(strings.SplitN(req.URL, "?", 2)[0]), ".php")
	if phpAgent {
		caps := agent.Handshake(req.URL, req.AESKeyBase64, req.IVBase64, req.HMACKeyBase64,
			s.agentProxy(s.lookupCard(r, req.Name)))
		if !caps.Reachable {
			writeJSON(w, http.StatusOK, map[string]any{
				"success": false,
				"message": "agent 无响应（检查 URL / 密钥 / 出网）",
			})
			return
		}
		if !caps.Stateful {
			msg := "PHP agent 无法启动 relay（stateful=false）。请确认 PHP CLI 存在，" +
				"且 disable_functions 没有同时禁用 proc_open/popen/exec/shell_exec；修好后重新上传 agent。"
			if d := trimDiag(caps.Diag); d != "" {
				msg += " 服务端日志: " + d
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"success": false,
				"message": msg,
			})
			return
		}
	}
	t, err := s.agentMgr.Start(agent.StartOptions{
		URL:           req.URL,
		AESKeyBase64:  req.AESKeyBase64,
		IVBase64:      req.IVBase64,
		HMACKeyBase64: req.HMACKeyBase64,
		Port:          port,
		MaxChannels:   maxCh,
		Mode:          req.Mode,
		Lang:          req.Lang,
		Proxy:         s.agentProxy(s.lookupCard(r, req.Name)),
	})
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "启动失败: " + err.Error()})
		return
	}
	msg := "SOCKS5 已监听 127.0.0.1:" + itoa(t.LocalPort())
	if !t.Caps.Stateful {
		msg += "（无状态后端：每个请求新建 TCP，仅支持明文/一次性协议；HTTPS/SSH 不可用）"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success":   true,
		"localPort": t.LocalPort(),
		"stateful":  t.Caps.Stateful,
		"impl":      t.Caps.Impl,
		"message":   msg,
	})
}

// trimDiag 把 relay 日志尾部压成一行，避免把整段栈/HTML 塞进 JSON 提示。
func trimDiag(s string) string {
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	if len(s) > 400 {
		s = s[:400] + "…"
	}
	return s
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// handleAgentTunnelStop 处理 POST /api/agent/tunnel/stop {url}。
func (s *Server) handleAgentTunnelStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	var req agentRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "请求体不合法: " + err.Error()})
		return
	}
	s.agentMgr.Stop(req.URL)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "已停止"})
}

// handleAgentTunnels 处理 GET /api/agent/tunnels。
func (s *Server) handleAgentTunnels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	writeJSON(w, http.StatusOK, s.agentMgr.List())
}

// handleAgentLogs 处理 GET /api/agent/logs?url=…。
func (s *Server) handleAgentLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	url := r.URL.Query().Get("url")
	lines := []string{}
	if t := s.agentMgr.Get(url); t != nil {
		lines = t.Logs()
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": lines})
}
