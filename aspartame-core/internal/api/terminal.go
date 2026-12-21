// terminal.go 是 Stage 5 的"交互式终端"接口：
//   - GET  /api/ws/terminal  WebSocket（JSON 文本帧；协议见
//     docs/superpowers/plans/2026-10-19-go-rewrite-stage5-terminal.md §2）
//   - POST /api/command      兼容 Java web 的一次性命令执行（text/plain 输出）
//
// 连接即开会话：服务端在 Accept 后立刻回 ready（含 session id / cwd / 身份 / OS）；
// 断线重连带 ?session= 恢复 cwd。Origin/Host 由 guard 统一校验。
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"aspartame/internal/engine"
	"aspartame/internal/engine/bypass"
	"aspartame/internal/engine/connection"
	"aspartame/internal/engine/shell"
	"aspartame/internal/engine/terminal"
	"aspartame/internal/httpx"
	"aspartame/internal/model"
)

const (
	wsReadLimit    = 1 << 20          // 单帧上限（C→S 都是小消息，防御性）
	wsReadTimeout  = 90 * time.Second // 客户端 25s 应用层 ping；90s 无任何消息视为掉线
	wsWriteTimeout = 10 * time.Second // 单条写超时
	wsPingInterval = 30 * time.Second // 服务端协议层 ping 探活
)

// wsMessage 是终端双向 JSON 消息（字段按需填充）。
type wsMessage struct {
	Type       string   `json:"type"`
	Session    string   `json:"session,omitempty"`
	Cwd        string   `json:"cwd,omitempty"`
	User       string   `json:"user,omitempty"`
	OS         string   `json:"os,omitempty"`
	ID         int64    `json:"id,omitempty"`
	Command    string   `json:"command,omitempty"`
	Data       string   `json:"data,omitempty"`
	Message    string   `json:"message,omitempty"`
	Input      string   `json:"input,omitempty"`
	Candidates []string `json:"candidates,omitempty"`
	// AllowBypass 是终端命令的自动绕过授权：false 时引擎只返回 ErrPHPBypassRequired，
	// 由前端弹确认框；用户确认后带 true 重发。complete/sync_cwd 也复用它。
	AllowBypass bool `json:"allowBypass,omitempty"`
	// 本机终端：shell 名称 / 窗口尺寸
	Shell string `json:"shell,omitempty"`
	Cols  uint16 `json:"cols,omitempty"`
	Rows  uint16 `json:"rows,omitempty"`
	// PHP 绕过状态：让终端和卡片列表能展示“这次/最近一次是怎么跑通的”。
	Bypass *wsBypassInfo `json:"bypass,omitempty"`
}

// wsBypassInfo 是终端/卡片展示用的最近一次绕过信息。
// Method 为空表示最近一次成功执行没有走绕过（直接执行），用于清掉旧标记。
type wsBypassInfo struct {
	Method string `json:"method"`
	Label  string `json:"label,omitempty"`
	Auto   bool   `json:"auto"`
}

// cardBypassInfo 返回卡片当前应展示的绕过状态：
// 优先最近一次真实成功执行的实际手法；没有执行记录时回退到建卡时固定的手法。
func (s *Server) cardBypassInfo(card *model.Card) *wsBypassInfo {
	if card == nil {
		return nil
	}
	if s.engine != nil {
		if method, auto, ok := s.engine.LastPHPBypass(card); ok {
			return &wsBypassInfo{Method: method, Label: bypassMethodLabel(method), Auto: auto}
		}
	}
	if method := strings.TrimSpace(card.BypassMethod); method != "" {
		return &wsBypassInfo{Method: method, Label: bypassMethodLabel(method)}
	}
	return nil
}

func bypassMethodLabel(id string) string {
	if id == "" {
		return ""
	}
	if m := bypass.MethodByID(id); m != nil {
		return m.Label
	}
	return id
}

func (s *Server) terminalReady(w http.ResponseWriter) bool {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return false
	}
	if s.engine == nil {
		writeError(w, http.StatusServiceUnavailable, "no_engine", "引擎未初始化")
		return false
	}
	return true
}

// handleTerminalWS 升级并服务一个终端连接（会话新建或按 ?session= 恢复）。
func (s *Server) handleTerminalWS(w http.ResponseWriter, r *http.Request) {
	if !s.terminalReady(w) {
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		writeError(w, http.StatusBadRequest, "missing_name", "缺少 name 参数")
		return
	}
	card, err := s.store.GetCardByName(r.Context(), name)
	if err != nil {
		writeError(w, http.StatusNotFound, "card_not_found", "Aspartame不存在: "+name)
		return
	}
	if s.ensureCardOS(r.Context(), card) == connection.Unknown {
		writeError(w, http.StatusBadRequest, "os_unknown", "无法确定目标系统 OS，请先在卡片上执行“测试连接”")
		return
	}

	// guard 已做 Origin/Host 校验（含 --dev 放行 vite 源），跳过库自带检查。
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow() //nolint:errcheck // 关闭错误无处理价值
	conn.SetReadLimit(wsReadLimit)

	// 终端链路默认禁止自动绕过：会话初始化（pwd/whoami）和用户命令都先返回
	// ErrPHPBypassRequired，由前端弹确认框；用户确认后的执行会带 allowBypass=true。
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	ctx = shell.WithBypassConsent(ctx, false)

	mgr := s.engine.Terminal()
	sess, ok := mgr.Resume(r.URL.Query().Get("session"), card)
	if !ok {
		sess = mgr.Create(ctx, card)
	}

	osName := "linux"
	if sess.Windows() {
		osName = "windows"
	}
	_ = s.wsWrite(ctx, conn, wsMessage{
		Type: "ready", Session: sess.ID, Cwd: sess.Cwd(), User: sess.User(), OS: osName,
		Bypass: s.cardBypassInfo(card),
	})

	// 协议层 ping 探活（Write/Ping 由库内部串行化，可并发）。
	go func() {
		t := time.NewTicker(wsPingInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pctx, pcancel := context.WithTimeout(ctx, wsWriteTimeout)
				err := conn.Ping(pctx)
				pcancel()
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()

	for {
		rctx, rcancel := context.WithTimeout(ctx, wsReadTimeout)
		_, data, err := conn.Read(rctx)
		rcancel()
		if err != nil {
			return
		}
		var msg wsMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			_ = s.wsWrite(ctx, conn, wsMessage{Type: "error", Message: "消息不是合法 JSON"})
			continue
		}
		switch msg.Type {
		case "exec":
			id, cmd := msg.ID, msg.Command
			allowBypass := msg.AllowBypass
			go func() {
				start := time.Now()
				ectx := shell.WithBypassConsent(ctx, allowBypass)
				out, cwd, err := sess.Exec(ectx, mgr, card, cmd)
				// 调试日志（desktop/serve --debug 或 ASPARTAME_HTTP_DEBUG=1）：
				// 记录目标执行函数、命令、耗时、结果大小与错误，便于定位"执行不了"。
				slog.Debug("terminal: 执行命令",
					"card", card.Name, "type", card.Type, "execFunc", card.AvailableExecFunc,
					"cmd", cmd, "cwd", cwd, "ok", err == nil,
					"outBytes", len(out), "elapsed", time.Since(start).Round(time.Millisecond), "err", err)
				if errors.Is(err, engine.ErrPHPBypassRequired) {
					_ = s.wsWrite(ctx, conn, wsMessage{
						Type: "bypass_required", ID: id, Command: cmd, Cwd: cwd,
					})
					return
				}
				if err != nil {
					_ = s.wsWrite(ctx, conn, wsMessage{Type: "error", ID: id, Message: err.Error(), Cwd: cwd})
					return
				}
				_ = s.wsWrite(ctx, conn, wsMessage{
					Type: "output", ID: id, Data: out, Cwd: cwd,
					Bypass: s.cardBypassInfo(card),
				})
			}()
		case "complete":
			input := msg.Input
			allowBypass := msg.AllowBypass
			go func() {
				ectx := shell.WithBypassConsent(ctx, allowBypass)
				cands := sess.Complete(ectx, mgr, card, input)
				_ = s.wsWrite(ctx, conn, wsMessage{Type: "completion", Input: input, Candidates: cands})
			}()
		case "sync_cwd":
			dir := msg.Cwd
			allowBypass := msg.AllowBypass
			go func() {
				ectx := shell.WithBypassConsent(ctx, allowBypass)
				cwd, err := sess.SyncCwd(ectx, mgr, card, dir)
				if err != nil {
					_ = s.wsWrite(ctx, conn, wsMessage{
						Type: "cwd", Cwd: cwd, Message: "切换目录失败：" + err.Error(),
					})
					return
				}
				_ = s.wsWrite(ctx, conn, wsMessage{Type: "cwd", Cwd: cwd})
			}()
		case "ping":
			_ = s.wsWrite(ctx, conn, wsMessage{Type: "pong"})
		default:
			_ = s.wsWrite(ctx, conn, wsMessage{Type: "error", Message: "未知消息类型: " + msg.Type})
		}
	}
}

// wsWrite 带超时写一条 JSON 文本帧（失败即忽略——读循环会先发现断线）。
func (s *Server) wsWrite(ctx context.Context, conn *websocket.Conn, msg wsMessage) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, wsWriteTimeout)
	defer cancel()
	return conn.Write(wctx, websocket.MessageText, data)
}

// handleCommand 是兼容 Java web /command 的一次性执行端点（无会话、无 cd 包装；
// Windows 目标走与终端相同的命令翻译）。输出对齐 Java：text/plain 原始输出。
func (s *Server) handleCommand(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 POST")
		return
	}
	if !s.terminalReady(w) {
		return
	}
	var req struct {
		Name        string `json:"name"`
		Command     string `json:"command"`
		Cmd         string `json:"cmd"`
		AllowBypass bool   `json:"allowBypass"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	if s.ensureCardOS(r.Context(), card) == connection.Unknown {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "无法确定目标系统 OS，请先在卡片上执行“测试连接”"})
		return
	}
	cmd := strings.TrimSpace(req.Command)
	if cmd == "" {
		cmd = strings.TrimSpace(req.Cmd)
	}
	if cmd == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "缺少 command 参数"})
		return
	}
	ctx := shell.WithBypassConsent(r.Context(), req.AllowBypass)
	resp := s.engine.Exec(ctx, card, cmd, engine.ExecOptions{Timeout: terminal.TimeoutExec})
	if resp != nil && errors.Is(resp.Err, engine.ErrPHPBypassRequired) {
		// HTTP 一次性端点没有确认交互：拒绝静默绕过，要求调用方显式带 allowBypass。
		http.Error(w, "需要用户确认 disable_functions 绕过（请使用终端 WebSocket，或在请求体中设置 allowBypass=true）", http.StatusConflict)
		return
	}
	body := resp.Body
	if body == "" {
		body = resp.RawBody
	}
	if resp.Err != nil && resp.Status != 404 {
		http.Error(w, "执行失败: "+resp.Err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(body))
}

// handlePipeWS 是"管道半交互"终端：常驻 cmd 的 stdin/stdout 流，支持 pause/
// set /p/more/嵌套 cmd 等行交互；不是 PTY，全屏程序（ssh/mysql/vim）仍不支持。
func (s *Server) handlePipeWS(w http.ResponseWriter, r *http.Request) {
	if !s.terminalReady(w) {
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		writeError(w, http.StatusBadRequest, "missing_name", "缺少 name 参数")
		return
	}
	card, err := s.store.GetCardByName(r.Context(), name)
	if err != nil {
		writeError(w, http.StatusNotFound, "card_not_found", "Aspartame不存在: "+name)
		return
	}
	if s.ensureCardOS(r.Context(), card) == connection.Unknown {
		writeError(w, http.StatusBadRequest, "os_unknown", "无法确定目标系统 OS，请先在卡片上执行“测试连接”")
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow() //nolint:errcheck
	conn.SetReadLimit(wsReadLimit)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	var readDone chan struct{}

	pty := r.URL.Query().Get("pty") == "1"
	// 隧道协议（ECDH/MAGIC/MAGIC_XOR）同一棘轮会话有命令锁：streamRead 的长轮询
	// 会占住锁，紧接着的 streamIn 等 1s 后报"正在执行上一条命令"。这里把同一
	// 终端的读写串行化，并把隧道读轮询缩短到 150ms，给输入留出窗口；
	// 非隧道的 EVAL 保持原来的 500ms 并发路径，不增加按键延迟。
	tunnel := connection.IsTunnel(connection.Resolve(card.Type, card.Encryptor))
	readWait := 500
	var opMu *sync.Mutex
	if tunnel {
		readWait = 150
		opMu = &sync.Mutex{}
	}
	lockOp := func() {
		if opMu != nil {
			opMu.Lock()
		}
	}
	unlockOp := func() {
		if opMu != nil {
			opMu.Unlock()
		}
	}
	cols, rows := 120, 30
	if v, err := strconv.Atoi(r.URL.Query().Get("cols")); err == nil {
		cols = v
	}
	if v, err := strconv.Atoi(r.URL.Query().Get("rows")); err == nil {
		rows = v
	}

	key := pipeSessionKey()
	started := false
	defer func() {
		// 先停掉读轮询再关会话：在途 streamRead 与关闭请求并发时，隧道会
		// 一起取消，导致目标端 PtyHost/cmd 残留。
		cancel()
		if readDone != nil {
			select {
			case <-readDone:
			case <-time.After(2 * time.Second):
			}
		}
		if !started {
			return
		}
		var closeErr error
		for attempt := 0; attempt < 2; attempt++ {
			cctx, ccancel := context.WithTimeout(context.Background(), 8*time.Second)
			closeErr = s.engine.PipeClose(cctx, card, key)
			ccancel()
			if closeErr == nil {
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
		if closeErr != nil {
			slog.Debug("pipe: 关闭会话失败", "card", card.Name, "key", key, "err", closeErr)
		}
	}()

	charset := "UTF-8"
	var raw []byte
	if pty {
		raw, err = s.engine.PtyStart(ctx, card, key, cols, rows)
	} else {
		raw, err = s.engine.PipeStart(ctx, card, key)
		charset = s.engine.PipeCharset(card)
	}
	if err != nil {
		_ = s.wsWrite(ctx, conn, wsMessage{Type: "error", Message: err.Error()})
		return
	}
	started = true
	if text := httpx.DecodeBytes(raw, charset, ""); text != "" {
		_ = s.wsWrite(ctx, conn, wsMessage{Type: "output", Data: text})
	}

	readDone = make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			lockOp()
			raw, err := s.engine.PipeRead(ctx, card, key, readWait)
			unlockOp()
			if err != nil {
				_ = s.wsWrite(ctx, conn, wsMessage{Type: "error", Message: err.Error()})
				cancel()
				return
			}
			if len(raw) == 0 {
				continue
			}
			text := httpx.DecodeBytes(raw, charset, "")
			if text == "" {
				continue
			}
			if err := s.wsWrite(ctx, conn, wsMessage{Type: "output", Data: text}); err != nil {
				cancel()
				return
			}
		}
	}()

	for {
		rctx, rcancel := context.WithTimeout(ctx, wsReadTimeout)
		_, data, err := conn.Read(rctx)
		rcancel()
		if err != nil {
			return
		}
		var msg wsMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}
		switch msg.Type {
		case "input":
			var b []byte
			if pty {
				b = []byte(msg.Data)
			} else {
				b, err = httpx.EncodeString(msg.Data, charset)
				if err != nil {
					_ = s.wsWrite(ctx, conn, wsMessage{Type: "error", Message: err.Error()})
					continue
				}
			}
			lockOp()
			perr := s.engine.PipeInput(ctx, card, key, b)
			unlockOp()
			if perr != nil && opMu != nil {
				// 其他终端/旧连接仍可能短暂占锁：退避后重试一次。
				time.Sleep(120 * time.Millisecond)
				lockOp()
				perr = s.engine.PipeInput(ctx, card, key, b)
				unlockOp()
			}
			if perr != nil {
				_ = s.wsWrite(ctx, conn, wsMessage{Type: "error", Message: perr.Error()})
			}
		case "resize":
			if pty && msg.Cols > 0 && msg.Rows > 0 {
				lockOp()
				_ = s.engine.PtyResize(ctx, card, key, int(msg.Cols), int(msg.Rows))
				unlockOp()
			}
		case "ping":
			_ = s.wsWrite(ctx, conn, wsMessage{Type: "pong"})
		}
	}
}

func pipeSessionKey() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
