package api

import (
	"context"
	"encoding/json"
	"net/http"
	"runtime"
	"sync/atomic"
	"time"

	"aspartame/internal/localterm"

	"github.com/coder/websocket"
)

// localTermMaxSessions 限制同时打开的本机终端数量，防止多标签页 fork 爆主机。
const localTermMaxSessions = 4

var localTermActive atomic.Int32

// handleLocalTerminalWS 提供「运行 aspartame 的主机」的交互式终端。
// 仅 Linux + 启动参数 --enable-local-terminal 时可用，其余情况直接 404。
func (s *Server) handleLocalTerminalWS(w http.ResponseWriter, r *http.Request) {
	if !s.opts.EnableLocalTerminal || runtime.GOOS != "linux" {
		http.NotFound(w, r)
		return
	}
	if localTermActive.Add(1) > localTermMaxSessions {
		localTermActive.Add(-1)
		writeError(w, http.StatusTooManyRequests, "too_many_sessions", "本机终端会话数已达上限")
		return
	}
	defer localTermActive.Add(-1)

	// guard 已做 Origin/Host 校验，跳过库自带检查（与 /api/ws/terminal 一致）。
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow() //nolint:errcheck // 关闭错误无处理价值
	conn.SetReadLimit(wsReadLimit)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	sess, err := localterm.Start(0, 0)
	if err != nil {
		_ = s.wsWrite(ctx, conn, wsMessage{Type: "error", Message: "启动本机终端失败：" + err.Error()})
		return
	}
	defer sess.Close()

	_ = s.wsWrite(ctx, conn, wsMessage{
		Type: "ready", Session: "local", Cwd: sess.Cwd, User: sess.User, OS: "linux", Shell: sess.ShellName,
	})

	// 协议层 ping 探活（客户端 Pong 由库自动回复）。
	go func() {
		t := time.NewTicker(wsPingInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pctx, pcancel := context.WithTimeout(ctx, wsWriteTimeout)
				perr := conn.Ping(pctx)
				pcancel()
				if perr != nil {
					cancel()
					return
				}
			}
		}
	}()

	// PTY → WS：原始字节流（二进制帧，不做 JSON 转义）
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, rerr := sess.Read(buf)
			if n > 0 {
				wctx, wcancel := context.WithTimeout(ctx, wsWriteTimeout)
				werr := conn.Write(wctx, websocket.MessageBinary, buf[:n])
				wcancel()
				if werr != nil {
					cancel()
					return
				}
			}
			if rerr != nil {
				cancel()
				return
			}
		}
	}()

	// WS → PTY：二进制帧是键盘输入，文本帧是控制消息（resize/ping）
	for {
		typ, data, rerr := conn.Read(ctx)
		if rerr != nil {
			return
		}
		if typ == websocket.MessageBinary {
			if _, werr := sess.Write(data); werr != nil {
				return
			}
			continue
		}
		var msg wsMessage
		if json.Unmarshal(data, &msg) != nil {
			continue
		}
		switch msg.Type {
		case "resize":
			_ = sess.Resize(msg.Cols, msg.Rows)
		case "ping":
			_ = s.wsWrite(ctx, conn, wsMessage{Type: "pong"})
		}
	}
}
