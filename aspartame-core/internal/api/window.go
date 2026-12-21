package api

import (
	"net/http"
	"strings"
)

// WindowController 由桌面壳（Wails）在窗口创建后注入：
// 最小化 / 最大化切换 / 关闭（关闭沿用桌面壳“收进托盘”的既有逻辑）。
type WindowController interface {
	Minimise()
	ToggleMaximise()
	Close()
}

// SetWindowController 注入桌面窗口控制；传 nil 表示退回 Web/服务版（不显示自定义窗口按钮）。
func (s *Server) SetWindowController(c WindowController) {
	s.windowMu.Lock()
	s.windowCtl = c
	s.windowMu.Unlock()
}

func (s *Server) windowController() WindowController {
	s.windowMu.Lock()
	defer s.windowMu.Unlock()
	return s.windowCtl
}

// windowAvailable 表示运行在桌面壳里、可以驱动原生窗口。
func (s *Server) windowAvailable() bool { return s.windowController() != nil }

// handleDesktopWindow 处理 GET/POST /api/desktop/window：
//
//	GET  → {success, available}
//	POST {action: "minimise" | "toggle-maximise" | "close"}
func (s *Server) handleDesktopWindow(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"success":   true,
			"available": s.windowAvailable(),
		})
	case http.MethodPost:
		var req struct {
			Action string `json:"action"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "参数错误: " + err.Error()})
			return
		}
		ctl := s.windowController()
		if ctl == nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "桌面窗口不可用（Web/服务模式）"})
			return
		}
		switch strings.ToLower(strings.TrimSpace(req.Action)) {
		case "minimise", "minimize":
			ctl.Minimise()
		case "toggle-maximise", "toggle-maximize", "maximise", "maximize":
			ctl.ToggleMaximise()
		case "close":
			ctl.Close()
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "未知窗口动作: " + req.Action})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true})
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
	}
}
