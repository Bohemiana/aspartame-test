// bindshell.go 是 Bind Shell 框架接口：只做计划校验与只读会话列表。
//
// 安全边界：所有路由都不会对目标端发起请求、不会上传文件、不会监听端口；
// 执行入口（/start、/stop）固定返回“执行端未启用”。
package api

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"aspartame/internal/engine/bindshell"
)

// handleBindShell 处理 GET（会话列表）/ POST（生成计划） /api/bindshell。
func (s *Server) handleBindShell(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"success":  true,
			"enabled":  bindshell.Enabled,
			"sessions": s.bindShell.List(),
			"message":  "框架预留：执行端未启用，当前版本不会启动监听或上传文件",
		})

	case http.MethodPost:
		plan, ok := decodeBindShellPlan(w, r)
		if !ok {
			return
		}
		if !s.bindShellCardExists(r, plan.Card) {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "卡片不存在: " + plan.Card})
			return
		}
		planned, err := s.bindShell.Plan(plan)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"enabled": bindshell.Enabled,
			"planned": planned,
			"message": "已生成计划（Dry-run，不会执行）",
		})

	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
	}
}

// handleBindShellStart 处理 POST /api/bindshell/start：固定返回未启用。
func (s *Server) handleBindShellStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	plan, ok := decodeBindShellPlan(w, r)
	if !ok {
		return
	}
	session, err := s.bindShell.Start(r.Context(), plan)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"success": false, "enabled": bindshell.Enabled, "message": err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "enabled": false, "session": session})
}

// handleBindShellStop 处理 POST /api/bindshell/stop：固定返回未启用。
func (s *Server) handleBindShellStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return
	}
	err := s.bindShell.Stop(r.Context(), strings.TrimSpace(req.ID))
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"success": false, "enabled": bindshell.Enabled, "message": err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "enabled": false})
}

func decodeBindShellPlan(w http.ResponseWriter, r *http.Request) (bindshell.Plan, bool) {
	var plan bindshell.Plan
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&plan); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return bindshell.Plan{}, false
	}
	return plan, true
}

func (s *Server) bindShellCardExists(r *http.Request, name string) bool {
	if strings.TrimSpace(name) == "" {
		return false
	}
	_, err := s.store.GetCardByName(r.Context(), name)
	return err == nil
}
