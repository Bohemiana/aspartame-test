// domain_attack_verify.go 提供域攻击页的单项复验。
// ZeroLogon 只做非破坏性握手，不调用密码重置接口。
package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"aspartame/internal/engine/collect"
)

type adVerifyRequest struct {
	Name      string `json:"name"`
	Technique string `json:"technique"`
}

// handleDomainAttackVerify 处理 POST /api/domain/attacks/verify。
func (s *Server) handleDomainAttackVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	var req adVerifyRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return
	}
	card := s.cardByName(w, r, strings.TrimSpace(req.Name))
	if card == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if !s.isWindowsTarget(ctx, card) {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "该验证仅支持 Windows 目标"})
		return
	}
	switch strings.ToLower(strings.TrimSpace(req.Technique)) {
	case "zerologon":
		zl, warns := collect.ZeroLogonProbe(ctx, s.toolRunner(card, 90*time.Second))
		slog.Info("ad-verify: ZeroLogon", "card", card.Name, "status", zl.Status, "dc", zl.DC)
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true, "zeroLogon": zl, "warnings": warns,
		})
	default:
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "不支持的验证类型: " + req.Technique})
	}
}
