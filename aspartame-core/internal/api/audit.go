package api

import (
	"context"
	"net/http"
	"runtime"
	"strings"
	"time"

	"aspartame/internal/store"
)

// auditStatusResponse 是 GET /api/audit 的响应。
// 该接口只读；审计表本身用 SQLite 触发器禁止 UPDATE/DELETE。
type auditStatusResponse struct {
	Linux       bool               `json:"linux"`
	LoginMode   bool               `json:"loginMode"`
	CurrentIP   string             `json:"currentIp"`
	ServerTime  string             `json:"serverTime"`
	Logins      []store.AuditEvent `json:"logins"`
	Syncs       []store.AuditEvent `json:"syncs"`
	Immutable   bool               `json:"immutable"`
	Description string             `json:"description"`
}

// recordAudit 追加审计记录（best-effort：失败只记日志，不阻塞登录/同步主流程）。
func (s *Server) recordAudit(kind, ip, userAgent, detail string) {
	if s == nil || s.store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = s.store.AddAudit(ctx, store.AuditEvent{
		Time:      time.Now().Format("2006-01-02 15:04:05"),
		Kind:      kind,
		IP:        ip,
		UserAgent: userAgent,
		Detail:    detail,
	})
}

// handleAudit 处理 GET /api/audit：返回登录与平台同步审计记录（只读）。
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	logins, err := s.store.ListAudit(ctx, "login", 120)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "audit_error", err.Error())
		return
	}
	syncs, err := s.store.ListAudit(ctx, "sync", 120)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "audit_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, auditStatusResponse{
		Linux:       runtime.GOOS == "linux",
		LoginMode:   s.loginMode,
		CurrentIP:   auditClientIP(r),
		ServerTime:  time.Now().Format("2006-01-02 15:04:05"),
		Logins:      logins,
		Syncs:       syncs,
		Immutable:   true,
		Description: "登录与平台同步记录只追加，不支持修改或删除",
	})
}

// auditClientIP 优先取反代后的 X-Forwarded-For 首个地址，便于服务版显示真实来源。
func auditClientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		if i := strings.IndexByte(xff, ','); i >= 0 {
			xff = xff[:i]
		}
		if xff = strings.TrimSpace(xff); xff != "" {
			return xff
		}
	}
	return clientIP(r)
}
