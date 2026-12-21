// memshell.go 是内存马（Filter 型）右键注入/卸载/记录接口。
// 注入器复用 JSP 隧道（ECDH/MAGIC）执行，属于 P1：Tomcat 8/8.5/9（javax）。
package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"aspartame/internal/engine"
	"aspartame/internal/engine/memshell"
	"aspartame/internal/engine/shell"
	"aspartame/internal/model"
	"aspartame/internal/store"
)

type memshellRequest struct {
	Name       string `json:"name"`       // 卡片名
	URLPattern string `json:"urlPattern"` // 可选：Filter 监听路径
	FilterName string `json:"filterName"` // uninstall 用
}

func (s *Server) memshellExec(card *model.Card) memshell.ExecFunc {
	return func(ctx context.Context, source string, timeout time.Duration) *shell.Response {
		return s.engine.Exec(ctx, card, "", engine.ExecOptions{RawPayload: source, Timeout: timeout})
	}
}

// handleMemshellInject 处理 POST /api/memshell/inject {name, urlPattern}。
func (s *Server) handleMemshellInject(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	var req memshellRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "参数错误: " + err.Error()})
		return
	}
	card := s.cardByName(w, r, req.Name)
	if card == nil {
		return
	}
	res, err := memshell.Inject(r.Context(), card, memshell.Params{URLPattern: req.URLPattern}, s.memshellExec(card))
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	if s.store != nil {
		_ = s.store.SaveMemshellRecord(context.WithoutCancel(r.Context()), memshellRecordOf(card.Name, res))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success":    true,
		"message":    "内存马注入成功（Filter）：" + res.FilterName,
		"filterName": res.FilterName,
		"urlPattern": res.URLPattern,
		"protocol":   res.Protocol,
		"className":  res.ClassName,
		"output":     res.Output,
	})
}

// handleMemshellUninstall 处理 POST /api/memshell/uninstall {name, filterName}。
func (s *Server) handleMemshellUninstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	var req memshellRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "参数错误: " + err.Error()})
		return
	}
	card := s.cardByName(w, r, req.Name)
	if card == nil {
		return
	}
	out, err := memshell.Uninstall(r.Context(), card, req.FilterName, s.memshellExec(card))
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error(), "output": out})
		return
	}
	if s.store != nil {
		_ = s.store.DeleteMemshellRecord(context.WithoutCancel(r.Context()), card.Name, strings.TrimSpace(req.FilterName))
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "内存马已卸载", "output": out})
}

// handleMemshellRecords 处理 GET /api/memshell/records?name=卡片名。
func (s *Server) handleMemshellRecords(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	card := strings.TrimSpace(r.URL.Query().Get("name"))
	records, err := s.store.ListMemshellRecords(r.Context(), card)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	if records == nil {
		records = []store.MemshellRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "records": records})
}

func memshellRecordOf(card string, res *memshell.Result) store.MemshellRecord {
	return store.MemshellRecord{
		Card:       card,
		FilterName: res.FilterName,
		URLPattern: res.URLPattern,
		Protocol:   res.Protocol,
		ClassName:  res.ClassName,
	}
}
