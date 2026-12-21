// note.go 是右上角全局 Markdown 笔记接口（单篇，存 app_kv）。
//
// 与 /api/settings 分开：笔记可能较大且保存频繁，单独限制体积、单独返回更新时间，
// 避免每次自动保存都把整套设置读写一遍。
package api

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	noteKey      = "global_note_v1"
	noteMaxBytes = 1 << 20 // 1MB Markdown 足够记目标清单/凭据/思路
)

type noteDoc struct {
	Markdown  string `json:"markdown"`
	UpdatedAt string `json:"updatedAt,omitempty"`
}

// handleNote 处理 GET（读取）/ POST（整体保存） /api/note。
func (s *Server) handleNote(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	switch r.Method {
	case http.MethodGet:
		raw, err := s.store.Setting(r.Context(), noteKey)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "store_error", err.Error())
			return
		}
		var doc noteDoc
		if strings.TrimSpace(raw) != "" {
			_ = json.Unmarshal([]byte(raw), &doc)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true, "markdown": doc.Markdown, "updatedAt": doc.UpdatedAt,
		})

	case http.MethodPost:
		var req struct {
			Markdown string `json:"markdown"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, noteMaxBytes+1)).Decode(&req); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "读取请求失败或笔记超过 1MB"})
			return
		}
		if len(req.Markdown) > noteMaxBytes {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "笔记超过 1MB 上限"})
			return
		}
		doc := noteDoc{Markdown: req.Markdown, UpdatedAt: time.Now().Format(time.RFC3339)}
		data, err := json.Marshal(doc)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "编码笔记失败"})
			return
		}
		if err := s.store.SetSetting(r.Context(), noteKey, string(data)); err != nil {
			writeError(w, http.StatusInternalServerError, "store_error", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "updatedAt": doc.UpdatedAt})

	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
	}
}
