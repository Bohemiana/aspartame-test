// tools_uploads.go 记录「常用工具」成功上传到目标端的远端路径。
//
// 用途：
//   - 刷新页面 / 重启后仍能显示「已上传」；
//   - 常用工具页可以一键清理某个目标上通过工具箱上传过的文件；
//   - 上传目录 / 文件管理跳转需要知道真实落盘目录。
//
// 存储：app_kv["tools_uploads_v1"] = {"uploads": {"<card name>": [record...]}}。
package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

const toolsUploadsKey = "tools_uploads_v1"

type toolUploadRecord struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	RemotePath string `json:"remotePath"`
	Dir        string `json:"dir"`
	Size       int64  `json:"size,omitempty"`
	UploadedAt string `json:"uploadedAt,omitempty"`
}

type toolUploadBook struct {
	Uploads map[string][]toolUploadRecord `json:"uploads"`
}

func (s *Server) loadToolUploads(ctx context.Context) map[string][]toolUploadRecord {
	out := map[string][]toolUploadRecord{}
	if s.store == nil {
		return out
	}
	raw, err := s.store.Setting(ctx, toolsUploadsKey)
	if err != nil || strings.TrimSpace(raw) == "" {
		return out
	}
	var book toolUploadBook
	if err := json.Unmarshal([]byte(raw), &book); err != nil {
		slog.Warn("tools: 上传记录 JSON 损坏，已回退为空", "err", err)
		return out
	}
	if book.Uploads != nil {
		out = book.Uploads
	}
	return out
}

func (s *Server) saveToolUploads(ctx context.Context, uploads map[string][]toolUploadRecord) error {
	if s.store == nil {
		return nil
	}
	data, err := json.Marshal(toolUploadBook{Uploads: uploads})
	if err != nil {
		return err
	}
	return s.store.SetSetting(ctx, toolsUploadsKey, string(data))
}

// recordToolUpload 记录一次成功上传（同一远端路径只保留最新一条）。
func (s *Server) recordToolUpload(ctx context.Context, cardName string, rec toolUploadRecord) {
	if s.store == nil || strings.TrimSpace(cardName) == "" || strings.TrimSpace(rec.RemotePath) == "" {
		return
	}
	s.toolsMu.Lock()
	defer s.toolsMu.Unlock()
	uploads := s.loadToolUploads(ctx)
	list := uploads[cardName]
	next := make([]toolUploadRecord, 0, len(list)+1)
	for _, old := range list {
		if !strings.EqualFold(old.RemotePath, rec.RemotePath) {
			next = append(next, old)
		}
	}
	rec.UploadedAt = time.Now().Format(time.RFC3339)
	next = append(next, rec)
	if len(next) > 500 {
		next = next[len(next)-500:]
	}
	uploads[cardName] = next
	if err := s.saveToolUploads(ctx, uploads); err != nil {
		slog.Warn("tools: 保存上传记录失败", "card", cardName, "err", err)
	}
}

// handleToolUploads 处理 GET /api/tools/uploads?name=卡片名：
// 返回该目标上通过工具箱上传过的文件（用于恢复「已上传」状态和清理）。
func (s *Server) handleToolUploads(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	// 只读上传记录，不需要目标端引擎；卡片存在性仍由 cardByName 校验。
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "缺少 name 参数"})
		return
	}
	card := s.cardByName(w, r, name)
	if card == nil {
		return
	}
	s.toolsMu.Lock()
	uploads := s.loadToolUploads(r.Context())
	s.toolsMu.Unlock()
	list := uploads[card.Name]
	if list == nil {
		list = []toolUploadRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "uploads": list})
}

type toolCleanupRequest struct {
	Name string `json:"name"`
}

// handleToolCleanup 处理 POST /api/tools/cleanup：
// 删除该目标上所有通过工具箱上传的文件；删除成功（或文件已不存在）的记录会被移除。
func (s *Server) handleToolCleanup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	var req toolCleanupRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return
	}
	card := s.cardByName(w, r, req.Name)
	if card == nil {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	s.toolsMu.Lock()
	uploads := s.loadToolUploads(ctx)
	list := uploads[card.Name]
	s.toolsMu.Unlock()

	deleted := 0
	failed := 0
	remaining := make([]toolUploadRecord, 0, len(list))
	failures := []string{}
	for _, rec := range list {
		remote := strings.TrimSpace(rec.RemotePath)
		if remote == "" {
			continue
		}
		res := s.engine.Files().Delete(ctx, card, remote, false)
		if res.Success {
			deleted++
			slog.Info("tools: 清理上传文件成功", "card", card.Name, "remote", remote)
			continue
		}
		failed++
		remaining = append(remaining, rec)
		failures = append(failures, remote+": "+res.Message)
	}

	s.toolsMu.Lock()
	uploads = s.loadToolUploads(ctx)
	if len(remaining) == 0 {
		delete(uploads, card.Name)
	} else {
		uploads[card.Name] = remaining
	}
	saveErr := s.saveToolUploads(ctx, uploads)
	s.toolsMu.Unlock()

	message := "已清理全部上传文件"
	if failed > 0 {
		message = "部分文件清理失败"
	} else if deleted == 0 {
		message = "没有需要清理的上传文件"
	}
	if saveErr != nil {
		message += "（上传记录保存失败: " + saveErr.Error() + "）"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success":  failed == 0 && saveErr == nil,
		"message":  message,
		"deleted":  deleted,
		"failed":   failed,
		"failures": failures,
		"uploads":  remaining,
	})
}
