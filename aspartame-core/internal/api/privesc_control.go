package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"
)

// handlePrivescCancel 处理 POST /api/privesc/cancel：手动停止远端脚本并保留部分结果。
func (s *Server) handlePrivescCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return
	}
	job := s.privescJobGet(strings.TrimSpace(req.ID))
	if job == nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "任务不存在或服务已重启"})
		return
	}

	job.mu.Lock()
	stage := job.Stage
	job.mu.Unlock()
	if stage != privescStageRunning {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "任务尚未开始运行，无法停止"})
		return
	}

	s.stopPrivescJob(job, "已手动停止，显示已经生成的部分结果")

	job.mu.Lock()
	snap := job.snapshot()
	job.mu.Unlock()
	writeJSON(w, http.StatusOK, snap)
}

// handlePrivescCleanup 处理 POST /api/privesc/cleanup：删除目标端脚本/结果文件。
func (s *Server) handlePrivescCleanup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return
	}
	job := s.privescJobGet(strings.TrimSpace(req.ID))
	if job == nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "任务已不存在"})
		return
	}
	job.mu.Lock()
	stage := job.Stage
	cardName := job.Card
	paths := []string{job.Remote, job.Runner, job.Output, job.Done}
	job.mu.Unlock()
	if stage == privescStageRunning || stage == privescStageStarting ||
		stage == privescStageUploading || stage == privescStageDownload || stage == privescStageDetecting {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "任务仍在执行，请等结束后再清理"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	card, err := s.engine.Card(ctx, cardName)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "读取卡片失败: " + err.Error()})
		return
	}
	var failed []string
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		res := s.engine.Files().Delete(ctx, card, p, false)
		if !res.Success {
			failed = append(failed, filepath.Base(p))
		}
	}
	s.privescJobDelete(job.ID)
	msg := "远端文件已清理"
	if len(failed) > 0 {
		msg += "（部分失败：" + strings.Join(failed, ", ") + "）"
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": msg})
}
