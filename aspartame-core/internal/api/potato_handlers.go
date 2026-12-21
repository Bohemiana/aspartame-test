package api

import (
	"aspartame/internal/engine/fileops"
	"aspartame/internal/engine/potato"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// handlePotatoProbe 处理 POST /api/potato/probe：只做环境识别与工具推荐。
func (s *Server) handlePotatoProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	var req potatoProbeRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return
	}
	card := s.cardByName(w, r, req.Name)
	if card == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	env := potato.Detect(ctx, s.toolRunner(card, 15*time.Second), s.ensureCardOS(ctx, card))
	webRoot := fileops.StripShellFilename(strings.TrimSpace(card.WebshellDir))
	// 缓存值可能是旧错误探针（如应用根），复探一次以已验证的 Workspace 为准
	// 并纠正落库；探失败回落缓存值。
	if env.Windows {
		if ws, err := s.engine.Files().Workspace(ctx, card); err == nil && strings.TrimSpace(ws) != "" {
			if v := fileops.StripShellFilename(strings.TrimSpace(ws)); v != "" {
				webRoot = v
				if v != strings.TrimSpace(card.WebshellDir) && s.store != nil {
					_ = s.store.UpdateCardWebshellDir(ctx, card.Name, webRoot)
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, potatoProbeResponse{
		Success: true,
		Env:     env,
		Tools:   potato.Views(s.opts.DataDir, env, potato.Tools()),
		WebRoot: webRoot,
	})
}

// handlePotatoUpload 处理 POST /api/potato/upload：
//   - multipart: file [+ tool]（浏览器字节流）；
//   - JSON: {tool, localPath}（自绘文件选择器只传本机路径）；
//
// 把用户自己的 exe 放进本机缓存，覆盖内置版本。
func (s *Server) handlePotatoUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	if isJSONRequest(r) {
		s.handlePotatoUploadLocal(w, r)
		return
	}
	// 本机导入也是"浏览器 → 服务端"一程：带客户端 transferId 才能显示上传条。
	_, sink := s.beginTransfer(r.Context(),
		newTransferSpec(r, fileops.KindUpload, "", "本机Potato 工具缓存", r.ContentLength))
	defer sink.End(errTransferAbort)
	r.Body = http.MaxBytesReader(w, r.Body, potatoMaxAssetSize+8<<20)
	trackRequestBody(r, sink)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "读取文件失败: " + err.Error()})
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "缺少 file 字段"})
		return
	}
	defer file.Close()

	rawName := sanitizeRemoteName(header.Filename)
	var tool potato.Tool
	if id := strings.TrimSpace(r.FormValue("tool")); id != "" {
		t, ok := potato.Get(id)
		if !ok {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "未知工具: " + id})
			return
		}
		tool = t
	} else {
		t, ok := potato.ToolForExe(rawName)
		if !ok {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "无法从文件名识别工具，请指定 tool 参数"})
			return
		}
		tool = t
	}
	name := tool.Exes[0]
	for _, exe := range tool.Exes {
		if strings.EqualFold(exe, rawName) {
			name = exe
			break
		}
	}
	data, err := io.ReadAll(io.LimitReader(file, potatoMaxAssetSize+1))
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "读取文件失败: " + err.Error()})
		return
	}
	if len(data) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "文件为空"})
		return
	}
	if len(data) > potatoMaxAssetSize {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "文件超过 32MB 上限"})
		return
	}
	asset, err := potato.SaveTool(s.opts.DataDir, name, data)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	sink.End(nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true, "message": "工具已导入",
		"tool": tool.ID, "name": asset.Name, "path": asset.Path, "size": asset.Size, "sha256": asset.SHA256,
	})
}

// handlePotatoUploadLocal 处理 /api/potato/upload 的 JSON 形态：{tool, localPath}。
func (s *Server) handlePotatoUploadLocal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Tool      string `json:"tool"`
		LocalPath string `json:"localPath"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", err.Error())
		return
	}
	data, srcName, err := readLocalUpload(req.LocalPath, potatoMaxAssetSize)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	rawName := sanitizeRemoteName(srcName)
	var tool potato.Tool
	if id := strings.TrimSpace(req.Tool); id != "" {
		t, ok := potato.Get(id)
		if !ok {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "未知工具: " + id})
			return
		}
		tool = t
	} else {
		t, ok := potato.ToolForExe(rawName)
		if !ok {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "无法从文件名识别工具，请指定 tool 参数"})
			return
		}
		tool = t
	}
	name := tool.Exes[0]
	for _, exe := range tool.Exes {
		if strings.EqualFold(exe, rawName) {
			name = exe
			break
		}
	}
	asset, err := potato.SaveTool(s.opts.DataDir, name, data)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true, "message": "工具已导入",
		"tool": tool.ID, "name": asset.Name, "path": asset.Path, "size": asset.Size, "sha256": asset.SHA256,
	})
}

// handlePotatoStart 处理 POST /api/potato/start：后台执行一次完整提权流程。
func (s *Server) handlePotatoStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	var req potatoRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "缺少 name 参数"})
		return
	}
	if _, ok := potato.Get(req.Tool); !ok {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "未知工具: " + req.Tool})
		return
	}
	if len(req.Dir) > 4096 || len(req.ShellDir) > 4096 {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "远端目录过长"})
		return
	}
	if req.ListenPort < 0 || req.ListenPort > 65535 {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "监听端口不合法"})
		return
	}
	if req.ShellURL != "" {
		u, err := url.Parse(strings.TrimSpace(req.ShellURL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "新壳 URL 不合法"})
			return
		}
	}
	if _, err := s.store.GetCardByName(r.Context(), req.Name); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "卡片不存在: " + req.Name})
		return
	}

	job := &potatoJob{
		ID:         newJobID("po"),
		Card:       strings.TrimSpace(req.Name),
		Tool:       req.Tool,
		Stage:      potatoStageQueued,
		Message:    "任务已创建，准备检测目标环境…",
		TransferID: transferID(r),
		StartedAt:  time.Now(),
	}
	s.potatoJobAdd(job)
	go s.runPotatoJob(job, req)

	job.mu.Lock()
	snap := job.snapshot()
	job.mu.Unlock()
	writeJSON(w, http.StatusOK, snap)
}

// handlePotatoStatus 处理 GET /api/potato/status?id=…
func (s *Server) handlePotatoStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if !s.toolReady(w) {
		return
	}
	job := s.potatoJobGet(strings.TrimSpace(r.URL.Query().Get("id")))
	if job == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"success": false, "message": "任务不存在或服务已重启"})
		return
	}
	writeJSON(w, http.StatusOK, job.snapshotAndLog())
}
