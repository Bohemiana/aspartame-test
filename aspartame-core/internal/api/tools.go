// tools.go 是"常用工具包"接口：把本机工具登记成清单并持久化，
// 需要时按勾选一键上传到目标端。对等 Java 版没有此功能（Go 版新增）。
//
// 存储：app_kv["tools_catalog_v1"] = JSON；路径指向"运行 Aspartame 的这台机器"
// 上的文件（浏览器选择文件时会先导入到数据目录，因此 Web 版也能用）。
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"aspartame/internal/engine/connection"
	"aspartame/internal/engine/fileops"
	"aspartame/internal/engine/privesc"
	"aspartame/internal/model"
)

const (
	toolsCatalogKey = "tools_catalog_v1"
	maxToolBytes    = 512 << 20 // 单个工具上限 512MB（winPEAS 约 12MB，留足余量）
	toolOSCacheTTL  = 10 * time.Minute
)

type toolEntry struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Path       string `json:"path"`
	RemoteName string `json:"remoteName,omitempty"`
	Group      string `json:"group,omitempty"`
	// OS 限定工具适用目标：linux / windows / 空=通用（工具面板按目标系统过滤显示）。
	OS       string `json:"os,omitempty"`
	Selected bool   `json:"selected"`
}

type toolCatalog struct {
	Tools      []toolEntry `json:"tools"`
	Groups     []string    `json:"groups"`
	DirLinux   string      `json:"dirLinux"`
	DirWindows string      `json:"dirWindows"`
}

type toolView struct {
	toolEntry
	Exists   bool   `json:"exists"`
	Size     int64  `json:"size"`
	SizeText string `json:"sizeText,omitempty"`
	Error    string `json:"error,omitempty"`
}

type targetOSCacheEntry struct {
	Info privesc.TargetInfo
	At   time.Time
}

func defaultToolCatalog() toolCatalog {
	return toolCatalog{
		Tools:      []toolEntry{},
		Groups:     []string{},
		DirLinux:   privesc.DefaultDir(false),
		DirWindows: privesc.DefaultDir(true),
	}
}

func (s *Server) loadToolCatalog(ctx context.Context) (toolCatalog, error) {
	cat := defaultToolCatalog()
	if s.store == nil {
		return cat, nil
	}
	raw, err := s.store.Setting(ctx, toolsCatalogKey)
	if err != nil {
		return cat, err
	}
	if strings.TrimSpace(raw) == "" {
		return cat, nil
	}
	if err := json.Unmarshal([]byte(raw), &cat); err != nil {
		slog.Warn("tools: 工具清单 JSON 损坏，已回退为空清单", "err", err)
		return defaultToolCatalog(), nil
	}
	if cat.Tools == nil {
		cat.Tools = []toolEntry{}
	}
	cat.Groups = normalizeGroups(cat.Groups, cat.Tools)
	if strings.TrimSpace(cat.DirLinux) == "" {
		cat.DirLinux = privesc.DefaultDir(false)
	}
	if strings.TrimSpace(cat.DirWindows) == "" {
		cat.DirWindows = privesc.DefaultDir(true)
	}
	return cat, nil
}

func (s *Server) saveToolCatalog(ctx context.Context, cat toolCatalog) error {
	if s.store == nil {
		return errors.New("数据层未初始化")
	}
	cat.Tools = normalizeTools(cat.Tools)
	cat.Groups = normalizeGroups(cat.Groups, cat.Tools)
	if strings.TrimSpace(cat.DirLinux) == "" {
		cat.DirLinux = privesc.DefaultDir(false)
	}
	if strings.TrimSpace(cat.DirWindows) == "" {
		cat.DirWindows = privesc.DefaultDir(true)
	}
	data, err := json.Marshal(cat)
	if err != nil {
		return err
	}
	return s.store.SetSetting(ctx, toolsCatalogKey, string(data))
}

func normalizeTools(in []toolEntry) []toolEntry {
	out := make([]toolEntry, 0, len(in))
	seen := map[string]bool{}
	for _, t := range in {
		t.ID = strings.TrimSpace(t.ID)
		t.Name = strings.TrimSpace(t.Name)
		t.Path = strings.TrimSpace(t.Path)
		t.RemoteName = sanitizeRemoteName(t.RemoteName)
		t.Group = strings.TrimSpace(t.Group)
		if t.ID == "" || seen[t.ID] {
			t.ID = newJobID("tool")
		}
		if t.Name == "" {
			t.Name = remoteBase(t.Path)
		}
		if seen[t.ID] {
			continue
		}
		seen[t.ID] = true
		out = append(out, t)
	}
	return out
}

// normalizeGroups 去重分组名，并保证每个工具所属分组都出现在清单里。
func normalizeGroups(groups []string, tools []toolEntry) []string {
	out := make([]string, 0, len(groups)+len(tools))
	seen := map[string]bool{}
	add := func(g string) {
		g = strings.TrimSpace(g)
		if g == "" || seen[g] {
			return
		}
		seen[g] = true
		out = append(out, g)
	}
	for _, g := range groups {
		add(g)
	}
	for _, t := range tools {
		add(t.Group)
	}
	return out
}

// handleTools 处理 GET（读取清单）与 POST（整体保存）。
func (s *Server) handleTools(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.toolsMu.Lock()
		cat, err := s.loadToolCatalog(r.Context())
		s.toolsMu.Unlock()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "store_error", err.Error())
			return
		}
		views := make([]toolView, 0, len(cat.Tools))
		for _, t := range cat.Tools {
			v := toolView{toolEntry: t}
			if p := expandHome(t.Path); p != "" {
				if st, statErr := os.Stat(p); statErr == nil {
					if st.Mode().IsRegular() {
						v.Exists = true
						v.Size = st.Size()
						v.SizeText = privesc.FormatSize(st.Size())
					} else {
						v.Error = "不是普通文件"
					}
				} else {
					v.Error = "本机文件不存在"
				}
			} else {
				v.Error = "未设置路径"
			}
			views = append(views, v)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"success":    true,
			"tools":      views,
			"groups":     cat.Groups,
			"dirLinux":   cat.DirLinux,
			"dirWindows": cat.DirWindows,
		})

	case http.MethodPost:
		var cat toolCatalog
		if err := decodeJSON(r, &cat); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		s.toolsMu.Lock()
		err := s.saveToolCatalog(r.Context(), cat)
		s.toolsMu.Unlock()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "store_error", err.Error())
			return
		}
		saved, _ := s.loadToolCatalog(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{
			"success":    true,
			"message":    "工具清单已保存",
			"tools":      saved.Tools,
			"groups":     saved.Groups,
			"dirLinux":   saved.DirLinux,
			"dirWindows": saved.DirWindows,
		})

	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
	}
}

// handleToolImport 处理 POST /api/tools/import（multipart: file）：
// 浏览器无法拿到本地绝对路径时，先把文件存到数据目录，再把该路径登记进清单。
func (s *Server) handleToolImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	if isJSONRequest(r) {
		s.handleToolImportLocal(w, r)
		return
	}
	_, t := s.beginTransfer(r.Context(),
		newTransferSpec(r, fileops.KindUpload, "", "本机工具缓存", r.ContentLength))
	defer t.End(errTransferAbort)
	r.Body = http.MaxBytesReader(w, r.Body, maxToolBytes+16<<20)
	trackRequestBody(r, t)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		t.End(err)
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "读取上传文件失败: " + err.Error()})
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		t.End(err)
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "缺少 file 字段"})
		return
	}
	defer file.Close()

	name := sanitizeRemoteName(header.Filename)
	if name == "" {
		name = "tool.bin"
	}
	dir := filepath.Join(s.toolsDataDir(), "uploads")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "创建工具缓存目录失败: " + err.Error()})
		return
	}
	stored := filepath.Join(dir, newJobID("tool")+"_"+name)
	tmp, err := os.CreateTemp(dir, ".import-*")
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "创建临时文件失败: " + err.Error()})
		return
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	n, copyErr := io.Copy(tmp, io.LimitReader(file, maxToolBytes+1))
	closeErr := tmp.Close()
	if copyErr != nil || closeErr != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "保存文件失败"})
		return
	}
	if n <= 0 {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "文件为空"})
		return
	}
	if n > maxToolBytes {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "文件超过 512MB 上限"})
		return
	}
	if err := os.Rename(tmpName, stored); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "保存文件失败: " + err.Error()})
		return
	}
	// 落盘成功：显式收尾，否则兜底的 defer 会把这次导入记成失败。
	t.End(nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"success":  true,
		"message":  "文件已导入本机工具缓存",
		"path":     stored,
		"name":     name,
		"size":     n,
		"sizeText": privesc.FormatSize(n),
	})
}

type toolUploadRequest struct {
	Name string `json:"name"`
	ID   string `json:"id"`
	Dir  string `json:"dir"`
}

// handleToolImportLocal 处理 /api/tools/import 的 JSON 形态：{localPath}。
// 自绘文件选择器只给出本机路径，服务端直接读取并缓存。
func (s *Server) handleToolImportLocal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		LocalPath string `json:"localPath"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", err.Error())
		return
	}
	data, srcName, err := readLocalUpload(req.LocalPath, maxToolBytes)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	name := sanitizeRemoteName(srcName)
	if name == "" {
		name = "tool.bin"
	}
	dir := filepath.Join(s.toolsDataDir(), "uploads")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "创建工具缓存目录失败: " + err.Error()})
		return
	}
	stored := filepath.Join(dir, newJobID("tool")+"_"+name)
	if err := writeLocalFile(stored, data); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "保存文件失败: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success":  true,
		"message":  "文件已导入本机工具缓存",
		"path":     stored,
		"name":     name,
		"size":     len(data),
		"sizeText": privesc.FormatSize(int64(len(data))),
	})
}

// handleToolUpload 处理 POST /api/tools/upload：把清单里的一个工具上传到目标端。
func (s *Server) handleToolUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	var req toolUploadRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return
	}
	card := s.cardByName(w, r, req.Name)
	if card == nil {
		return
	}
	s.toolsMu.Lock()
	cat, err := s.loadToolCatalog(r.Context())
	s.toolsMu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "读取工具清单失败: " + err.Error()})
		return
	}
	var tool *toolEntry
	for i := range cat.Tools {
		if cat.Tools[i].ID == strings.TrimSpace(req.ID) {
			tool = &cat.Tools[i]
			break
		}
	}
	if tool == nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "工具不存在（可能已被删除）"})
		return
	}
	fullPath := expandHome(tool.Path)
	if fullPath == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "工具未设置本机路径"})
		return
	}
	st, err := os.Stat(fullPath)
	if err != nil || !st.Mode().IsRegular() {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "本机文件不存在或不是普通文件: " + tool.Path})
		return
	}
	if st.Size() <= 0 {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "本机文件为空: " + tool.Path})
		return
	}
	if st.Size() > maxToolBytes {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "工具超过 512MB 上限"})
		return
	}
	data, err := os.ReadFile(fullPath)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "读取本机文件失败: " + err.Error()})
		return
	}

	osCtx, osCancel := context.WithTimeout(r.Context(), 30*time.Second)
	info := s.detectTargetOS(osCtx, card)
	osCancel()
	if info.OS == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "无法确定目标操作系统，请先在卡片上执行“测试连接”"})
		return
	}

	start := time.Now()
	// 工具上传读的是本机文件（不是浏览器传来的），总量在 os.Stat 那步就已知。
	toolCtx, t := s.startTransfer(r, newTransferSpec(r, fileops.KindUpload, card.Name, "", st.Size()))
	defer t.End(errTransferAbort)
	ctx, cancel := context.WithTimeout(toolCtx, 30*time.Minute)
	defer cancel()
	dirs := toolDirCandidates(req.Dir, cat, info.Windows, card)
	remoteName := sanitizeRemoteName(tool.RemoteName)
	if remoteName == "" {
		remoteName = sanitizeRemoteName(remoteBase(tool.Path))
	}
	if remoteName == "" {
		remoteName = "tool.bin"
	}
	slog.Debug("tools: 开始上传", "card", card.Name, "tool", tool.Name,
		"local", fullPath, "bytes", st.Size(), "os", info.OS, "dirs", dirs, "remoteName", remoteName)

	var lastErr error
	for _, dir := range dirs {
		if cerr := ctx.Err(); cerr != nil {
			lastErr = cerr
			t.End(cerr)
			break
		}
		if res := s.engine.Files().Mkdir(ctx, card, dir); !res.Success {
			lastErr = errors.New("创建目标目录失败: " + res.Message)
			continue
		}
		remotePath := privesc.RemoteJoin(dir, remoteName)
		// 每次尝试都会从头再传一遍，所以路径与速率都按这一次尝试重新起算。
		t.EnterTarget(card.Name, remotePath, remoteName, st.Size())
		res := s.engine.Files().Upload(ctx, card, remotePath, data, true, t.ProgressFunc())
		if res.Success {
			t.End(nil)
			elapsed := time.Since(start).Milliseconds()
			slog.Info("tools: 工具上传成功", "card", card.Name, "tool", tool.Name,
				"os", info.OS, "remote", remotePath, "bytes", len(data), "elapsedMs", elapsed)
			// 记录远端路径：刷新后仍显示「已上传」，并支持一键清理/目录跳转。
			s.recordToolUpload(ctx, card.Name, toolUploadRecord{
				ID: tool.ID, Name: tool.Name, RemotePath: remotePath,
				Dir: dir, Size: int64(len(data)),
			})
			writeJSON(w, http.StatusOK, map[string]any{
				"success":    true,
				"message":    "上传成功",
				"id":         tool.ID,
				"name":       tool.Name,
				"remotePath": remotePath,
				"size":       len(data),
				"sizeText":   privesc.FormatSize(int64(len(data))),
				"elapsedMs":  elapsed,
				"dir":        dir,
			})
			return
		}
		slog.Warn("tools: 工具上传尝试失败", "card", card.Name, "tool", tool.Name,
			"dir", dir, "bytes", len(data), "err", res.Message)
		lastErr = errors.New("上传失败: " + res.Message)
		if transportFailure(res.Message) {
			// 目标/代理本身不可达，换目录只会再白传一遍。
			break
		}
	}
	if lastErr == nil {
		lastErr = errors.New("没有可用的目标目录")
	}
	slog.Warn("tools: 工具上传失败", "card", card.Name, "tool", tool.Name,
		"local", fullPath, "bytes", len(data), "os", info.OS, "dirs", dirs, "err", lastErr.Error())
	writeJSON(w, http.StatusOK, map[string]any{
		"success": false,
		"message": lastErr.Error(),
		"id":      tool.ID,
		"name":    tool.Name,
	})
}

// detectTargetOS 识别目标系统并缓存 10 分钟（工具上传/目录选择用）。
// OS 未知时先探活一次并写回卡片；仍未知则不猜、不跑任何 OS 专属命令。
func (s *Server) detectTargetOS(ctx context.Context, card *model.Card) privesc.TargetInfo {
	known := s.ensureCardOS(ctx, card)
	if known == connection.Unknown {
		return privesc.TargetInfo{}
	}
	key := card.Name + "|" + card.URL + "|" + card.OS
	s.osCacheMu.Lock()
	if s.osCache != nil {
		if e, ok := s.osCache[key]; ok && time.Since(e.At) < toolOSCacheTTL {
			s.osCacheMu.Unlock()
			return e.Info
		}
	}
	s.osCacheMu.Unlock()

	info := privesc.Detect(ctx, s.toolRunner(card, 10*time.Second), known)
	s.osCacheMu.Lock()
	if s.osCache == nil {
		s.osCache = map[string]targetOSCacheEntry{}
	}
	s.osCache[key] = targetOSCacheEntry{Info: info, At: time.Now()}
	s.osCacheMu.Unlock()
	return info
}

func toolDirCandidates(explicit string, cat toolCatalog, windows bool, card *model.Card) []string {
	if strings.TrimSpace(explicit) != "" {
		return []string{normalizeRemoteDir(explicit)}
	}
	configured := cat.DirLinux
	if windows {
		configured = cat.DirWindows
	}
	if strings.TrimSpace(configured) == "" {
		configured = privesc.DefaultDir(windows)
	}
	out := []string{normalizeRemoteDir(configured)}
	fallback := normalizeRemoteDir(card.WebshellDir)
	if fallback != "" && !strings.EqualFold(strings.TrimRight(fallback, "/"), strings.TrimRight(out[0], "/")) {
		out = append(out, fallback)
	}
	return out
}

func normalizeRemoteDir(dir string) string {
	dir = strings.TrimSpace(strings.ReplaceAll(dir, `\`, "/"))
	for len(dir) > 1 && strings.HasSuffix(dir, "/") {
		dir = strings.TrimSuffix(dir, "/")
	}
	return dir
}

func (s *Server) toolsDataDir() string {
	if strings.TrimSpace(s.opts.DataDir) != "" {
		return filepath.Join(s.opts.DataDir, "tools")
	}
	return filepath.Join(os.TempDir(), "aspartame-tools")
}

func expandHome(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimLeft(p[1:], `/\`))
		}
	}
	return p
}

func remoteBase(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	return path.Base(p)
}

func sanitizeRemoteName(name string) string {
	name = strings.TrimSpace(strings.ReplaceAll(name, `\`, "/"))
	name = path.Base(name)
	name = strings.TrimSpace(name)
	name = strings.ReplaceAll(name, "\x00", "")
	if name == "" || name == "." || name == ".." || name == "/" {
		return ""
	}
	// 去掉 Windows 非法字符；保留中文/空格。
	replacer := strings.NewReplacer(":", "_", "*", "_", "?", "_", `"`, "_", "<", "_", ">", "_", "|", "_")
	return replacer.Replace(name)
}

// transportFailure 判断失败是否属于链路层问题（换目录重试无意义）。
func transportFailure(msg string) bool {
	m := strings.ToLower(msg)
	for _, needle := range []string{"连接失败", "请求已取消", "请求超时", "代理不可用", "context canceled"} {
		if strings.Contains(m, strings.ToLower(needle)) {
			return true
		}
	}
	return false
}
