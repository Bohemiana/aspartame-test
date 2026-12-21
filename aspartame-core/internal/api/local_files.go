// local_files.go 本机文件能力：导出落盘、目标文件转存、本地目录浏览、上传按路径读取。
//
// 存在原因：浏览器/WebView 的下载面板、另存为对话框、文件选择框都属于浏览器 chrome，
// 页面代码无法隐藏。应用统一改为「前端只传内容/路径，本机 Go 服务读写磁盘」，
// 反馈只走应用内 toast，不再触发任何浏览器原生弹层。
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"aspartame/internal/engine/fileops"
)

// localSaveTextMaxBytes 导出内容上限：数据库快照 / 提权输出都在这个量级以内。
const localSaveTextMaxBytes = 64 << 20

// localListMaxEntries 单目录返回上限，避免超大目录拖垮界面。
const localListMaxEntries = 3000

type localRoot struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Kind string `json:"kind"`
}

type localEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Dir     bool   `json:"dir"`
	Size    int64  `json:"size,omitempty"`
	ModTime int64  `json:"modTime,omitempty"`
}

// isJSONRequest 判断请求体是否为 JSON（分接口兼容旧的 multipart 表单）。
func isJSONRequest(r *http.Request) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), "application/json")
}

// localDownloadsDir 本机导出目录：<数据目录>/downloads。
func (s *Server) localDownloadsDir() (string, error) {
	if s.opts.DataDir == "" {
		return "", errors.New("数据目录未初始化")
	}
	dir := filepath.Join(s.opts.DataDir, "downloads")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("创建导出目录失败: %w", err)
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	return dir, nil
}

// sanitizeLocalFileName 只保留文件名本体，去掉路径分隔符与 Windows 非法字符。
func sanitizeLocalFileName(name string) string {
	name = strings.TrimSpace(strings.ReplaceAll(name, "\\", "/"))
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	name = strings.Map(func(r rune) rune {
		switch {
		case r < 0x20, r == '<', r == '>', r == ':', r == '"', r == '|', r == '?', r == '*':
			return -1
		}
		return r
	}, name)
	name = strings.Trim(name, ". ")
	if name == "" || name == "." || name == ".." {
		return ""
	}
	// Windows 保留设备名（CON、NUL 等）不能作为文件名。
	base := strings.ToUpper(strings.TrimSuffix(name, filepath.Ext(name)))
	switch base {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		name = "_" + name
	}
	return name
}

// uniqueLocalPath 不覆盖已有文件：重名时追加 " (n)"。
func uniqueLocalPath(dir, name string) string {
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	dst := filepath.Join(dir, name)
	for i := 1; i < 1000; i++ {
		if _, err := os.Stat(dst); errors.Is(err, os.ErrNotExist) {
			return dst
		}
		dst = filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, i, ext))
	}
	return filepath.Join(dir, fmt.Sprintf("%s-%d%s", stem, os.Getpid(), ext))
}

// readLocalUpload 读取 localPath 指定的本机文件（上传接口用）。
func readLocalUpload(localPath string, maxBytes int64) ([]byte, string, error) {
	p := strings.TrimSpace(localPath)
	if p == "" {
		return nil, "", errors.New("缺少本地文件路径")
	}
	st, err := os.Stat(p)
	if err != nil {
		return nil, "", fmt.Errorf("读取本地文件失败: %w", err)
	}
	if st.IsDir() {
		return nil, "", errors.New("所选路径是目录，不是文件")
	}
	if !st.Mode().IsRegular() {
		return nil, "", errors.New("所选路径不是普通文件")
	}
	if st.Size() <= 0 {
		return nil, "", errors.New("文件为空")
	}
	if st.Size() > maxBytes {
		return nil, "", fmt.Errorf("文件超过 %dMB 上限", maxBytes>>20)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, "", fmt.Errorf("读取本地文件失败: %w", err)
	}
	return raw, filepath.Base(p), nil
}

// writeLocalFile 临时文件 + rename 原子落盘。
func writeLocalFile(dst string, raw []byte) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".local-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, dst)
}

// handleLocalReveal 处理 POST /api/local/reveal {path}：打开所在目录并尽量选中文件。
func (s *Server) handleLocalReveal(w http.ResponseWriter, r *http.Request) {
	s.withSavedFile(w, r, revealLocalWithOS)
}

// withSavedFile 解析并校验导出目录内的路径，再交给系统动作执行（目前只有“打开所在目录”）。
func (s *Server) withSavedFile(w http.ResponseWriter, r *http.Request, action func(string) error) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", err.Error())
		return
	}
	target, err := s.savedLocalPath(req.Path)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	if err := action(target); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "无法打开: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true})
}

// startAndReap 启动后异步回收，避免长跑的服务进程累积僵尸进程。
func startAndReap(cmd *exec.Cmd) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// localArtifactDirs 本服务管理的本机产物目录（可安全地“打开所在目录”）。
func (s *Server) localArtifactDirs() []string {
	if s.opts.DataDir == "" {
		return nil
	}
	base := s.opts.DataDir
	return []string{
		filepath.Join(base, "downloads"),        // 导出落盘
		filepath.Join(base, "updates"),          // 自动更新包
		filepath.Join(base, "tools", "uploads"), // 工具包导入缓存
		filepath.Join(base, "tools", "peass"),   // PEASS 资产
		filepath.Join(base, "tools", "potato"),  // Potato 工具缓存
	}
}

// savedLocalPath 只允许操作本机产物目录内的真实文件（防越权读取任意本机路径）。
func (s *Server) savedLocalPath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", errors.New("缺少文件路径")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", errors.New("路径不合法")
	}
	for _, dir := range s.localArtifactDirs() {
		dAbs, err := filepath.Abs(dir)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(dAbs, abs)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			continue
		}
		if _, err := os.Stat(abs); err != nil {
			return "", errors.New("文件不存在（可能已被移动或删除）")
		}
		return abs, nil
	}
	return "", errors.New("只能操作本机导出与工具缓存目录内的文件")
}

// handleLocalRoots 处理 GET /api/local/fs/roots：文件选择器的常用入口。
func (s *Server) handleLocalRoots(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	var roots []localRoot
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		roots = append(roots, localRoot{Name: filepath.Base(home), Path: home, Kind: "home"})
		for _, sub := range []struct{ name, kind string }{
			{"Downloads", "downloads"},
			{"Desktop", "desktop"},
			{"Documents", "documents"},
		} {
			p := filepath.Join(home, sub.name)
			if st, err := os.Stat(p); err == nil && st.IsDir() {
				roots = append(roots, localRoot{Name: sub.name, Path: p, Kind: sub.kind})
			}
		}
	}
	if s.opts.DataDir != "" {
		roots = append(roots, localRoot{Name: "data", Path: s.opts.DataDir, Kind: "data"})
	}
	if runtime.GOOS == "windows" {
		for c := 'A'; c <= 'Z'; c++ {
			p := string(c) + ":\\"
			if st, err := os.Stat(p); err == nil && st.IsDir() {
				roots = append(roots, localRoot{Name: string(c) + ":", Path: p, Kind: "drive"})
			}
		}
	} else {
		roots = append(roots, localRoot{Name: "/", Path: "/", Kind: "root"})
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "roots": roots})
}

// handleLocalList 处理 GET /api/local/fs/list?path=…：列出本机目录（供自绘文件选择器）。
func (s *Server) handleLocalList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	dir := strings.TrimSpace(r.URL.Query().Get("path"))
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "无法定位用户主目录"})
			return
		}
		dir = home
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "路径不合法: " + err.Error()})
		return
	}
	st, err := os.Stat(abs)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "读取目录失败: " + err.Error()})
		return
	}
	if !st.IsDir() {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "路径不是目录"})
		return
	}
	items, err := os.ReadDir(abs)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "读取目录失败: " + err.Error()})
		return
	}
	entries := make([]localEntry, 0, len(items))
	for _, e := range items {
		if len(entries) >= localListMaxEntries {
			break
		}
		ent := localEntry{Name: e.Name(), Path: filepath.Join(abs, e.Name()), Dir: e.IsDir()}
		// 符号链接按目标类型展示；坏链接直接跳过。
		if e.Type()&os.ModeSymlink != 0 {
			target, err := os.Stat(ent.Path)
			if err != nil {
				continue
			}
			ent.Dir = target.IsDir()
			ent.Size = target.Size()
			ent.ModTime = target.ModTime().UnixMilli()
		} else if info, err := e.Info(); err == nil {
			ent.Size = info.Size()
			ent.ModTime = info.ModTime().UnixMilli()
		}
		entries = append(entries, ent)
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].Dir != entries[j].Dir {
			return entries[i].Dir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	parent := filepath.Dir(abs)
	if parent == abs {
		parent = ""
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"path":    abs,
		"parent":  parent,
		"entries": entries,
	})
}

// handleLocalSaveText 处理 POST /api/local/file/save：把前端生成的文本直接落盘。
func (s *Server) handleLocalSaveText(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	var req struct {
		Name    string `json:"name"`
		Content string `json:"content"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, localSaveTextMaxBytes+1<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON: "+err.Error())
		return
	}
	if len(req.Content) > localSaveTextMaxBytes {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "内容超过 64MB 上限"})
		return
	}
	name := sanitizeLocalFileName(req.Name)
	if name == "" {
		name = "export.txt"
	}
	dir, err := s.localDownloadsDir()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	dst := uniqueLocalPath(dir, name)
	if err := writeLocalFile(dst, []byte(req.Content)); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "保存文件失败: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "path": dst, "size": len(req.Content)})
}

// handleDownloadSave 处理 POST /api/download/save：从目标拉取文件并转存到本机导出目录。
func (s *Server) handleDownloadSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.filesReady(w) {
		return
	}
	var req struct {
		Name string `json:"name"`
		Path string `json:"path"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", err.Error())
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	size, err := s.engine.Files().FileSize(r.Context(), card, req.Path)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "下载失败: " + err.Error()})
		return
	}
	name := sanitizeLocalFileName(req.Path)
	if name == "" {
		name = "download.bin"
	}
	dir, err := s.localDownloadsDir()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	dst := uniqueLocalPath(dir, name)

	ctx, t := s.startTransfer(r, newTransferSpec(r, fileops.KindDownload, card.Name, req.Path, size))
	defer t.End(errTransferAbort)

	f, err := os.Create(dst)
	if err != nil {
		t.End(err)
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "创建本地文件失败: " + err.Error()})
		return
	}
	written, dlErr := s.engine.Files().Download(ctx, card, req.Path, f, t.ProgressFunc())
	if closeErr := f.Close(); dlErr == nil {
		dlErr = closeErr
	}
	if dlErr != nil {
		_ = os.Remove(dst) // 半截文件不留在导出目录
		t.End(dlErr)
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "下载失败: " + dlErr.Error()})
		return
	}
	t.End(nil)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "path": dst, "size": written})
}

// handleUploadLocal 处理 POST /api/upload 的 JSON 形态：按本机路径读取文件后上传到目标。
func (s *Server) handleUploadLocal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string `json:"name"`
		Path      string `json:"path"`
		LocalPath string `json:"localPath"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", err.Error())
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	data, filename, err := readLocalUpload(req.LocalPath, 512<<20)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	dir := strings.TrimSpace(req.Path)
	if dir == "" {
		dir = "."
	}
	remotePath := joinRemotePath(dir, filename)
	ctx, t := s.startTransfer(r, newTransferSpec(r, fileops.KindUpload, card.Name, remotePath, int64(len(data))))
	defer t.End(errTransferAbort)
	t.EnterTarget(card.Name, remotePath, filename, int64(len(data)))
	res := s.engine.Files().Upload(ctx, card, remotePath, data, true, t.ProgressFunc())
	fileops.EndWith(t, res)
	writeJSON(w, http.StatusOK, map[string]any{
		"success": res.Success,
		"message": res.Message,
		"size":    len(data),
	})
}
