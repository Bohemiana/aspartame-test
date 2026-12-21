package api

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"aspartame/internal/engine/fileops"
	"aspartame/internal/model"
	"aspartame/internal/store"
)

// 本文件是 Stage 4 的"文件管理"接口（对等 Java web 的 AspartameController 文件段 + FileOpsController /api/fs/*）。
//
// 路径沿用 web 契约；列表/树的 JSON 形状按新 UI（aspartame-ui/src/lib/types.ts）收敛：
//   - 列表：{path, entries:[{name,dir,size,mtime,perms,owner,group}], total}
//   - 其余操作：{success,message}（Java 风格，D7）
//
// 所有接口都需要 ?name= 卡片名；错误一律 200 + {success:false,message}（与 Java 一致），
// 仅参数缺失/方法不符用 4xx。

// ---- 通用 ----

func (s *Server) filesReady(w http.ResponseWriter) bool {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return false
	}
	if s.engine == nil {
		writeError(w, http.StatusServiceUnavailable, "no_engine", "引擎未初始化")
		return false
	}
	return true
}

// cardByName 取卡片；错误时已写出响应（Java 风格 {"success":false,...}），返回 nil 表示停止。
func (s *Server) cardByName(w http.ResponseWriter, r *http.Request, name string) *model.Card {
	if strings.TrimSpace(name) == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "缺少 name 参数"})
		return nil
	}
	card, err := s.store.GetCardByName(r.Context(), name)
	if err != nil {
		msg := err.Error()
		if errors.Is(err, store.ErrNotFound) {
			msg = "Aspartame不存在"
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": msg})
		return nil
	}
	// 旧版执行器池会把壳文件路径缓存成工作目录；自动缓存需要归一化，
	// 避免文件列表/上传/收集各自再处理。用户明确指定的目录不做后缀推断。
	if !card.WebshellDirManual {
		card.WebshellDir = fileops.StripShellFilename(card.WebshellDir)
	}
	return card
}

func writeOpResult(w http.ResponseWriter, res fileops.OpResult) {
	writeJSON(w, http.StatusOK, map[string]any{"success": res.Success, "message": res.Message})
}

// ---- 列表 / 树 / 工作目录 ----

// handleFiles 处理 GET /api/files?name&path（目录列表）。
func (s *Server) handleFiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if !s.filesReady(w) {
		return
	}
	q := r.URL.Query()
	card := s.cardByNameOS(w, r, q.Get("name"))
	if card == nil {
		return
	}
	path := q.Get("path")
	if strings.TrimSpace(path) == "" {
		path = "/"
	}
	path = fileops.StripShellFilename(path)
	entries, err := s.engine.Files().List(r.Context(), card, path)
	if err != nil {
		slog.Warn("http: 文件列表失败", "name", card.Name, "type", card.Type, "os", card.OS,
			"webshellDir", card.WebshellDir, "path", path, "err", err)
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	if entries == nil {
		entries = []fileops.Entry{}
	}
	slog.Debug("http: 文件列表成功", "name", card.Name, "type", card.Type, "os", card.OS,
		"path", path, "entries", len(entries))
	writeJSON(w, http.StatusOK, map[string]any{
		"path":    path,
		"entries": entries,
		"total":   len(entries),
	})
}

// handleTree 处理 GET /api/tree?name&path&depth（目录树，只含目录）。
func (s *Server) handleTree(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if !s.filesReady(w) {
		return
	}
	q := r.URL.Query()
	card := s.cardByNameOS(w, r, q.Get("name"))
	if card == nil {
		return
	}
	path := q.Get("path")
	if strings.TrimSpace(path) == "" {
		path = "/"
	}
	path = fileops.StripShellFilename(path)
	depth, _ := strconv.Atoi(q.Get("depth"))
	nodes, err := s.engine.Files().Tree(r.Context(), card, path, depth)
	if err != nil && path == "/" {
		// "/" 不可读时（PHP open_basedir、受限的 .NET/Java 运行时等）回退到
		// 卡片缓存的 webshell 目录。目录树是导航入口，不该因为根不可读就空白；
		// 并通过 resolvedPath 告诉前端实际使用的根。
		fallback := fileops.StripShellFilename(strings.TrimSpace(card.WebshellDir))
		if fallback == "" {
			if ws, werr := s.engine.Files().Workspace(r.Context(), card); werr == nil {
				fallback = fileops.StripShellFilename(strings.TrimSpace(ws))
			}
		}
		if fallback != "" && fallback != "/" {
			if alt, aerr := s.engine.Files().Tree(r.Context(), card, fallback, depth); aerr == nil {
				nodes, err, path = alt, nil, fallback
			}
		}
	}
	if err != nil {
		slog.Warn("http: 目录树读取失败", "name", card.Name, "type", card.Type, "os", card.OS,
			"webshellDir", card.WebshellDir, "path", path, "depth", depth, "err", err)
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	if nodes == nil {
		nodes = []fileops.TreeNode{}
	}
	slog.Debug("http: 目录树读取成功", "name", card.Name, "type", card.Type, "path", path,
		"depth", depth, "nodes", len(nodes))
	writeJSON(w, http.StatusOK, map[string]any{
		"success":      true,
		"tree":         nodes,
		"resolvedPath": path,
	})
}

// handleWorkspace 处理 GET /api/shell/workspace?name（工作目录探测）。
func (s *Server) handleWorkspace(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if !s.filesReady(w) {
		return
	}
	card := s.cardByNameOS(w, r, r.URL.Query().Get("name"))
	if card == nil {
		return
	}
	start := time.Now()
	dir, err := s.engine.Files().Workspace(r.Context(), card)
	if err != nil {
		slog.Warn("http: webshell 目录探测失败", "name", card.Name, "type", card.Type, "os", card.OS,
			"webshellDir", card.WebshellDir, "elapsed", time.Since(start).Round(time.Millisecond), "err", err)
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	slog.Info("http: webshell 目录探测成功", "name", card.Name, "type", card.Type, "os", card.OS,
		"dir", dir, "elapsed", time.Since(start).Round(time.Millisecond))
	// 对齐 Java ShellCwdResolver：探测成功即写回卡片，后续上传/进入文件管理直接用。
	if s.store != nil {
		if err := s.store.UpdateCardWebshellDir(r.Context(), card.Name, dir); err != nil {
			slog.Warn("http: 写回 webshell 目录失败", "name", card.Name, "dir", dir, "err", err)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "workspace": dir})
}

// handleDiskInfo 处理 GET /api/fs/disk?name（磁盘容量）。
func (s *Server) handleDiskInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if !s.filesReady(w) {
		return
	}
	card := s.cardByNameOS(w, r, r.URL.Query().Get("name"))
	if card == nil {
		return
	}
	disks, raw, err := s.engine.Files().DiskInfoOf(r.Context(), card)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error(), "raw": raw})
		return
	}
	if disks == nil {
		disks = []fileops.DiskInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "disks": disks, "raw": raw})
}

// ---- 增删改 ----

// handleFolder 处理 POST /api/folder {name, path}（新建目录，path 为完整目标路径）。
func (s *Server) handleFolder(w http.ResponseWriter, r *http.Request) {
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
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	writeOpResult(w, s.engine.Files().Mkdir(r.Context(), card, req.Path))
}

// handleFileDelete 处理 DELETE /api/file?name&path&isDirectory。
func (s *Server) handleFileDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		methodNotAllowed(w, http.MethodDelete)
		return
	}
	if !s.filesReady(w) {
		return
	}
	q := r.URL.Query()
	card := s.cardByNameOS(w, r, q.Get("name"))
	if card == nil {
		return
	}
	isDir, _ := strconv.ParseBool(q.Get("isDirectory"))
	if !isDir && q.Get("isDirectory") == "" {
		isDir = false
	}
	writeOpResult(w, s.engine.Files().Delete(r.Context(), card, q.Get("path"), isDir))
}

// handleFileRename 处理 POST /api/file/rename {name, oldPath, newPath}（完整目标路径）。
func (s *Server) handleFileRename(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.filesReady(w) {
		return
	}
	var req struct {
		Name    string `json:"name"`
		OldPath string `json:"oldPath"`
		NewPath string `json:"newPath"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	writeOpResult(w, s.engine.Files().MovePath(r.Context(), card, req.OldPath, req.NewPath))
}

// ---- 读 / 写 / 下载 / 上传 ----

// handleFileContent 处理 GET /api/file/content?name&path（读文本，自动探测编码）。
func (s *Server) handleFileContent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if !s.filesReady(w) {
		return
	}
	q := r.URL.Query()
	card := s.cardByNameOS(w, r, q.Get("name"))
	if card == nil {
		return
	}
	remotePath := q.Get("path")
	text, size, enc, err := s.engine.Files().ReadText(r.Context(), card, remotePath)
	if err != nil {
		slog.Warn("http: 读取文件失败", "name", card.Name, "type", card.Type, "os", card.OS,
			"webshellDir", card.WebshellDir, "path", remotePath, "err", err)
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	slog.Debug("http: 读取文件成功", "name", card.Name, "type", card.Type, "path", remotePath,
		"bytes", size, "encoding", enc)
	writeJSON(w, http.StatusOK, map[string]any{
		"success":  true,
		"content":  text,
		"encoding": enc,
		"size":     size,
	})
}

// handleFileSave 处理 POST /api/file/save {name, path, content}（UTF-8 文本写回）。
func (s *Server) handleFileSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.filesReady(w) {
		return
	}
	var req struct {
		Name    string `json:"name"`
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	// 保存也是一次上传（编辑器里几百 KB 的文本走 MAGIC 要十几帧），
	// 单请求路径没有中间进度，但至少让界面看得见、能取消。
	ctx, t := s.startTransfer(r, newTransferSpec(r, fileops.KindUpload, card.Name, req.Path, int64(len(req.Content))))
	defer t.End(errTransferAbort)
	res := s.engine.Files().WriteAll(ctx, card, req.Path, []byte(req.Content), true)
	fileops.EndWith(t, res)
	writeOpResult(w, res)
}

// handleFileBytes 处理 GET /api/file-bytes?name&path&max（HEX 查看，默认 1MB，base64 返回）。
func (s *Server) handleFileBytes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if !s.filesReady(w) {
		return
	}
	q := r.URL.Query()
	card := s.cardByNameOS(w, r, q.Get("name"))
	if card == nil {
		return
	}
	maxBytes := 1024 * 1024
	if v, err := strconv.Atoi(q.Get("max")); err == nil && v > 0 && v <= 8<<20 {
		maxBytes = v
	}
	remotePath := q.Get("path")
	// 优先同包回传大小（PHP/JSP/CS 源码路径 1 包搞定）；无大小通道时 size=-1，
	// 再补一次 FileSize（与旧行为一致，2 包）。
	data, size, err := s.engine.Files().ReadHeadWithSize(r.Context(), card, remotePath, maxBytes)
	if err != nil {
		slog.Warn("http: 读取文件预览失败", "name", card.Name, "type", card.Type, "os", card.OS,
			"webshellDir", card.WebshellDir, "path", remotePath, "max", maxBytes, "err", err)
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "读取失败: " + err.Error()})
		return
	}
	if size < 0 {
		size, err = s.engine.Files().FileSize(r.Context(), card, remotePath)
		if err != nil {
			slog.Warn("http: 读取文件大小失败", "name", card.Name, "type", card.Type, "os", card.OS,
				"webshellDir", card.WebshellDir, "path", remotePath, "err", err)
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success":   true,
		"size":      size,
		"truncated": size > int64(len(data)),
		"bytes":     base64.StdEncoding.EncodeToString(data),
	})
}

// handleUpload 处理 POST /api/upload：
//   - multipart: name, path(目录), file（浏览器拖拽上传的字节流）；
//   - JSON: {name, path, localPath}（自绘文件选择器只传本机路径，由服务端读盘）。
func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.filesReady(w) {
		return
	}
	if isJSONRequest(r) {
		s.handleUploadLocal(w, r)
		return
	}
	// 卡片/路径要解析完表单才知道，但浏览器上传那一程从第一个字节就该计数，
	// 所以先登记、包住请求体，解析完再补全目标信息。
	ctx, t := s.startTransfer(r, newTransferSpec(r, fileops.KindUpload, "", "", r.ContentLength))
	defer t.End(errTransferAbort)
	trackRequestBody(r, t)

	// 目标文件最大 512MB（本地工具；再大请用终端分片）
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		t.End(err)
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "解析上传失败: " + err.Error()})
		return
	}
	name := r.FormValue("name")
	dir := r.FormValue("path")
	if dir == "" {
		dir = "."
	}
	card := s.cardByNameOS(w, r, name)
	if card == nil {
		t.End(errors.New("卡片不存在"))
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		t.End(err)
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "缺少文件字段: " + err.Error()})
		return
	}
	defer file.Close()
	data, err := readAllLimited(file, 512<<20)
	if err != nil {
		t.End(err)
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "读取文件失败: " + err.Error()})
		return
	}
	remotePath := joinRemotePath(dir, header.Filename)
	t.EnterTarget(card.Name, remotePath, header.Filename, int64(len(data)))
	res := s.engine.Files().Upload(ctx, card, remotePath, data, true, t.ProgressFunc())
	fileops.EndWith(t, res)
	writeJSON(w, http.StatusOK, map[string]any{
		"success": res.Success,
		"message": res.Message,
		"size":    len(data),
	})
}

// ---- /api/fs/*（对等 FileOpsController） ----

// handleFSRename 处理 POST /api/fs/rename {name, path, newName}。
func (s *Server) handleFSRename(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.filesReady(w) {
		return
	}
	var req struct {
		Name    string `json:"name"`
		Path    string `json:"path"`
		NewName string `json:"newName"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	newName := strings.TrimSpace(req.NewName)
	if newName == "" || strings.ContainsAny(newName, "/\\") {
		writeOpResult(w, fileops.Fail("重命名失败", "新名称不合法"))
		return
	}
	dst := joinRemotePath(parentRemotePath(req.Path), newName)
	writeOpResult(w, s.engine.Files().MovePath(r.Context(), card, req.Path, dst))
}

// handleFSCopy 处理 POST /api/fs/copy {name, src, destDir[, dest]}。
// dest 为可选完整目标路径：同目录粘贴自动改名 `<name>_copy.ext` 时由 UI 显式指定（GL1/FM1）。
func (s *Server) handleFSCopy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.filesReady(w) {
		return
	}
	var req struct {
		Name    string `json:"name"`
		Src     string `json:"src"`
		DestDir string `json:"destDir"`
		Dest    string `json:"dest"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	dst := strings.TrimSpace(req.Dest)
	if dst == "" {
		dst = joinRemotePath(req.DestDir, baseRemoteName(req.Src))
	}
	// 防御：源=目标（同目录同名复制会先把源文件截断）直接拒绝
	if normRemotePath(dst) == normRemotePath(req.Src) {
		writeOpResult(w, fileops.Fail("复制失败: 源路径与目标路径相同", ""))
		return
	}
	writeOpResult(w, s.engine.Files().CopyPath(r.Context(), card, req.Src, dst))
}

// handleFSBatchDelete 处理 POST /api/fs/batch-delete {name, items:[{path,isDirectory}]}。
// 多选删除一次请求到本机、一次发包到目标端（目标端脚本循环删除），替代 UI 逐个 DELETE。
func (s *Server) handleFSBatchDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.filesReady(w) {
		return
	}
	var req struct {
		Name  string               `json:"name"`
		Items []fileops.DeleteItem `json:"items"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	if len(req.Items) > 1000 {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "一次最多删除 1000 项"})
		return
	}
	results := s.engine.Files().DeleteBatch(r.Context(), card, req.Items)
	out := make([]map[string]any, len(results))
	allOK := true
	for i, res := range results {
		path := ""
		if i < len(req.Items) {
			path = req.Items[i].Path
		}
		if !res.Success {
			allOK = false
		}
		out[i] = map[string]any{"path": path, "success": res.Success, "message": res.Message}
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": allOK, "results": out})
}

// handleFSMove 处理 POST /api/fs/move {name, src, destDir}。
func (s *Server) handleFSMove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.filesReady(w) {
		return
	}
	var req struct {
		Name    string `json:"name"`
		Src     string `json:"src"`
		DestDir string `json:"destDir"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	dst := joinRemotePath(req.DestDir, baseRemoteName(req.Src))
	writeOpResult(w, s.engine.Files().MovePath(r.Context(), card, req.Src, dst))
}

// handleFSChmod 处理 POST /api/fs/chmod {name, path, mode}。
func (s *Server) handleFSChmod(w http.ResponseWriter, r *http.Request) {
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
		Mode string `json:"mode"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	writeOpResult(w, s.engine.Files().Chmod(r.Context(), card, req.Path, req.Mode))
}

// handleFSCompress 处理 POST /api/fs/compress {name, path, zipName}。
func (s *Server) handleFSCompress(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.filesReady(w) {
		return
	}
	var req struct {
		Name    string `json:"name"`
		Path    string `json:"path"`
		ZipName string `json:"zipName"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	zipPath := ""
	if strings.TrimSpace(req.ZipName) != "" {
		zipPath = joinRemotePath(parentRemotePath(req.Path), strings.TrimSpace(req.ZipName))
	}
	out, res := s.engine.Files().Compress(r.Context(), card, req.Path, zipPath)
	body := map[string]any{"success": res.Success, "message": res.Message}
	if out != "" {
		body["extraInfo"] = out
	}
	writeJSON(w, http.StatusOK, body)
}

// handleFSStat 处理 GET /api/fs/stat?name&path。
func (s *Server) handleFSStat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if !s.filesReady(w) {
		return
	}
	q := r.URL.Query()
	card := s.cardByNameOS(w, r, q.Get("name"))
	if card == nil {
		return
	}
	// hash 默认 true，保持旧客户端兼容；文件管理 UI 先传 hash=0 拿基础属性，
	// 大文件哈希改为用户显式点击后再算，避免打开属性弹窗就读整个文件。
	wantHash := true
	switch strings.ToLower(strings.TrimSpace(q.Get("hash"))) {
	case "0", "false", "no":
		wantHash = false
	}
	st, err := s.engine.Files().Stat(r.Context(), card, q.Get("path"), wantHash)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"raw":     st.Raw,
		"fields":  st.Fields,
		"hashed":  wantHash,
		// 对等 web 契约的扁平字段（部分老前端直接取这些）
		"size":        st.Fields["SIZE"],
		"mtime":       st.Fields["MTIME"],
		"permissions": firstNonEmpty(st.Fields["MODE"], st.Fields["ATTRIBUTES"]),
		"owner":       st.Fields["OWNER"],
		"group":       st.Fields["GROUP"],
		"name":        st.Fields["NAME"],
		"path":        q.Get("path"),
	})
}

// handleFSSearch 处理 POST /api/fs/search {name, path, keyword}。
func (s *Server) handleFSSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.filesReady(w) {
		return
	}
	var req struct {
		Name    string `json:"name"`
		Path    string `json:"path"`
		Keyword string `json:"keyword"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	hits, err := s.engine.Files().Search(r.Context(), card, req.Path, req.Keyword)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	if hits == nil {
		hits = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"hits":    hits,
		"message": fmt.Sprintf("匹配 %d 个文件", len(hits)),
	})
}

// ---- helpers ----

func readAllLimited(rd io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(rd, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("文件超过上限 %d 字节", limit)
	}
	return data, nil
}

func joinRemotePath(dir, name string) string {
	dir = strings.TrimSpace(dir)
	if dir == "" || dir == "." {
		return name
	}
	dir = strings.ReplaceAll(dir, "\\", "/")
	if strings.HasSuffix(dir, "/") {
		return dir + name
	}
	return dir + "/" + name
}

// normRemotePath 归一化远端路径（反斜杠→斜杠、压缩重复斜杠、去尾部斜杠），仅用于路径比较。
func normRemotePath(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	return p
}

func parentRemotePath(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimSuffix(p, "/")
	}
	idx := strings.LastIndex(p, "/")
	if idx < 0 {
		return "."
	}
	if idx == 0 {
		return "/"
	}
	// "C:/foo" 的父目录是 "C:/"，不是 "C:"（Windows 上后者表示盘符当前目录）。
	if idx == 2 && len(p) >= 3 && p[1] == ':' {
		return p[:3]
	}
	return p[:idx]
}

func baseRemoteName(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	idx := strings.LastIndex(p, "/")
	if idx < 0 {
		return p
	}
	return p[idx+1:]
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
