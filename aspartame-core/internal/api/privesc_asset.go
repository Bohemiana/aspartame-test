package api

import (
	"aspartame/internal/engine/fileops"
	"aspartame/internal/engine/privesc"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// handlePrivescUploadAsset 处理 POST /api/privesc/upload：
//   - multipart: file（浏览器字节流）；
//   - JSON: {localPath}（自绘文件选择器只传本机路径）；
//
// 用户把提前下载好的 linpeas/winPEAS 从本机导入服务端工具目录，之后运行时直接上传。
func (s *Server) handlePrivescUploadAsset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	if isJSONRequest(r) {
		s.handlePrivescUploadLocal(w, r)
		return
	}
	const maxAsset = 128 << 20
	// 手工导入 PEASS 资产：浏览器 → 本机缓存那一程也要看得见（winPEAS 十几 MB）。
	_, assetSink := s.beginTransfer(r.Context(),
		newTransferSpec(r, fileops.KindUpload, "", "本机 PEASS 缓存", r.ContentLength))
	defer assetSink.End(errTransferAbort)
	r.Body = http.MaxBytesReader(w, r.Body, maxAsset+16<<20)
	trackRequestBody(r, assetSink)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		assetSink.End(err)
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "读取文件失败: " + err.Error()})
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		assetSink.End(err)
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "缺少 file 字段"})
		return
	}
	defer file.Close()
	name := sanitizeRemoteName(header.Filename)
	name, ok := canonicalPrivescAsset(name)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{
			"success": false,
			"message": "文件名必须是 linpeas.sh / winPEAS.bat / winPEASx64.exe / winPEASx86.exe / winPEASany.exe / winPEASarm64.exe",
		})
		return
	}
	dir := privesc.AssetDir(s.opts.DataDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "创建 PEASS 目录失败: " + err.Error()})
		return
	}
	stored := filepath.Join(dir, name)
	tmp, err := os.CreateTemp(dir, ".peass-*")
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "创建临时文件失败: " + err.Error()})
		return
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	n, copyErr := io.Copy(tmp, io.LimitReader(file, maxAsset+1))
	closeErr := tmp.Close()
	if copyErr != nil || closeErr != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "保存文件失败"})
		return
	}
	if n <= 0 {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "文件为空"})
		return
	}
	if n > maxAsset {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "文件超过 128MB 上限"})
		return
	}
	// 导入即归一化：避免用户从 Windows 拿到的 CRLF 脚本以后每次运行都要靠运行期补救。
	if strings.HasSuffix(strings.ToLower(name), ".sh") {
		raw, readErr := os.ReadFile(tmpName)
		if readErr != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "读取临时文件失败: " + readErr.Error()})
			return
		}
		norm := privesc.NormalizeShellScript(raw)
		if len(norm) != len(raw) {
			if writeErr := os.WriteFile(tmpName, norm, 0o600); writeErr != nil {
				writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "保存文件失败: " + writeErr.Error()})
				return
			}
			n = int64(len(norm))
		}
	}
	if err := os.Rename(tmpName, stored); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "保存文件失败: " + err.Error()})
		return
	}
	// 落盘成功：显式收尾，否则兜底的 defer 会把这次导入记成失败。
	assetSink.End(nil)
	// 手动导入的文件视为本地优先文件：去掉旧的下载元数据，避免下次又走自动更新。
	_ = os.Remove(stored + ".meta.json")
	writeJSON(w, http.StatusOK, map[string]any{
		"success":  true,
		"message":  "本地提权脚本已导入",
		"name":     name,
		"path":     stored,
		"size":     n,
		"sizeText": privesc.FormatSize(n),
		"assetDir": dir,
	})
}

// handlePrivescUploadLocal 处理 /api/privesc/upload 的 JSON 形态：{localPath}。
func (s *Server) handlePrivescUploadLocal(w http.ResponseWriter, r *http.Request) {
	const maxAsset = 128 << 20
	var req struct {
		LocalPath string `json:"localPath"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", err.Error())
		return
	}
	data, srcName, err := readLocalUpload(req.LocalPath, maxAsset)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	name, ok := canonicalPrivescAsset(sanitizeRemoteName(srcName))
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{
			"success": false,
			"message": "文件名必须是 linpeas.sh / winPEAS.bat / winPEASx64.exe / winPEASx86.exe / winPEASany.exe / winPEASarm64.exe",
		})
		return
	}
	dir := privesc.AssetDir(s.opts.DataDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "创建 PEASS 目录失败: " + err.Error()})
		return
	}
	stored := filepath.Join(dir, name)
	if strings.HasSuffix(strings.ToLower(name), ".sh") {
		data = privesc.NormalizeShellScript(data)
	}
	if err := writeLocalFile(stored, data); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "保存文件失败: " + err.Error()})
		return
	}
	// 手动导入的文件视为本地优先文件：去掉旧的下载元数据，避免下次又走自动更新。
	_ = os.Remove(stored + ".meta.json")
	writeJSON(w, http.StatusOK, map[string]any{
		"success":  true,
		"message":  "本地提权脚本已导入",
		"name":     name,
		"path":     stored,
		"size":     len(data),
		"sizeText": privesc.FormatSize(int64(len(data))),
		"assetDir": dir,
	})
}

func canonicalPrivescAsset(name string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "linpeas.sh":
		return "linpeas.sh", true
	case "winpeas.bat":
		return "winPEAS.bat", true
	case "winpeasx64.exe":
		return "winPEASx64.exe", true
	case "winpeasx86.exe":
		return "winPEASx86.exe", true
	case "winpeasany.exe":
		return "winPEASany.exe", true
	case "winpeasarm64.exe":
		return "winPEASarm64.exe", true
	default:
		return "", false
	}
}
