// splash.go 处理启动画面图片：GET 取图（网页内嵌启动动画用）+ POST 导入。
//
// 桌面壳跑在 WebView 里，<input type="file"> 拿不到真实路径（File.path 只有 Electron 有），
// 所以「浏览…」必须先把图片交给本机服务落盘，再把绝对路径写回 settings.splash_image_path。
package api

import (
	"bytes"
	"context"
	"image"
	_ "image/gif" // 注册解码器（启动画面支持 PNG/JPEG/GIF）
	_ "image/jpeg"
	_ "image/png"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// splashImageMaxBytes 启动画面图片大小上限（10 MiB，足够 600×400 乃至高清图）。
const splashImageMaxBytes = 10 << 20

// handleSplashImage 处理 /api/settings/splash-image：
//
//	GET  → 返回当前启动画面图片（内嵌在应用窗口里的启动动画素材）；
//	POST → multipart 上传（file 字段）。
func (s *Server) handleSplashImage(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.serveSplashImage(w, r)
	case http.MethodPost:
		s.handleSplashImageUpload(w, r)
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
	}
}

// serveSplashImage 返回启动图字节：
//   - /icons/… = 前端内置静态图（直接 302）；
//   - 其余按 settings.splash_image_path 读取（绝对路径 / 数据目录相对路径）；
//   - 路径失效时回退数据目录 splash/splash.*（最近一次上传的图）；
//   - 仍然没有则回退内置默认图，避免启动画面只剩文字占位。
func (s *Server) serveSplashImage(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Redirect(w, r, "/icons/manic.jpg", http.StatusFound)
		return
	}
	st, err := s.store.LoadSettings(context.WithoutCancel(r.Context()))
	if err != nil {
		http.Redirect(w, r, "/icons/manic.jpg", http.StatusFound)
		return
	}
	path := strings.TrimSpace(st.SplashImagePath)
	if strings.HasPrefix(strings.ToLower(path), "/icons/") {
		http.Redirect(w, r, path, http.StatusFound)
		return
	}
	if raw := s.readSplashFile(path); raw != nil {
		writeSplashBytes(w, raw)
		return
	}
	if s.opts.DataDir != "" {
		matches, _ := filepath.Glob(filepath.Join(s.opts.DataDir, "splash", "splash.*"))
		if len(matches) > 0 {
			if raw, err := os.ReadFile(matches[0]); err == nil {
				writeSplashBytes(w, raw)
				return
			}
		}
	}
	http.Redirect(w, r, "/icons/manic.jpg", http.StatusFound)
}

// readSplashFile 按「原路径 → 数据目录相对路径」依次读取启动图。
func (s *Server) readSplashFile(path string) []byte {
	if path == "" {
		return nil
	}
	if b, err := os.ReadFile(path); err == nil {
		return b
	}
	if s.opts.DataDir != "" {
		rel := strings.TrimLeft(path, `/\`)
		if rel != "" {
			candidate := filepath.Join(s.opts.DataDir, filepath.FromSlash(rel))
			// 相对路径只允许落在数据目录内（防止配置里混入 ../ 读到任意文件）。
			if r, err := filepath.Rel(s.opts.DataDir, candidate); err == nil &&
				!filepath.IsAbs(r) && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator)) {
				if b, err := os.ReadFile(candidate); err == nil {
					return b
				}
			}
		}
	}
	return nil
}

func writeSplashBytes(w http.ResponseWriter, raw []byte) {
	w.Header().Set("Content-Type", http.DetectContentType(raw))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// handleSplashImageUpload 处理 POST /api/settings/splash-image：
//   - multipart: file（浏览器字节流）；
//   - JSON: {localPath}（自绘文件选择器只传本机路径）。
//
// 校验后保存为 <数据目录>/splash/splash.<ext>，返回绝对路径供设置页回填。
func (s *Server) handleSplashImageUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if s.opts.DataDir == "" {
		writeError(w, http.StatusServiceUnavailable, "no_data_dir", "数据目录未初始化")
		return
	}
	if isJSONRequest(r) {
		s.handleSplashImageUploadLocal(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, splashImageMaxBytes+1<<20)
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "读取上传内容失败: "+err.Error())
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "缺少 file 字段")
		return
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, splashImageMaxBytes+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "读取上传内容失败: "+err.Error())
		return
	}
	s.finishSplashUpload(w, raw)
}

// handleSplashImageUploadLocal 处理 JSON 形态：{localPath}。
func (s *Server) handleSplashImageUploadLocal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		LocalPath string `json:"localPath"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", err.Error())
		return
	}
	raw, _, err := readLocalUpload(req.LocalPath, splashImageMaxBytes)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	s.finishSplashUpload(w, raw)
}

// finishSplashUpload 校验图片并写入 <数据目录>/splash。
func (s *Server) finishSplashUpload(w http.ResponseWriter, raw []byte) {
	if len(raw) > splashImageMaxBytes {
		writeError(w, http.StatusBadRequest, "too_large", "图片不能超过 10 MB")
		return
	}
	ext := splashImageExt(raw)
	if ext == "" {
		writeError(w, http.StatusBadRequest, "bad_image", "仅支持 PNG / JPEG / GIF 图片")
		return
	}

	dir := filepath.Join(s.opts.DataDir, "splash")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", "创建启动图目录失败: "+err.Error())
		return
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs // 桌面壳启动时不保证工作目录，落盘一律给绝对路径
	}
	dst := filepath.Join(dir, "splash"+ext)

	tmp, err := os.CreateTemp(dir, ".splash-*")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", "写入启动图失败: "+err.Error())
		return
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // rename 成功后为 no-op
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		writeError(w, http.StatusInternalServerError, "store_error", "写入启动图失败: "+err.Error())
		return
	}
	if err := tmp.Close(); err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", "写入启动图失败: "+err.Error())
		return
	}
	if err := os.Rename(tmpName, dst); err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", "保存启动图失败: "+err.Error())
		return
	}

	// 扩展名变了（png→jpg）时清掉旧图，避免目录里堆历史文件。
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			name := e.Name()
			if !e.IsDir() && strings.HasPrefix(name, "splash.") && name != filepath.Base(dst) {
				_ = os.Remove(filepath.Join(dir, name))
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "图片已导入", "path": dst})
}

// splashImageExt 按内容而不是文件名判断扩展名（GIF 仍可作启动画面，与 JavaFX Image 一致）。
func splashImageExt(raw []byte) string {
	_, format, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	switch format {
	case "png":
		return ".png"
	case "jpeg":
		return ".jpg"
	case "gif":
		return ".gif"
	default:
		return ""
	}
}
