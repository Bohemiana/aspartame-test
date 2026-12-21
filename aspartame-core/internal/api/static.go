package api

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// uiAssetRefPattern 匹配 index.html 里引用的 vite 构建产物（/assets/index-xxxx.js 等）。
var uiAssetRefPattern = regexp.MustCompile(`(?:src|href)="(/assets/[^"]+)"`)

// uiHandler 托管前端产物：
//   - 命中真实文件 → 直接返回（/assets/ 加长缓存，其余 no-cache）；
//   - index.html 里的 /assets/ 引用按内容哈希追加 ?v=，固定文件名也能正确失效；
//   - 未命中且像前端路由（无扩展名）→ 回退 index.html；
//   - 未命中但明显是静态资源（/assets/ 或有扩展名）→ 404。
//
// 静态资源缺失时绝不能回退 index.html：浏览器会把 HTML 当成 JS/CSS 解析，
// 页面白屏，而访问日志只留下一个可疑的 200（2026-10-21 踩过）。
//
// UI 不可用时返回 JSON 错误并提示开发/构建方式（而不是 404 空页）。
func (s *Server) uiHandler() http.Handler {
	if s.ui == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeError(w, http.StatusNotFound, "ui_unavailable",
				"UI 资源不可用；开发时请用 vite（cd aspartame-ui && npm run dev），或先运行 scripts/sync-ui.sh")
		})
	}

	// 资源缺失时直接给可读的错误页：否则浏览器会一直停在 index.html 的启动遮罩上，
	// 看起来像“程序卡死/页面进不去”，而真正原因只写在 GUI 看不到的日志里。
	if len(s.uiMissing) > 0 {
		page := brokenUIPage(s.uiMissing)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/assets/") {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(page))
		})
	}

	fileServer := http.FileServerFS(s.ui)
	// 构建产物文件名固定（assets/app.js），内容变化必须换 URL 才能让浏览器失效；
	// 用产物内容哈希作 ?v=，旧缓存即使带 immutable 也不会被复用。
	assetVer := uiAssetVersion(s.ui)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p == "" || p == "." {
			p = "index.html"
		}

		if _, err := fs.Stat(s.ui, p); err != nil {
			if strings.HasPrefix(p, "assets/") || path.Ext(p) != "" {
				http.NotFound(w, r)
				return
			}
			// SPA 回退：前端路由（如 /workspace/xxx）交给 index.html 处理
			r = r.Clone(r.Context())
			r.URL.Path = "/"
			p = "index.html"
		}

		if p == "index.html" && assetVer != "" {
			if data, err := fs.ReadFile(s.ui, "index.html"); err == nil {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Cache-Control", "no-cache")
				_, _ = w.Write(injectAssetVersion(data, assetVer))
				return
			}
		}

		if strings.HasPrefix(p, "assets/") {
			// URL 已带内容哈希，可长缓存
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		compressible := compressiblePath(p)
		if compressible {
			// 有 gzip 与无 gzip 的响应内容不同，缓存/代理必须按 Vary 区分
			w.Header().Add("Vary", "Accept-Encoding")
		}
		if compressible && gzipEligible(r) {
			zw := gzipPool.Get().(*gzip.Writer)
			zw.Reset(w)
			gw := &gzipResponseWriter{ResponseWriter: w, gz: zw}
			fileServer.ServeHTTP(gw, r)
			_ = zw.Close()
			gzipPool.Put(zw)
			return
		}
		fileServer.ServeHTTP(w, r)
	})
}

// gzipPool 复用压缩器：BestSpeed 对 JS/CSS 已经足够，CPU 开销远低于默认级别。
var gzipPool = sync.Pool{
	New: func() any {
		zw, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return zw
	},
}

// compressiblePath 按扩展名判断是否值得压缩（文本类资源；图片字体等已是压缩格式）。
func compressiblePath(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".js", ".mjs", ".css", ".html", ".json", ".map", ".svg", ".txt", ".xml", ".wasm":
		return true
	}
	return false
}

// gzipEligible 判断本次请求能否压缩：只压完整 GET（Range 需要原始字节偏移），
// 且客户端明确接受 gzip。
func gzipEligible(r *http.Request) bool {
	if r.Method != http.MethodGet || r.Header.Get("Range") != "" {
		return false
	}
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		if strings.EqualFold(strings.TrimSpace(strings.SplitN(part, ";", 2)[0]), "gzip") {
			return true
		}
	}
	return false
}

// gzipResponseWriter 延迟到 WriteHeader 决定是否压缩：
// 非 200（304/404 等）或调用方已自行编码时原样透传。
type gzipResponseWriter struct {
	http.ResponseWriter
	gz       *gzip.Writer
	decided  bool
	compress bool
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if !g.decided {
		g.decided = true
		if code == http.StatusOK && g.Header().Get("Content-Encoding") == "" {
			small := false
			if cl := g.Header().Get("Content-Length"); cl != "" {
				if n, err := strconv.ParseInt(cl, 10, 64); err == nil && n < 512 {
					small = true
				}
			}
			if !small {
				g.compress = true
				g.Header().Set("Content-Encoding", "gzip")
				g.Header().Del("Content-Length")
			}
		}
	}
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipResponseWriter) Write(b []byte) (int, error) {
	if !g.decided {
		g.WriteHeader(http.StatusOK)
	}
	if g.compress {
		return g.gz.Write(b)
	}
	return g.ResponseWriter.Write(b)
}

// Unwrap 支持 http.ResponseController 访问底层连接。
func (g *gzipResponseWriter) Unwrap() http.ResponseWriter { return g.ResponseWriter }

// missingUIAssets 返回 index.html 引用但 FS 中缺失的构建产物（形如 /assets/index-xxxx.js）。
//
// 存在的意义：只把前端产物同步了一半（index.html 与 assets/ 不是同一次构建）时，
// 二进制照样能编出来，但页面会白屏；启动日志里要把这件事喊出来。
func missingUIAssets(fsys fs.FS) ([]string, error) {
	idx, err := fs.ReadFile(fsys, "index.html")
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, m := range uiAssetRefPattern.FindAllStringSubmatch(string(idx), -1) {
		name := strings.TrimPrefix(m[1], "/")
		if _, err := fs.Stat(fsys, name); err != nil {
			missing = append(missing, m[1])
		}
	}
	return missing, nil
}

// uiAssetVersion 用构建产物内容算短哈希，作为 index.html 里资源 URL 的版本号。
func uiAssetVersion(fsys fs.FS) string {
	h := sha256.New()
	for _, name := range []string{"assets/app.js", "assets/style.css"} {
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			return ""
		}
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil)[:6])
}

// injectAssetVersion 给 index.html 里的 /assets/ 引用追加 ?v=<ver>。
func injectAssetVersion(src []byte, ver string) []byte {
	return uiAssetRefPattern.ReplaceAllFunc(src, func(m []byte) []byte {
		sub := uiAssetRefPattern.FindSubmatch(m)
		if len(sub) < 2 || bytes.Contains(sub[1], []byte("?")) {
			return m
		}
		return bytes.Replace(m, sub[1], []byte(string(sub[1])+"?v="+ver), 1)
	})
}

// checkUIAssets 在启动时校验前端产物完整性；不阻断启动（排障时仍可用 --ui-dir 覆盖），
// 但返回的缺失列表非空时 uiHandler 会让 UI 请求直接显示错误页。
func checkUIAssets(fsys fs.FS, from string) []string {
	missing, err := missingUIAssets(fsys)
	if err != nil {
		slog.Error("http: 前端 index.html 不可读", "ui", from, "err", err)
		return []string{"index.html"}
	}
	if len(missing) > 0 {
		slog.Error("http: 前端产物不完整，页面会白屏；请运行 aspartame-core/scripts/sync-ui.sh --build 后重新编译",
			"ui", from, "missing", strings.Join(missing, ", "))
	}
	return missing
}

// brokenUIPage 返回“前端产物缺失”的可读错误页（内联样式，不依赖任何外部资源）。
func brokenUIPage(missing []string) string {
	var items strings.Builder
	for _, m := range missing {
		fmt.Fprintf(&items, "<li><code>%s</code></li>", html.EscapeString(m))
	}
	return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Aspartame · 前端产物缺失</title>
<style>
  body{margin:0;min-height:100vh;display:grid;place-items:center;background:#1c1b19;color:#f2efe7;font:14px/1.7 system-ui,sans-serif}
  main{max-width:720px;padding:32px 36px;border:1px solid #3a3833;border-radius:14px;background:#242320}
  h1{margin:0 0 12px;font-size:20px;color:#e08a6a}
  p{margin:10px 0;color:#cfc9bd}
  code,pre{background:#1c1b19;border:1px solid #3a3833;border-radius:6px;padding:2px 5px;color:#f0b18f}
  pre{padding:12px 14px;overflow:auto;white-space:pre-wrap}
  ul{margin:8px 0;padding-left:22px}
  small{color:#837d70}
</style>
</head>
<body>
<main>
  <h1>前端产物不完整，页面无法加载</h1>
  <p>内嵌的 <code>index.html</code> 引用了以下资源，但它们在 <code>webui/dist</code> 中不存在：</p>
  <ul>` + items.String() + `</ul>
  <p>请在前端源码目录重新构建并同步，然后重新编译 Go 程序：</p>
  <pre>bash aspartame-core/scripts/sync-ui.sh --build</pre>
  <p><small>提交代码时请把 <code>aspartame-core/internal/assets/webui/dist</code> 整个目录（index.html + assets/ + icons/）一起提交，否则换电脑 pull 后还会缺资源。</small></p>
</main>
</body>
</html>`
}
