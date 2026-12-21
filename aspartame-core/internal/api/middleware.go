package api

import (
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"time"
)

// middleware 组装中间件链（由外到内）：
//
//	recover → 请求日志 → 安全响应头 → [dev CORS] → 令牌/Origin/Host 闸门 → 路由
func (s *Server) middleware(h http.Handler) http.Handler {
	h = s.guard(h)
	if s.opts.Dev {
		h = devCORS(h)
	}
	h = securityHeaders(h)
	h = s.logRequests(h)
	h = recoverPanic(h)
	return h
}

// devCORS 仅在 --dev 下启用：放行 vite dev server（5173）的跨域调试请求。
// 生产形态（桌面/服务）不输出任何 CORS 头（§8.12 第 5 条）。
func devCORS(next http.Handler) http.Handler {
	allow := func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "http://localhost:5173" || origin == "http://127.0.0.1:5173" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Vary", "Origin")
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allow(w, r)
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Asp-Token, X-Requested-With, X-Transfer-Id")
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// recoverPanic 兜住 handler 里的 panic：记日志（含堆栈）并返回 500，避免整个服务被拖垮。
func recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					panic(rec) // 标准库约定：ErrAbortHandler 静默中止，不打日志
				}
				slog.Error("http: 请求处理 panic",
					"method", r.Method, "path", r.URL.Path,
					"panic", fmt.Sprint(rec), "stack", string(debug.Stack()))
				writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// logRequests 记录请求结果（方法/路径/状态/耗时/字节数）。
// 静态资源降级为 debug，避免刷屏；/api/* 与页面请求记 info。
func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)

		// 静态资源与高频轮询端点降级为 debug：否则状态栏/传输面板每十几秒就刷一行。
		level := slog.LevelInfo
		switch {
		case strings.HasPrefix(r.URL.Path, "/assets/"):
			level = slog.LevelDebug
		case r.URL.Path == "/api/health" || r.URL.Path == "/api/transfers":
			level = slog.LevelDebug
		}
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		slog.Log(r.Context(), level, "http: 请求",
			"method", r.Method, "path", r.URL.Path, "status", status,
			"bytes", rec.bytes, "dur", time.Since(start).Round(time.Millisecond).String())
	})
}

// securityHeaders 给所有响应加安全头（master-plan §8.12 第 6 条）。
// 注意：phpinfo iframe 从同源加载，frame-ancestors 用 'self' 而不是 'none'；
// WebSocket 在 Stage 5 接入时复核 connect-src。
func securityHeaders(next http.Handler) http.Handler {
	const csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
		"img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; " +
		"frame-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'self'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", csp)
		next.ServeHTTP(w, r)
	})
}

// statusRecorder 记录状态码与响应字节数；实现 Unwrap 以支持 ResponseController
// （Flush/Hijack/SetReadDeadline 等，后续 SSE / WebSocket 需要）。
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += n
	return n, err
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
