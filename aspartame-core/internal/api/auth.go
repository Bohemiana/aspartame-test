package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"

	"aspartame/internal/engine/scope"
)

// 本地服务安全模型（master-plan §8.12）：
//   - 每次启动生成 32 字节一次性令牌，只存内存，不落盘不写日志；
//   - 引导：GET /?t=<token> → Set-Cookie asp_s（HttpOnly + SameSite=Strict） + 302 抹掉 query；
//   - 之后所有请求由浏览器自动带 Cookie；脚本/排障可用 X-Asp-Token 头；
//   - Origin 存在时必须与请求 Host 同源（挡恶意网页）；Host 只接受回环名（挡 DNS rebinding）；
//   - /api/health 放行（只返回版本/运行时长）。

// cookieName 是承载令牌的 Cookie 名。
const cookieName = "asp_s"

// headerName 是脚本/curl 用的令牌头。
const headerName = "X-Asp-Token"

// NewToken 生成 32 字节随机令牌（hex 编码）。
func NewToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("生成令牌失败: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// maskToken 生成日志/终端里展示的掩码（只留前 4 位）。
func maskToken(token string) string {
	if len(token) <= 4 {
		return "****"
	}
	return token[:4] + strings.Repeat("*", 8)
}

// guard 是"令牌 / 登录会话 + Origin/Host"总闸（见本文件头注释）：
//   - 回环令牌模式（桌面/本地 serve）：一次性令牌；?t= 引导 + Cookie/头二选一（§8.12）；
//   - 强制登录模式（serve 绑非回环 / --force-login）：会话 Cookie 校验，静态资源放行以便加载登录页（§8.11）。
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1) Origin / Host 先于鉴权：跨源/伪造 Host 的请求一律 403（挡 T2）。
		if !s.originAllowed(r) {
			slog.Warn("http: 拒绝跨源请求", "origin", r.Header.Get("Origin"), "host", r.Host, "path", r.URL.Path)
			writeError(w, http.StatusForbidden, "forbidden_origin", "跨源请求被拒绝")
			return
		}
		if !s.hostAllowed(r) {
			slog.Warn("http: 拒绝伪造 Host", "host", r.Host, "path", r.URL.Path)
			writeError(w, http.StatusForbidden, "forbidden_host", "Host 不在允许范围内")
			return
		}

		// 2) 健康检查免鉴权（不含敏感信息）。
		if r.URL.Path == "/api/health" {
			next.ServeHTTP(w, r)
			return
		}

		// 2.5) 强制登录模式：走会话闸门（与一次性令牌互斥，见 guardLogin）。
		if s.loginMode {
			s.guardLogin(next, w, r)
			return
		}

		// 3) 同步服务端三端点免本地令牌：远程对端没有我们的令牌，鉴权 = HMAC 请求签名
		// （fail-closed，未配置密钥一律 401；校验在 handleSyncServer 里做）。
		if isSyncServerPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}

		// 4) 一次性令牌引导：?t=<token> → 种 Cookie + 302 抹掉 query。
		if qt := r.URL.Query().Get("t"); qt != "" {
			if !tokenEqual(qt, s.token) {
				writeError(w, http.StatusUnauthorized, "unauthorized", "令牌无效")
				return
			}
			s.setTokenCookie(w)
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				clean := stripTokenQuery(r.URL)
				http.Redirect(w, r, clean, http.StatusFound)
				return
			}
			next.ServeHTTP(w, withTokenScope(r, s.token))
			return
		}

		// 5) Cookie / 请求头二选一。
		cookie, _ := r.Cookie(cookieName)
		ok := tokenEqual(r.Header.Get(headerName), s.token) ||
			(cookie != nil && tokenEqual(cookie.Value, s.token))
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized",
				"缺少或错误的访问令牌（浏览器请用 ?t=… 引导；脚本请带 "+headerName+" 头）")
			return
		}
		next.ServeHTTP(w, withTokenScope(r, s.token))
	})
}

// guardLogin 是强制登录模式下的闸门（§8.11）：
//   - /api/auth/status、/api/auth/login 放行（登录页需要）；
//   - 同步服务端三端点走 HMAC（与令牌模式一致，远程对端没有会话）；
//   - 其余 /api/* 一律要求有效登录会话；
//   - 非 /api 路径（静态 UI）放行，否则浏览器连登录页都加载不出来（控制面在 API）。
func (s *Server) guardLogin(next http.Handler, w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if p == "/api/auth/status" || p == "/api/auth/login" {
		next.ServeHTTP(w, r)
		return
	}
	if isSyncServerPath(p) {
		next.ServeHTTP(w, r)
		return
	}
	if strings.HasPrefix(p, "/api/") && !s.loginSessionValid(r) {
		writeError(w, http.StatusUnauthorized, "login_required", "请先登录（POST /api/auth/login）")
		return
	}
	if c, err := r.Cookie(loginCookieName); err == nil && c.Value != "" {
		r = r.WithContext(scope.With(r.Context(), "u:"+scope.Fingerprint(c.Value)))
	}
	next.ServeHTTP(w, r)
}

// withTokenScope annotates a request with the app token scope (desktop / loopback).
func withTokenScope(r *http.Request, token string) *http.Request {
	return r.WithContext(scope.With(r.Context(), "t:"+scope.Fingerprint(token)))
}

// setTokenCookie 种会话 Cookie：HttpOnly + SameSite=Strict（§8.12 第 3 条）。
func (s *Server) setTokenCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    s.token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

// stripTokenQuery 返回去掉 t 参数的 path?query（其余参数原样保留）。
func stripTokenQuery(u *url.URL) string {
	q := u.Query()
	q.Del("t")
	clean := *u
	clean.RawQuery = q.Encode()
	if clean.RawQuery == "" {
		return clean.Path
	}
	return clean.Path + "?" + clean.RawQuery
}

// originAllowed：Origin 存在时，host:port 必须与请求 Host 完全一致（同源）；
// --dev 额外放行 vite(5173)（唯一的有意例外，仅开发模式）。
func (s *Server) originAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true // 同源导航/同源简单请求可能不带 Origin
	}
	ou, err := url.Parse(origin)
	if err != nil || ou.Host == "" {
		return false
	}
	if strings.EqualFold(ou.Host, r.Host) {
		return true
	}
	if s.opts.Dev {
		if ou.Host == "localhost:5173" || ou.Host == "127.0.0.1:5173" {
			return true
		}
	}
	return false
}

// hostAllowed：只绑回环时，Host 必须是回环名（挡 DNS rebinding，§8.12 第 4 条）；
// serve 绑非回环地址（如 0.0.0.0:9876，局域网访问）时不再限制 Host，但会由 Origin 同源校验兜底。
func (s *Server) hostAllowed(r *http.Request) bool {
	if !s.loopbackOnly {
		return true
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	switch host {
	case "127.0.0.1", "localhost", "::1", "0.0.0.0":
		// 0.0.0.0 只可能来自手写 Host（浏览器不会），放着不影响安全
		return true
	}
	return false
}

// isLoopbackAddr 判断监听地址是否只绑回环（"127.0.0.1:0" / "localhost:9876" / "[::1]:9876"）。
// 空 host（":9876"）表示绑所有网卡 → 非回环。
func isLoopbackAddr(addr string) bool {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	switch host {
	case "127.0.0.1", "localhost", "::1":
		return true
	}
	return false
}

// tokenEqual 常量时间比较，避免时序侧信道。
func tokenEqual(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
