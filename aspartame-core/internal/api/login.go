package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"aspartame/internal/auth"
)

// 服务版强制登录（master-plan §8.11 / §8.12 第 7 条）：
//   - serve 绑非回环地址（或显式 --force-login）→ guard 走"会话 Cookie"而非一次性令牌；
//   - 首次启动若无密码：用 ASPARTAME_PASSWORD，或生成随机密码打印到终端一次，哈希存 app_kv；
//   - 登录成功种 HttpOnly + SameSite=Lax 会话 Cookie（内存表，重启/过期即失效）；
//   - 登录失败按来源 IP 限速（默认 5 次/分钟）；改密码吊销其余会话。

const (
	// loginCookieName 是登录会话 Cookie 名（与一次性令牌 asp_s 区分）。
	loginCookieName = "asp_login"

	// app_kv 键：密码哈希与"会话有效期（小时）"。
	keyLoginPasswordHash = "serve_password_hash"
	keySessionTTLHours   = "serve_session_ttl_hours"

	defaultSessionHours = 12
	minTTLHours         = 1
	maxTTLHours         = 720 // 30 天
	minPasswordLen      = 8
	maxPasswordLen      = 128
)

// initLogin 装配登录模式：会话表、限速器、密码（首次生成/环境变量/重置）。
func (s *Server) initLogin(ctx context.Context) error {
	ttl := s.opts.SessionTTL
	if ttl <= 0 {
		ttl = time.Duration(s.storedTTLHours(ctx)) * time.Hour
	}
	s.sessions = auth.NewSessions(ttl)
	s.loginLimiter = auth.NewLimiter(s.opts.LoginMaxFails, s.opts.LoginWindow)

	if s.opts.ResetPassword {
		if err := s.store.SetSetting(ctx, keyLoginPasswordHash, ""); err != nil {
			return fmt.Errorf("api: 重置登录密码失败: %w", err)
		}
		slog.Info("auth: 已按 --reset-password 清除旧密码，将重新初始化")
	}

	hash, err := s.store.Setting(ctx, keyLoginPasswordHash)
	if err != nil {
		return fmt.Errorf("api: 读取登录密码失败: %w", err)
	}
	if hash != "" && auth.IsHash(hash) {
		s.passwordHash = hash
		slog.Info("auth: 强制登录已启用（使用已保存的密码）", "ttl", ttl.String())
		return nil
	}
	if hash != "" {
		slog.Warn("auth: 库中密码哈希不合法，重新初始化（可视为锁死自救）")
	}

	password := s.opts.InitPassword
	if password != "" {
		if len(password) < minPasswordLen {
			return fmt.Errorf("api: ASPARTAME_PASSWORD 至少 %d 位", minPasswordLen)
		}
		slog.Info("auth: 强制登录已启用（密码来自 ASPARTAME_PASSWORD）", "ttl", ttl.String())
	} else {
		if password, err = auth.GeneratePassword(16); err != nil {
			return fmt.Errorf("api: 生成初始密码失败: %w", err)
		}
		s.initialPassword = password // 由 cmd 层打印一次
		slog.Info("auth: 强制登录已启用（已生成随机初始密码）", "ttl", ttl.String())
	}
	newHash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	if err := s.store.SetSetting(ctx, keyLoginPasswordHash, newHash); err != nil {
		return fmt.Errorf("api: 保存登录密码失败: %w", err)
	}
	s.passwordHash = newHash
	return nil
}

// storedTTLHours 读取库中配置的会话有效期（小时）；缺失/非法时用默认 12h。
func (s *Server) storedTTLHours(ctx context.Context) int {
	raw, err := s.store.Setting(ctx, keySessionTTLHours)
	if err != nil || raw == "" {
		return defaultSessionHours
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < minTTLHours || n > maxTTLHours {
		return defaultSessionHours
	}
	return n
}

// ---- handlers ----

// handleAuthStatus 报告登录模式与当前会话状态（GET /api/auth/status；免会话）。
func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	body := map[string]any{
		"required":    s.loginMode,
		"authed":      true,
		"ttlHours":    0,
		"passwordSet": false,
	}
	if s.loginMode {
		body["authed"] = s.loginSessionValid(r)
		body["ttlHours"] = int(s.sessions.TTL().Hours())
		body["passwordSet"] = s.currentPasswordHash() != ""
	} else if s.store != nil {
		if hash, err := s.store.Setting(r.Context(), keyLoginPasswordHash); err == nil {
			body["passwordSet"] = hash != ""
		}
	}
	writeJSON(w, http.StatusOK, body)
}

// handleAuthLogin 校验密码并发会话 Cookie（POST /api/auth/login；免会话，受失败限速）。
func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if !s.loginMode {
		writeError(w, http.StatusBadRequest, "login_not_required", "当前模式未启用登录（回环令牌模式）")
		return
	}
	ip := auditClientIP(r)
	if blocked, retry := s.loginLimiter.Blocked(ip); blocked {
		secs := int(retry.Seconds()) + 1
		slog.Warn("auth: 登录被限速", "ip", ip)
		s.recordAudit("login", ip, r.UserAgent(), "登录被限速拒绝")
		writeError(w, http.StatusTooManyRequests, "too_many_attempts",
			fmt.Sprintf("尝试过于频繁，请 %d 秒后重试", secs))
		return
	}

	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if !auth.VerifyPassword(s.currentPasswordHash(), req.Password) {
		s.loginLimiter.Fail(ip)
		slog.Warn("auth: 登录失败", "ip", ip)
		s.recordAudit("login", ip, r.UserAgent(), "登录失败：密码不正确")
		writeError(w, http.StatusUnauthorized, "bad_credentials", "密码不正确")
		return
	}

	id, err := s.sessions.Issue()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "创建会话失败")
		return
	}
	s.loginLimiter.Reset(ip)
	s.setLoginCookie(w, r, id)
	slog.Info("auth: 登录成功", "ip", ip)
	s.recordAudit("login", ip, r.UserAgent(), "登录成功")
	writeJSON(w, http.StatusOK, map[string]any{
		"success":  true,
		"message":  "登录成功",
		"ttlHours": int(s.sessions.TTL().Hours()),
	})
}

// handleAuthLogout 吊销当前会话并清 Cookie（POST /api/auth/logout）。
func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(loginCookieName); err == nil && s.sessions != nil {
		s.sessions.Revoke(c.Value)
	}
	s.recordAudit("login", auditClientIP(r), r.UserAgent(), "退出登录")
	s.clearLoginCookie(w, r)
	writeJSON(w, http.StatusOK, successBody("已退出登录"))
}

// handleAuthPassword 修改密码（POST /api/auth/password；需已登录）。
// body: {"oldPassword":"…","newPassword":"…","ttlHours":12(可选)}
func (s *Server) handleAuthPassword(w http.ResponseWriter, r *http.Request) {
	if !s.loginMode {
		writeError(w, http.StatusBadRequest, "login_not_required", "当前模式未启用登录（回环令牌模式）")
		return
	}
	var req struct {
		OldPassword string `json:"oldPassword"`
		NewPassword string `json:"newPassword"`
		TTLHours    *int   `json:"ttlHours"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if !auth.VerifyPassword(s.currentPasswordHash(), req.OldPassword) {
		writeError(w, http.StatusUnauthorized, "bad_credentials", "原密码不正确")
		return
	}
	if len(req.NewPassword) < minPasswordLen || len(req.NewPassword) > maxPasswordLen {
		writeError(w, http.StatusBadRequest, "bad_password",
			fmt.Sprintf("新密码长度需在 %d–%d 位之间", minPasswordLen, maxPasswordLen))
		return
	}
	if auth.VerifyPassword(s.currentPasswordHash(), req.NewPassword) {
		writeError(w, http.StatusBadRequest, "bad_password", "新密码不能与原密码相同")
		return
	}
	// TTL 先校验再落库：避免"密码改了但接口返回 400"的半成功状态。
	if req.TTLHours != nil {
		hours := *req.TTLHours
		if hours < minTTLHours || hours > maxTTLHours {
			writeError(w, http.StatusBadRequest, "bad_ttl",
				fmt.Sprintf("会话有效期需在 %d–%d 小时之间", minTTLHours, maxTTLHours))
			return
		}
	}

	hash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	if err := s.store.SetSetting(r.Context(), keyLoginPasswordHash, hash); err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	s.authMu.Lock()
	s.passwordHash = hash
	s.authMu.Unlock()

	// 吊销其余会话（保留当前），避免旧设备继续持有登录态。
	current := ""
	if c, err := r.Cookie(loginCookieName); err == nil {
		current = c.Value
	}
	s.sessions.RevokeAllExcept(current)

	// 可选：同时调整会话有效期（1–720 小时）。
	if req.TTLHours != nil {
		hours := *req.TTLHours
		if err := s.store.SetSetting(r.Context(), keySessionTTLHours, strconv.Itoa(hours)); err != nil {
			writeError(w, http.StatusInternalServerError, "store_error", err.Error())
			return
		}
		s.sessions.SetTTL(time.Duration(hours) * time.Hour)
	}

	slog.Info("auth: 密码已修改", "ip", clientIP(r), "ttlHours", int(s.sessions.TTL().Hours()))
	s.recordAudit("login", auditClientIP(r), r.UserAgent(), "修改登录密码，其他会话已失效")
	writeJSON(w, http.StatusOK, map[string]any{
		"success":  true,
		"message":  "密码已更新；其他设备上的登录已失效",
		"ttlHours": int(s.sessions.TTL().Hours()),
	})
}

// ---- helpers ----

// currentPasswordHash 返回内存中的密码哈希（带锁）。
func (s *Server) currentPasswordHash() string {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	return s.passwordHash
}

// loginSessionValid 判断请求携带的登录会话是否有效。
func (s *Server) loginSessionValid(r *http.Request) bool {
	if s.sessions == nil {
		return false
	}
	c, err := r.Cookie(loginCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	return s.sessions.Valid(c.Value)
}

// setLoginCookie 种会话 Cookie：HttpOnly + SameSite=Lax（§8.12 第 7 条）。
// 反代 TLS 场景下（X-Forwarded-Proto=https）额外加 Secure。
func (s *Server) setLoginCookie(w http.ResponseWriter, r *http.Request, id string) {
	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     loginCookieName,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		MaxAge:   int(s.sessions.TTL().Seconds()),
	})
}

// clearLoginCookie 过期化会话 Cookie。
func (s *Server) clearLoginCookie(w http.ResponseWriter, r *http.Request) {
	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     loginCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		MaxAge:   -1,
	})
}

// clientIP 取请求来源 IP（用于失败限速；反代后是代理 IP，属可接受的降级）。
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// errLoginModeNeedsStore 供错误文案统一（New 里用到）。
var errLoginModeNeedsStore = errors.New("api: 强制登录模式需要数据层（store）")
