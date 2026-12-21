// collect_attack_surface.go 从操作机向用户指定的 Exchange / ADCS 地址各发一个 GET，
// 解析版本与认证方式。探测不携带账号密码、不申请证书、不执行利用。
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"aspartame/internal/engine/adprobe"
	"aspartame/internal/engine/collect"
	"aspartame/internal/engine/connection"
	shellenv "aspartame/internal/engine/shell"
	"aspartame/internal/httpx"
)

type attackSurfaceRequest struct {
	Name        string `json:"name"`
	ExchangeURL string `json:"exchangeUrl"`
	ADCSURL     string `json:"adcsUrl"`
}

func normalizeProbeURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", errors.New("仅支持 http/https URL")
	}
	if u.User != nil {
		return "", errors.New("URL 不要包含账号密码")
	}
	return u.String(), nil
}

// handleCollectAttackSurface: POST {name, exchangeUrl, adcsUrl}
// 一次请求各探测一个目标；没有 URL 时返回错误，不隐式扫描。
// URL 由操作员显式输入；该接口只在本机回环 + token 的桌面端暴露，目标是内网资产探测。
func (s *Server) handleCollectAttackSurface(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	var req attackSurfaceRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return
	}
	card := s.cardByName(w, r, strings.TrimSpace(req.Name))
	if card == nil {
		return
	}
	exchangeURL, err := normalizeProbeURL(req.ExchangeURL)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "Exchange URL 不合法: " + err.Error()})
		return
	}
	adcsURL, err := normalizeProbeURL(req.ADCSURL)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "ADCS URL 不合法: " + err.Error()})
		return
	}
	if exchangeURL == "" && adcsURL == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "至少填写一个 Exchange 或 ADCS URL"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	client := httpx.New()
	opts := httpx.Options{
		Proxy:          shellenv.ProxyOf(card),
		ConnectTimeout: 5 * time.Second,
		ReadTimeout:    10 * time.Second,
	}

	var warnings []string
	var exchange *adprobe.ExchangeResult
	var adcs *adprobe.ADCSResult

	if exchangeURL != "" {
		resp := client.Get(ctx, exchangeURL, opts)
		if resp == nil || resp.Failed() {
			msg := "Exchange 探测失败"
			if resp != nil && resp.Error != "" {
				msg += ": " + resp.Error
			}
			warnings = append(warnings, msg)
		} else {
			exchange = adprobe.ParseExchange(exchangeURL, resp.Status, resp.Headers, resp.Body)
			slog.Info("collect: Exchange 指纹", "card", card.Name,
				"status", resp.Status, "version", exchange.Version, "product", exchange.Product)
		}
	}
	if adcsURL != "" {
		resp := client.Get(ctx, adcsURL, opts)
		if resp == nil || resp.Failed() {
			msg := "ADCS 探测失败"
			if resp != nil && resp.Error != "" {
				msg += ": " + resp.Error
			}
			warnings = append(warnings, msg)
		} else {
			adcs = adprobe.ParseADCS(adcsURL, resp.Status, resp.Headers, resp.Body)
			slog.Info("collect: ADCS 指纹", "card", card.Name,
				"status", resp.Status, "webEnrollment", adcs.WebEnrollment, "ntlm", adcs.NTLM)
		}
	}
	if exchange == nil && adcs == nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "探测失败", "warnings": warnings})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true, "exchange": exchange, "adcs": adcs, "warnings": warnings,
	})
}

// handleCollectAttackSurfaceDiscover: POST {name}
// 一条 ADSI 查询发现企业 CA 和 Exchange Autodiscover SCP，返回可回填的 URL。
// 只读，不上传文件；结果按卡片短缓存，域攻击页可直接复用。
func (s *Server) handleCollectAttackSurfaceDiscover(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return
	}
	card := s.cardByName(w, r, strings.TrimSpace(req.Name))
	if card == nil {
		return
	}
	if s.ensureCardOS(r.Context(), card) != connection.Windows {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "自动发现仅支持 Windows 域内主机"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	disc, warns := collect.DiscoverAttackSurface(ctx, s.toolRunner(card, 25*time.Second))
	if len(disc.ExchangeCandidates) == 0 && len(disc.ADCSCandidates) == 0 {
		msg := "未发现企业 CA 或 Exchange Autodiscover SCP；可手动填写 URL"
		if len(warns) > 0 {
			msg += "（" + strings.Join(warns, "；") + "）"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"success": false, "message": msg, "warnings": warns,
		})
		return
	}
	s.putDiscovery(card, disc)
	slog.Info("collect: AD/Exchange 自动发现", "card", card.Name,
		"exchangeCandidates", len(disc.ExchangeCandidates), "adcsCandidates", len(disc.ADCSCandidates))
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true, "exchangeUrl": disc.ExchangeURL, "adcsUrl": disc.ADCSURL,
		"exchangeCandidates": disc.ExchangeCandidates, "adcsCandidates": disc.ADCSCandidates,
		"cas": disc.CAs, "warnings": warns,
	})
}
