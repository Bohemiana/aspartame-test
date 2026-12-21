// domain_attack.go 是域攻击面只读评估接口（委派/MAQ/ADCS/中继面）。
//
// 评估优先复用 /api/domain/collect、/api/collect/vuln、自动发现的 2 分钟
// 卡片级短缓存；未命中的查询才会再次访问目标。
package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"aspartame/internal/engine/collect"
	"aspartame/internal/engine/connection"
	"aspartame/internal/engine/domain"
	"aspartame/internal/model"
)

// isWindowsTarget 已知卡片 OS 时不再发探测命令；未知时才走 detectTargetOS。
func (s *Server) isWindowsTarget(ctx context.Context, card *model.Card) bool {
	return s.ensureCardOS(ctx, card) == connection.Windows
}

type domainAttackResponse struct {
	Success bool `json:"success"`
	collect.DomainAttackAssessment
	Warnings  []string `json:"warnings,omitempty"`
	CacheHits []string `json:"cacheHits,omitempty"`
}

// handleDomainAttacks 处理 POST /api/domain/attacks。
func (s *Server) handleDomainAttacks(w http.ResponseWriter, r *http.Request) {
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
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return
	}
	card := s.cardByName(w, r, strings.TrimSpace(req.Name))
	if card == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	// 卡片 OS 已知时直接判断，避免每次评估都先跑 uname/ver/arch；未知才探测。
	if !s.isWindowsTarget(ctx, card) {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "域攻击面评估仅支持 Windows 目标"})
		return
	}

	pre, hits := s.domainAttackPrefetch(card)
	ass, warns := collect.AssessDomainAttacks(ctx, s.toolRunner(card, 20*time.Second), pre)
	s.storeDomainAttackProbes(card, pre, ass)
	writeJSON(w, http.StatusOK, domainAttackResponse{
		Success: true, DomainAttackAssessment: ass, Warnings: warns, CacheHits: hits,
	})
}

// domainAttackPrefetch 从卡片短缓存组装评估输入。
func (s *Server) domainAttackPrefetch(card *model.Card) (*collect.DomainPrefetch, []string) {
	pre := &collect.DomainPrefetch{}
	var hits []string
	if res, ok := s.getDomainCollect(card); ok {
		if d := strings.TrimSpace(res.Domain); d != "" {
			pre.Domain = &d
		}
		if logon, known := logonServerFromCollect(res); known {
			pre.LogonServer = logon
			pre.LogonServerKnown = true
		}
		if out, ok := sectionItemOutput(res, "delegation", "delegation_surface"); ok {
			pre.DelegationOutput = &out
			hits = append(hits, "delegation")
		}
		if out, ok := sectionItemOutput(res, "ca", "enterprise_ca"); ok {
			pre.EnterpriseCAOutput = &out
			hits = append(hits, "ca")
		}
		pre.DCIPs = dcIPsFromCollect(res)
	}
	if snap, ok := s.getVuln(card); ok {
		pre.Vuln = &snap
		hits = append(hits, "vuln")
	}
	if disc, ok := s.getDiscovery(card); ok {
		pre.Discovery = &disc
		hits = append(hits, "discovery")
	}
	return pre, hits
}

// storeDomainAttackProbes 只把本次真正执行过的查询写回缓存，避免旧数据被
// 反复“续期”。
func (s *Server) storeDomainAttackProbes(card *model.Card, pre *collect.DomainPrefetch, ass collect.DomainAttackAssessment) {
	if pre.Vuln == nil && ass.Vuln != nil {
		s.putVuln(card, ass.Vuln.Findings, ass.Vuln.Warnings)
	}
	if pre.Discovery == nil && ass.Discovery != nil {
		s.putDiscovery(card, *ass.Discovery)
	}
	if pre.DelegationOutput == nil || pre.EnterpriseCAOutput == nil {
		sections := []domain.Section{}
		if ass.RawDelegation != nil {
			sections = append(sections, domain.Section{
				Key: "delegation", Title: "委派",
				Items: []domain.Item{{Key: "delegation_surface", Title: "委派与机器账户配额", Output: *ass.RawDelegation, Success: true}},
			})
		}
		if ass.RawEnterpriseCA != nil {
			sections = append(sections, domain.Section{
				Key: "ca", Title: "Enterprise CA",
				Items: []domain.Item{{Key: "enterprise_ca", Title: "企业 CA 与证书模板", Output: *ass.RawEnterpriseCA, Success: true}},
			})
		}
		if len(sections) > 0 {
			s.putDomainCollect(card, domain.Result{Success: true, Windows: true, Domain: ass.Domain, Sections: sections})
		}
	}
}
