// domain_probe_cache.go 提供卡片级短缓存，供域收集 / 漏洞检测 / 自动发现与
// 域攻击页共享同一次只读查询结果。缓存只驻内存，TTL 2 分钟；服务重启即失效。
package api

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"aspartame/internal/engine/collect"
	"aspartame/internal/engine/domain"
	"aspartame/internal/model"
)

const domainProbeCacheTTL = 2 * time.Minute

type cardProbeCacheEntry struct {
	domainAt     time.Time
	domainResult domain.Result
	domainOK     bool

	vulnAt   time.Time
	vulnSnap collect.VulnSnapshot
	vulnOK   bool

	discoveryAt time.Time
	discovery   collect.AttackSurfaceDiscovery
	discoveryOK bool

	lastUsed time.Time
}

func probeCacheKey(card *model.Card) string {
	if card == nil {
		return ""
	}
	base := card.Name + "|" + card.URL + "|" + card.OS
	if card.ID > 0 {
		return strconv.FormatInt(card.ID, 10) + "|" + base
	}
	return base
}

func (s *Server) probeEntry(key string, now time.Time) *cardProbeCacheEntry {
	if s.probeCache == nil {
		s.probeCache = map[string]*cardProbeCacheEntry{}
	}
	e := s.probeCache[key]
	if e == nil {
		e = &cardProbeCacheEntry{}
		s.probeCache[key] = e
	}
	e.lastUsed = now
	return e
}

func (s *Server) pruneProbeCacheLocked(now time.Time) {
	if len(s.probeCache) < 128 {
		return
	}
	for key, e := range s.probeCache {
		if now.Sub(e.lastUsed) > 10*domainProbeCacheTTL {
			delete(s.probeCache, key)
		}
	}
}

// putDomainCollect 合并一次域收集结果；同一卡片不同层的结果会保留，
// 便于域攻击页复用之前只收集过「委派」或「CA」的结果。
func (s *Server) putDomainCollect(card *model.Card, res domain.Result) {
	key := probeCacheKey(card)
	if key == "" || !res.Success {
		return
	}
	now := time.Now()
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	e := s.probeEntry(key, now)
	merged := domain.Result{}
	if e.domainOK && strings.EqualFold(strings.TrimSpace(e.domainResult.Domain), strings.TrimSpace(res.Domain)) {
		merged = cloneDomainResult(e.domainResult)
	}
	merged.Success = true
	merged.Windows = res.Windows
	merged.Domain = res.Domain
	merged.Message = res.Message
	byKey := map[string]int{}
	for i, sec := range merged.Sections {
		byKey[sec.Key] = i
	}
	for _, sec := range res.Sections {
		if i, ok := byKey[sec.Key]; ok {
			merged.Sections[i] = mergeDomainSection(merged.Sections[i], sec)
		} else {
			byKey[sec.Key] = len(merged.Sections)
			merged.Sections = append(merged.Sections, sec)
		}
	}
	e.domainResult = merged
	e.domainAt = now
	e.domainOK = true
	s.pruneProbeCacheLocked(now)
}

// mergeDomainSection 按 item.key 合并，保留已有条目。
// 域攻击页写入的 CA 段只含 enterprise_ca；覆盖整段会把域收集的
// certutil 结果丢掉，因此必须条目级合并。
func mergeDomainSection(old, incoming domain.Section) domain.Section {
	out := old
	if out.Title == "" {
		out.Title = incoming.Title
	}
	if out.Goal == "" {
		out.Goal = incoming.Goal
	}
	if len(out.Hints) == 0 {
		out.Hints = append([]string(nil), incoming.Hints...)
	}
	if len(out.Tools) == 0 {
		out.Tools = append([]string(nil), incoming.Tools...)
	}
	idx := map[string]int{}
	for i, item := range out.Items {
		idx[item.Key] = i
	}
	for _, item := range incoming.Items {
		if i, ok := idx[item.Key]; ok {
			out.Items[i] = item
		} else {
			idx[item.Key] = len(out.Items)
			out.Items = append(out.Items, item)
		}
	}
	for _, w := range incoming.Warnings {
		found := false
		for _, oldW := range out.Warnings {
			if oldW == w {
				found = true
				break
			}
		}
		if !found {
			out.Warnings = append(out.Warnings, w)
		}
	}
	return out
}

func (s *Server) getDomainCollect(card *model.Card) (domain.Result, bool) {
	key := probeCacheKey(card)
	if key == "" {
		return domain.Result{}, false
	}
	now := time.Now()
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	e := s.probeCache[key]
	if e == nil || !e.domainOK || now.Sub(e.domainAt) > domainProbeCacheTTL {
		return domain.Result{}, false
	}
	e.lastUsed = now
	return cloneDomainResult(e.domainResult), true
}

func cloneDomainResult(res domain.Result) domain.Result {
	out := res
	out.Sections = make([]domain.Section, len(res.Sections))
	for i, sec := range res.Sections {
		out.Sections[i] = sec
		out.Sections[i].Items = append([]domain.Item(nil), sec.Items...)
		out.Sections[i].Hints = append([]string(nil), sec.Hints...)
		out.Sections[i].Tools = append([]string(nil), sec.Tools...)
		out.Sections[i].Warnings = append([]string(nil), sec.Warnings...)
	}
	return out
}

// sectionItemOutput 返回指定层/条目的成功输出；跳过「非域环境已跳过」占位。
func sectionItemOutput(res domain.Result, sectionKey, itemKey string) (string, bool) {
	for _, sec := range res.Sections {
		if sec.Key != sectionKey {
			continue
		}
		for _, item := range sec.Items {
			if item.Key != itemKey || !item.Success {
				continue
			}
			out := strings.TrimSpace(item.Output)
			if out == "" || strings.Contains(out, "已跳过") || strings.Contains(out, "命令无输出") {
				return "", false
			}
			return out, true
		}
	}
	return "", false
}

func (s *Server) putVuln(card *model.Card, findings []collect.VulnFinding, warnings []string) {
	key := probeCacheKey(card)
	if key == "" {
		return
	}
	now := time.Now()
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	e := s.probeEntry(key, now)
	e.vulnSnap = collect.VulnSnapshot{
		Findings: append([]collect.VulnFinding(nil), findings...),
		Warnings: append([]string(nil), warnings...),
	}
	e.vulnAt = now
	e.vulnOK = true
	s.pruneProbeCacheLocked(now)
}

func (s *Server) getVuln(card *model.Card) (collect.VulnSnapshot, bool) {
	key := probeCacheKey(card)
	if key == "" {
		return collect.VulnSnapshot{}, false
	}
	now := time.Now()
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	e := s.probeCache[key]
	if e == nil || !e.vulnOK || now.Sub(e.vulnAt) > domainProbeCacheTTL {
		return collect.VulnSnapshot{}, false
	}
	e.lastUsed = now
	snap := e.vulnSnap
	snap.Findings = append([]collect.VulnFinding(nil), snap.Findings...)
	snap.Warnings = append([]string(nil), snap.Warnings...)
	return snap, true
}

func (s *Server) putDiscovery(card *model.Card, disc collect.AttackSurfaceDiscovery) {
	key := probeCacheKey(card)
	if key == "" {
		return
	}
	now := time.Now()
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	e := s.probeEntry(key, now)
	e.discovery = cloneDiscovery(disc)
	e.discoveryAt = now
	e.discoveryOK = true
	s.pruneProbeCacheLocked(now)
}

func cloneDiscovery(disc collect.AttackSurfaceDiscovery) collect.AttackSurfaceDiscovery {
	out := disc
	out.ExchangeCandidates = append([]string(nil), disc.ExchangeCandidates...)
	out.ADCSCandidates = append([]string(nil), disc.ADCSCandidates...)
	out.CAs = append([]collect.AttackSurfaceCA(nil), disc.CAs...)
	return out
}

func (s *Server) getDiscovery(card *model.Card) (collect.AttackSurfaceDiscovery, bool) {
	key := probeCacheKey(card)
	if key == "" {
		return collect.AttackSurfaceDiscovery{}, false
	}
	now := time.Now()
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	e := s.probeCache[key]
	if e == nil || !e.discoveryOK || now.Sub(e.discoveryAt) > domainProbeCacheTTL {
		return collect.AttackSurfaceDiscovery{}, false
	}
	e.lastUsed = now
	return cloneDiscovery(e.discovery), true
}

var reDCIPLine = regexp.MustCompile(`(?m)^\s*([A-Za-z0-9._-]+)[ \t]+(\d{1,3}(?:\.\d{1,3}){3})\s*$`)

// dcIPsFromCollect 从「域基础信息」里解析 DC FQDN 与 IP，供交接命令直接填 -dc-ip。
func dcIPsFromCollect(res domain.Result) map[string]string {
	out := map[string]string{}
	for _, sec := range res.Sections {
		if sec.Key != "basic" {
			continue
		}
		for _, item := range sec.Items {
			if item.Key != "domain_forest" || !item.Success {
				continue
			}
			for _, m := range reDCIPLine.FindAllStringSubmatch(item.Output, -1) {
				host := strings.TrimSuffix(strings.TrimSpace(m[1]), ".")
				ip := strings.TrimSpace(m[2])
				if host == "" || ip == "" {
					continue
				}
				out[strings.ToLower(host)] = ip
			}
		}
	}
	return out
}

// logonServerFromCollect 从缓存的「当前域 / 登录服务器」输出里解析 LOGONSERVER。
// known=false 表示缓存里没有这一项，而不是“已知为空”。
func logonServerFromCollect(res domain.Result) (server string, known bool) {
	for _, sec := range res.Sections {
		if sec.Key != "basic" {
			continue
		}
		for _, item := range sec.Items {
			if item.Key != "domain_env" || !item.Success {
				continue
			}
			known = true
			for _, line := range strings.Split(item.Output, "\n") {
				line = strings.TrimSpace(line)
				if !strings.HasPrefix(line, "LOGONSERVER=") {
					continue
				}
				v := strings.TrimSpace(strings.TrimPrefix(line, "LOGONSERVER="))
				v = strings.TrimLeft(v, `\`)
				if v != "" && !strings.Contains(v, "%") {
					server = v
				}
			}
			return server, known
		}
	}
	return "", false
}
