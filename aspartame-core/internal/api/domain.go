// domain.go 是 Windows 域环境信息收集接口（9 层）。
//
// 只读收集，不在目标端落地文件；每条命令独立超时，避免某一条命令把整层卡死。
package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"aspartame/internal/engine/domain"
)

type domainRequest struct {
	Name     string   `json:"name"`
	Sections []string `json:"sections"`
}

// handleDomainCollect 处理 POST /api/domain/collect。
func (s *Server) handleDomainCollect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	var req domainRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "缺少 name 参数"})
		return
	}
	card := s.cardByName(w, r, req.Name)
	if card == nil {
		return
	}
	if !s.ensureCardOS(r.Context(), card).IsWindows() {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "域信息收集仅支持 Windows 目标"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	run := s.toolRunner(card, 10*time.Second)
	wanted := req.Sections
	if len(wanted) == 0 {
		wanted = domain.ListKeys()
	}

	// 先读 2 分钟缓存：同一张卡片刚收集过的层（或域攻击页已经跑过的委派/CA）
	// 不再重复发目标命令；只补缺失的层。
	cached, hasCache := s.getDomainCollect(card)
	cachedSections := map[string]domain.Section{}
	if hasCache {
		for _, sec := range cached.Sections {
			if sectionHasAllItems(sec, domain.ExpectedItemKeys(sec.Key)) {
				cachedSections[sec.Key] = sec
			}
		}
	}
	missing := make([]string, 0, len(wanted))
	for _, key := range wanted {
		if _, ok := cachedSections[key]; !ok {
			missing = append(missing, key)
		}
	}

	var fresh domain.Result
	if len(missing) > 0 {
		opts := domain.CollectOptions{}
		if hasCache {
			dom := cached.Domain
			opts.Domain = &dom
		}
		fresh = domain.CollectWithOptions(ctx, run, missing, opts)
		if !fresh.Success {
			writeJSON(w, http.StatusOK, fresh)
			return
		}
	}

	merged := domain.Result{Success: true, Windows: true, Domain: fresh.Domain, Sections: []domain.Section{}}
	if hasCache && strings.TrimSpace(merged.Domain) == "" {
		merged.Domain = cached.Domain
	}
	freshSections := map[string]domain.Section{}
	for _, sec := range fresh.Sections {
		freshSections[sec.Key] = sec
	}
	seen := map[string]bool{}
	for _, key := range wanted {
		if seen[key] {
			continue
		}
		if sec, ok := freshSections[key]; ok {
			merged.Sections = append(merged.Sections, sec)
			seen[key] = true
			continue
		}
		if sec, ok := cachedSections[key]; ok {
			merged.Sections = append(merged.Sections, sec)
			seen[key] = true
		}
	}
	if len(merged.Sections) == 0 {
		writeJSON(w, http.StatusOK, domain.Result{Success: false, Windows: true, Message: "没有匹配的收集层", Sections: []domain.Section{}})
		return
	}
	if strings.TrimSpace(merged.Domain) == "" {
		merged.Message = "未检测到域环境（USERDNSDOMAIN 为空），已跳过域相关查询"
	} else if reused := len(merged.Sections) - len(fresh.Sections); reused > 0 {
		merged.Message = "收集完成（复用缓存 " + strconv.Itoa(reused) + " 层）"
	} else {
		merged.Message = "收集完成"
	}
	s.putDomainCollect(card, merged)
	writeJSON(w, http.StatusOK, merged)
}

func sectionHasAllItems(sec domain.Section, expected []string) bool {
	if len(expected) == 0 {
		return false
	}
	have := map[string]bool{}
	for _, item := range sec.Items {
		have[item.Key] = true
	}
	for _, key := range expected {
		if !have[key] {
			return false
		}
	}
	return true
}
