package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"aspartame/internal/engine"
	"aspartame/internal/engine/connection"
	"aspartame/internal/model"
)

const osProbeTimeout = 15 * time.Second

// ensureCardOS 确保卡片 OS 已知：优先卡片上的明确证据；未知时做一次语言级探活
// （不发 uname/ver 这类 OS 专属命令），成功后写回卡片 os，后续一直复用。
func (s *Server) ensureCardOS(ctx context.Context, card *model.Card) connection.OS {
	if card == nil {
		return connection.Unknown
	}
	if os, ok := connection.ExplicitOS(card); ok {
		// 静态证据（ASP/ASPX 类型、盘符路径等）也落库，后续不再重复判断。
		if strings.TrimSpace(card.OS) == "" && s.store != nil && strings.TrimSpace(card.Name) != "" {
			name := "Linux"
			if os.IsWindows() {
				name = "Windows"
			}
			card.OS = name
			_ = s.store.UpdateCardOS(ctx, card.Name, name)
		}
		return os
	}

	key := card.Name + "|" + card.URL
	s.osCacheMu.Lock()
	if s.osFail != nil {
		if at, ok := s.osFail[key]; ok && time.Since(at) < time.Minute {
			s.osCacheMu.Unlock()
			return connection.Unknown
		}
	}
	s.osCacheMu.Unlock()

	probeCtx, cancel := context.WithTimeout(ctx, osProbeTimeout)
	defer cancel()
	res := s.engine.Probe(probeCtx, card, engine.ExecOptions{})
	if res != nil && res.OK {
		osName := strings.TrimSpace(res.Fields["os"])
		if os, ok := connection.ParseOSName(osName); ok {
			card.OS = osName
			if s.store != nil && strings.TrimSpace(card.Name) != "" {
				_ = s.store.UpdateCardOS(ctx, card.Name, osName)
			}
			return os
		}
	}

	s.osCacheMu.Lock()
	if s.osFail == nil {
		s.osFail = map[string]time.Time{}
	}
	s.osFail[key] = time.Now()
	s.osCacheMu.Unlock()
	return connection.Unknown
}

// cardByNameOS 与 cardByName 相同，但额外保证卡片 OS 已探测并落库。
// 文件/终端/系统信息等会按 OS 生成命令的入口统一走这里。
func (s *Server) cardByNameOS(w http.ResponseWriter, r *http.Request, name string) *model.Card {
	card := s.cardByName(w, r, name)
	if card != nil {
		s.ensureCardOS(r.Context(), card)
	}
	return card
}
