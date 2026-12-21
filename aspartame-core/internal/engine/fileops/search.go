package fileops

import (
	"context"
	"strings"

	"aspartame/internal/model"
)

// 本文件对等 web 版 FileManageService.searchContent：目录下按文件内容搜索关键字。
// Windows 走 findstr，Linux 走 grep；系统命令经 command.Payload 翻译成目标语言 payload。

// Search 返回命中文件的完整路径列表。
func (s *Service) Search(ctx context.Context, card *model.Card, dir, keyword string) ([]string, error) {
	keyword = strings.TrimSpace(keyword)
	if keyword == "" {
		return nil, nil
	}
	dir = normPath(dir)
	if dir == "" {
		dir = "."
	}

	var syscmd string
	if isWindowsTarget(card) {
		syscmd = "findstr /s /m /c:" + dq(keyword) + " " + dq(joinPath(dir, "*"))
	} else {
		syscmd = "grep -rl --binary-files=without-match " + sq(keyword) + " " + sq(dir)
	}

	payload, err := s.translateCmd(card, syscmd)
	if err != nil {
		return nil, err
	}
	resp := s.exec(ctx, card, payload, TimeoutTransfer)
	body := resp.RawBody
	if resp.Err != nil && resp.Status != 404 {
		return nil, resp.Err
	}

	var hits []string
	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "__ASPARTAME") {
			continue
		}
		hits = append(hits, line)
	}
	return hits, nil
}

// sq POSIX 单引号转义（对等 web FileManageService.sq）。
func sq(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// dq Windows cmd 双引号转义（对等 web FileManageService.dq）。
func dq(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}
