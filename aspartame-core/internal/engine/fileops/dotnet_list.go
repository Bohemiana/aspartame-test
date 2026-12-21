package fileops

import (
	"context"
	"fmt"
	"strings"

	"aspartame/internal/engine/jpsexec"
	"aspartame/internal/model"
)

// dotnetList 走 .NET 执行器池的目录列表（与 JSP 池共用管道分隔格式）。
func (s *Service) dotnetList(ctx context.Context, card *model.Card, p string) ([]Entry, error) {
	resp := s.exec(ctx, card, jpsexec.CallDotNet(jpsexec.OpList, p), TimeoutList)
	if resp.Err != nil && resp.Status != 404 {
		return nil, fmt.Errorf("获取文件列表失败: %w", resp.Err)
	}
	body := strings.TrimSpace(resp.RawBody)
	if strings.Contains(body, "ERROR|DIRECTORY_LIST_FAILED:") {
		return nil, nil
	}
	return parsePipeList(body, jspLineFilter), nil
}
