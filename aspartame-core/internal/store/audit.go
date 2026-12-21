package store

import (
	"context"
	"fmt"
	"time"
)

// AuditEvent 是一条只追加的审计记录（登录 / 平台同步）。
// 表上带有 no-update/no-delete 触发器，应用层也没有修改/删除入口。
type AuditEvent struct {
	ID        int64  `json:"id"`
	Time      string `json:"time"`
	Kind      string `json:"kind"`
	IP        string `json:"ip"`
	UserAgent string `json:"userAgent,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

const (
	maxAuditIP        = 128
	maxAuditUserAgent = 512
	maxAuditDetail    = 4096
)

// AddAudit 追加一条审计记录（时间由本机生成；调用方失败不应阻塞主流程）。
func (s *Store) AddAudit(ctx context.Context, ev AuditEvent) error {
	if s == nil {
		return nil
	}
	ts := ev.Time
	if ts == "" {
		ts = time.Now().Format("2006-01-02 15:04:05")
	}
	kind := ev.Kind
	if kind == "" {
		kind = "system"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_events (ts, kind, ip, user_agent, detail) VALUES (?, ?, ?, ?, ?)`,
		ts, kind, clipAudit(ev.IP, maxAuditIP), clipAudit(ev.UserAgent, maxAuditUserAgent),
		clipAudit(ev.Detail, maxAuditDetail))
	if err != nil {
		return fmt.Errorf("store: 写入审计记录失败: %w", err)
	}
	return nil
}

// ListAudit 返回指定类型的最近记录（新的在前；kind 为空 = 全部）。
func (s *Store) ListAudit(ctx context.Context, kind string, limit int) ([]AuditEvent, error) {
	if s == nil {
		return nil, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT id, ts, kind, ip, user_agent, detail FROM audit_events`
	args := []any{}
	if kind != "" {
		q += ` WHERE kind = ?`
		args = append(args, kind)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 读取审计记录失败: %w", err)
	}
	defer rows.Close()

	out := []AuditEvent{}
	for rows.Next() {
		var ev AuditEvent
		if err := rows.Scan(&ev.ID, &ev.Time, &ev.Kind, &ev.IP, &ev.UserAgent, &ev.Detail); err != nil {
			return nil, fmt.Errorf("store: 解析审计记录失败: %w", err)
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func clipAudit(s string, n int) string {
	if n <= 0 || len(s) <= n {
		return s
	}
	return s[:n]
}
