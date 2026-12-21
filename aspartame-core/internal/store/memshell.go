package store

import (
	"context"
	"time"
)

// MemshellRecord 是一条内存马注入记录（filterName 用于卸载）。
type MemshellRecord struct {
	ID         int64  `json:"id"`
	Card       string `json:"card"`
	FilterName string `json:"filterName"`
	URLPattern string `json:"urlPattern"`
	Protocol   string `json:"protocol"`
	ClassName  string `json:"className"`
	CreatedAt  string `json:"createdAt"`
}

// SaveMemshellRecord 记录一次注入（同卡片同过滤器名覆盖时间）。
func (s *Store) SaveMemshellRecord(ctx context.Context, r MemshellRecord) error {
	if s == nil {
		return nil
	}
	if r.CreatedAt == "" {
		r.CreatedAt = time.Now().Format("2006-01-02 15:04:05")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO memshell_records (card, filter_name, url_pattern, protocol, class_name, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(card, filter_name) DO UPDATE SET url_pattern=excluded.url_pattern,
		   protocol=excluded.protocol, class_name=excluded.class_name, created_at=excluded.created_at`,
		r.Card, r.FilterName, r.URLPattern, r.Protocol, r.ClassName, r.CreatedAt)
	return err
}

// ListMemshellRecords 返回某卡片的内存马记录（card 为空时返回全部）。
func (s *Store) ListMemshellRecords(ctx context.Context, card string) ([]MemshellRecord, error) {
	if s == nil {
		return nil, nil
	}
	q := `SELECT id, card, filter_name, url_pattern, protocol, class_name, COALESCE(created_at,'')
	      FROM memshell_records`
	args := []any{}
	if card != "" {
		q += ` WHERE card = ?`
		args = append(args, card)
	}
	q += ` ORDER BY id DESC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MemshellRecord
	for rows.Next() {
		var r MemshellRecord
		if err := rows.Scan(&r.ID, &r.Card, &r.FilterName, &r.URLPattern, &r.Protocol, &r.ClassName, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteMemshellRecord 删除一条注入记录（卸载成功后调用）。
func (s *Store) DeleteMemshellRecord(ctx context.Context, card, filterName string) error {
	if s == nil {
		return nil
	}
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM memshell_records WHERE card = ? AND filter_name = ?`, card, filterName)
	return err
}
