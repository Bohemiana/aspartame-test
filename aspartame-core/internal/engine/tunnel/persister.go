package tunnel

import (
	"context"
	"errors"
	"time"

	"aspartame/internal/engine/proto/tunnelsession"
	"aspartame/internal/model"
	"aspartame/internal/store"
)

// StorePersister 把 store.shell_sessions 适配成 tunnelsession.Persister（master-plan §4.4）。
type StorePersister struct {
	St *store.Store
}

// 编译期断言。
var _ tunnelsession.Persister = StorePersister{}

// Save 写入/更新一条会话记录。
func (p StorePersister) Save(ctx context.Context, name, proto, sid string, uses int, lastSeen time.Time, secretB64 string) error {
	if p.St == nil {
		return nil // 无本地库：静默降级为纯内存
	}
	return p.St.SaveSession(ctx, model.Session{
		Name:     name,
		Proto:    proto,
		SID:      sid,
		Uses:     uses,
		LastSeen: lastSeen.UTC().Format(time.RFC3339),
		Secret:   secretB64,
	})
}

// Load 读取会话；不存在返回 tunnelsession.ErrNotFound。
func (p StorePersister) Load(ctx context.Context, name, proto string) (*tunnelsession.Stored, error) {
	if p.St == nil {
		return nil, tunnelsession.ErrNotFound
	}
	sess, err := p.St.GetSession(ctx, name, proto)
	if errors.Is(err, store.ErrNotFound) {
		return nil, tunnelsession.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	lastSeen, err := time.Parse(time.RFC3339, sess.LastSeen)
	if err != nil {
		lastSeen = time.Time{} // 坏记录按"很久没用"处理（TTL 判定会自然拒绝）
	}
	return &tunnelsession.Stored{
		SID:       sess.SID,
		Uses:      sess.Uses,
		LastSeen:  lastSeen,
		SecretB64: sess.Secret,
	}, nil
}

// Delete 删除会话（不存在视为成功）。
func (p StorePersister) Delete(ctx context.Context, name, proto string) error {
	if p.St == nil {
		return nil
	}
	err := p.St.DeleteSession(ctx, name, proto)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}
