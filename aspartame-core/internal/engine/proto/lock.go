package proto

import (
	"context"
	"sync"
	"time"
)

// LockContext 在 wait 内尝试获取互斥锁；ctx 取消或等待超时返回 false。
// 隧道客户端用它避免某条卡住的命令把后续文件/数据库操作无限期堵在锁上。
func LockContext(ctx context.Context, mu *sync.Mutex, wait time.Duration) bool {
	if wait <= 0 {
		wait = 3 * time.Second
	}
	deadline := time.Now().Add(wait)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if mu.TryLock() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
}
