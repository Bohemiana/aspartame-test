package fileops

import (
	"context"
	"strings"
	"time"

	"aspartame/internal/model"
)

// 本文件是文件管理的短窗缓存：List 与 Workspace 的公开入口先查本文件内的
// 缓存，未命中才走 listUncached / workspaceUncached 的真实远端往返。
// 写操作（crud/io/compress）已在入口 defer invalidateListCache，
// 缓存只吸收短时间内的重复请求（目录树展开 + 文件列表同时拉取等），
// 不做长期缓存：TTL 到点即失效，手动指定的工作目录不进缓存。

const (
	// listCacheTTL 是目录列表的缓存窗口。列表内容随终端命令、外部进程
	// 变化频繁，只用来吸收数秒内的重复拉取。
	listCacheTTL = 3 * time.Second
	// workspaceCacheTTL 是工作目录探测结果的窗口。探测要多次往返
	//（JSP 还要推断 catalina.base），而结果只随壳迁移而变，给长一些。
	workspaceCacheTTL = 30 * time.Second
)

type listCacheEntry struct {
	entries []Entry
	expires time.Time
}

type workspaceCacheEntry struct {
	dir     string
	expires time.Time
}

// cardCachePrefix 是这张卡片在进程内缓存里的身份键：优先 URL（同一
// webshell 换卡片名也指向同一个目标，与 shellPathKey 同口径），
// URL 为空时回落到卡片名。两者都为空返回 ""，表示不缓存。
func cardCachePrefix(card *model.Card) string {
	if card == nil {
		return ""
	}
	base := strings.TrimSpace(card.URL)
	if base == "" {
		base = strings.TrimSpace(card.Name)
	}
	return base
}

// List 列出 path 下的条目（短窗缓存版，见文件头注释）。
func (s *Service) List(ctx context.Context, card *model.Card, path string) ([]Entry, error) {
	prefix := cardCachePrefix(card)
	if prefix == "" {
		return s.listUncached(ctx, card, path)
	}
	key := prefix + "\x00" + listCachePath(path)
	if entries, ok := s.getListCache(key); ok {
		return entries, nil
	}
	entries, err := s.listUncached(ctx, card, path)
	if err != nil {
		return entries, err
	}
	s.putListCache(key, entries)
	return entries, nil
}

// Workspace 探测目标工作目录（短窗缓存版，见文件头注释）。
// 错误不缓存，避免一次瞬时失败在窗口内持续生效。
func (s *Service) Workspace(ctx context.Context, card *model.Card) (string, error) {
	// 手动指定的目录是本地字符串判断（无往返），直接走原逻辑：
	// 这样用户中途改目录能立即生效，不会被缓存盖住。
	if card != nil && card.WebshellDirManual {
		return s.workspaceUncached(ctx, card)
	}
	prefix := cardCachePrefix(card)
	if prefix == "" {
		return s.workspaceUncached(ctx, card)
	}
	if dir, ok := s.getWorkspaceCache(prefix); ok {
		return dir, nil
	}
	dir, err := s.workspaceUncached(ctx, card)
	if err != nil {
		return dir, err
	}
	s.putWorkspaceCache(prefix, dir)
	return dir, nil
}

// invalidateListCache 作废这张卡片的全部目录列表缓存。写操作
// （删除/新建/移动/复制/改权限/压缩/写入/上传）成功失败都调用：
// 失败路径不保证目标端状态没被部分改变，按已改变处理最安全。
// 工作目录不随文件写操作改变，只靠 TTL 到期，不在这里连带失效
// （重新探测是多往返的昂贵操作）。
func (s *Service) invalidateListCache(card *model.Card) {
	if s == nil {
		return
	}
	prefix := cardCachePrefix(card)
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if prefix == "" {
		// 定位不到卡片身份时保守全清：下次拉取必然重新往返。
		s.listCache = nil
		return
	}
	pfx := prefix + "\x00"
	for k := range s.listCache {
		if strings.HasPrefix(k, pfx) {
			delete(s.listCache, k)
		}
	}
}

// listCachePath 与 listUncached 的路径归一化保持一致（空/"." → "."，
// 并剥掉误传的 webshell 文件名），保证等价路径共用一份缓存。
func listCachePath(path string) string {
	p := normPath(path)
	if p == "" || p == "." {
		p = "."
	}
	return stripShellFilename(p)
}

func (s *Service) getListCache(key string) ([]Entry, bool) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	e, ok := s.listCache[key]
	if !ok {
		return nil, false
	}
	if time.Now().After(e.expires) {
		delete(s.listCache, key)
		return nil, false
	}
	// 返回副本：调用方（解析器/树构建）可能改切片，不能污染缓存。
	return cloneEntries(e.entries), true
}

func (s *Service) putListCache(key string, entries []Entry) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if s.listCache == nil {
		s.listCache = map[string]listCacheEntry{}
	}
	s.pruneExpiredLocked(time.Now())
	s.listCache[key] = listCacheEntry{
		entries: cloneEntries(entries),
		expires: time.Now().Add(listCacheTTL),
	}
}

func (s *Service) getWorkspaceCache(prefix string) (string, bool) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	e, ok := s.wsCache[prefix]
	if !ok {
		return "", false
	}
	if time.Now().After(e.expires) {
		delete(s.wsCache, prefix)
		return "", false
	}
	return e.dir, true
}

func (s *Service) putWorkspaceCache(prefix, dir string) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if s.wsCache == nil {
		s.wsCache = map[string]workspaceCacheEntry{}
	}
	s.pruneExpiredLocked(time.Now())
	s.wsCache[prefix] = workspaceCacheEntry{
		dir:     dir,
		expires: time.Now().Add(workspaceCacheTTL),
	}
}

// pruneExpiredLocked 顺手清掉过期条目，避免卡片切换后 maps 无界增长。
// 调用方必须持有 cacheMu。
func (s *Service) pruneExpiredLocked(now time.Time) {
	for k, e := range s.listCache {
		if now.After(e.expires) {
			delete(s.listCache, k)
		}
	}
	for k, e := range s.wsCache {
		if now.After(e.expires) {
			delete(s.wsCache, k)
		}
	}
}

func cloneEntries(in []Entry) []Entry {
	if in == nil {
		return nil
	}
	out := make([]Entry, len(in))
	copy(out, in)
	return out
}
