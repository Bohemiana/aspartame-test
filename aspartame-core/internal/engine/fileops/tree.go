package fileops

import (
	"context"
	"strings"

	"aspartame/internal/model"
)

// 本文件：目录树（懒加载）。
//
// 对等 Java：
//   - web AspartameController.buildDirectoryTree（只含目录 + hasChildren）
//   - GUI FileTreeLoader（懒加载：展开时才拉子目录）
//
// Go 版把 hasChildren 一律置 true（UI 展开时才真实拉取），避免 Java 版
// "每个目录都额外发一次请求探测可读性" 的开销（大目录下是 N+1 灾难）。

// TreeNode 是目录树节点。
type TreeNode struct {
	Name        string     `json:"name"`
	Path        string     `json:"path"`
	HasChildren bool       `json:"hasChildren"`
	Children    []TreeNode `json:"children"`
}

// Tree 列出 path 下的目录（depth<=1 只列一层；>1 递归，上限 3 防打爆）。
func (s *Service) Tree(ctx context.Context, card *model.Card, path string, depth int) ([]TreeNode, error) {
	if depth <= 0 {
		depth = 1
	}
	if depth > 3 {
		depth = 3
	}
	path = stripShellFilename(path)
	entries, err := s.List(ctx, card, path)
	if err != nil {
		return nil, err
	}
	return s.treeFromEntries(ctx, card, path, entries, depth), nil
}

func (s *Service) treeFromEntries(ctx context.Context, card *model.Card, parent string, entries []Entry, depth int) []TreeNode {
	out := make([]TreeNode, 0, len(entries))
	parent = normPath(parent)
	for _, e := range entries {
		if !e.Dir {
			continue
		}
		// 左侧目录树不展示 `.` / `..`：右侧文件列表需要它们做“当前目录/上级目录”，
		// 但树里出现会形成自引用节点（尤其 depth>1 时会重复递归）。
		if e.Name == "." || e.Name == ".." {
			continue
		}
		node := TreeNode{Name: e.Name, Path: childPath(parent, e.Name), HasChildren: true, Children: []TreeNode{}}
		if depth > 1 {
			if children, err := s.List(ctx, card, node.Path); err == nil {
				node.Children = s.treeFromEntries(ctx, card, node.Path, children, depth-1)
			}
		}
		out = append(out, node)
	}
	return out
}

// childPath 计算子节点完整路径（兼容盘符 "C:/"、根 "/"）。
func childPath(parent, name string) string {
	if len(name) >= 2 && name[1] == ':' && isDriveLetter(name[0]) {
		// 盘符节点：名字本身就是路径（"C:/"）
		return strings.TrimSpace(name)
	}
	parent = normPath(parent)
	if parent == "" || parent == "." {
		return name
	}
	if strings.HasSuffix(parent, "/") {
		return parent + name
	}
	return parent + "/" + name
}
