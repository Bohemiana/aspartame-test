// Package potato 实现 Windows Potato 家族提权。
//
// 工具链只做三件事：把用户选定的 exe 上传到目标临时目录 → 用该系统工具
// 以 SYSTEM 身份拉起一个批处理 → 通过批处理把 whoami/命令输出写回文件再读取。
// 提权成功后可选把 IIS 应用池身份改成 LocalSystem 并回收（让现有/新建
// webshell 直接以 SYSTEM 运行），并自动生成一个新的高权限 webshell 卡片。
//
// 第三方 exe 默认在构建期通过 go:embed 编入主程序（assets/ 目录）。运行时
// 直接从内存读取并上传到目标，不会在本地数据目录生成 tools/potato/。
// 仍然支持页面导入和旁置目录覆盖：数据目录里的用户文件优先，其次是旁置目录，
// 最后才是内置资源。
//
// 如果担心杀软对主程序整体误报，可以用 `-tags nopotato` 构建不带工具的版本，
// 再按旧方式把 exe 放到数据目录或旁置 tools/potato/。
// 完整来源与许可见 assets/README.txt。
package potato

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Asset 是一个已就绪的本地工具文件。
//
// Path 非空时从磁盘读取（页面导入或旁置目录）；Data 非空时直接用内存里的
// 内置资源，不落盘。
type Asset struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Data    []byte `json:"-"`
	Size    int64  `json:"size"`
	Bundled bool   `json:"bundled"`
	SHA256  string `json:"sha256,omitempty"`
}

// AssetDir 返回工具缓存目录（与 PEASS 的 tools/peass 并列）。
// 只有页面导入工具时才会写入这里；内置资源不会自动落盘。
func AssetDir(dataDir string) string {
	base := strings.TrimSpace(dataDir)
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "tools", "potato")
}

// SidecarDirs 返回随发行包/仓库分发的只读工具目录候选（第一个命中的文件优先）。
// 内置资源已经覆盖常规场景；旁置目录主要用于开发调试和临时替换版本。
func SidecarDirs() []string {
	var out []string
	add := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" {
			return
		}
		for _, x := range out {
			if strings.EqualFold(x, d) {
				return
			}
		}
		out = append(out, d)
	}
	add(os.Getenv("ASPARTAME_POTATO_DIR"))
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		add(filepath.Join(dir, "tools", "potato"))
		add(filepath.Join(dir, "..", "tools", "potato"))
		add(filepath.Join(dir, "..", "Resources", "tools", "potato"))
	}
	// Linux 服务版安装位置（手动放置的旁置工具仍可覆盖内置版本）。
	add("/usr/share/aspartame/tools/potato")
	add("/usr/local/share/aspartame/tools/potato")
	add("/opt/aspartame/tools/potato")
	// 开发模式：go run 时从 aspartame-core 或 aspartame-desktop 的上级仓库找。
	if wd, err := os.Getwd(); err == nil {
		add(filepath.Join(wd, "tools", "potato"))
		add(filepath.Join(wd, "..", "tools", "potato"))
	}
	return out
}

// candidateNames 返回首选 exe 和同工具的其他版本（按优先级去重）。
func candidateNames(t Tool, arch string, dotNet4 bool, build int) []string {
	preferred := t.ExeFor(arch, dotNet4, build)
	out := make([]string, 0, len(t.Exes)+1)
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		for _, x := range out {
			if strings.EqualFold(x, name) {
				return
			}
		}
		out = append(out, name)
	}
	add(preferred)
	for _, name := range t.Exes {
		add(name)
	}
	return out
}

// LocalAsset 检查数据目录里是否已有某个工具文件（页面导入/用户替换）。
func LocalAsset(dataDir, name string) (*Asset, bool) {
	path := filepath.Join(AssetDir(dataDir), name)
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 {
		return nil, false
	}
	return &Asset{Name: name, Path: path, Size: st.Size()}, true
}

// EnsureTool 返回目标架构对应的工具内容：
// 数据目录（用户导入/替换）→ 旁置目录 → 内置资源（内存）。
//
// 内置资源只返回 Data，不会写入数据目录；页面导入或旁置目录返回 Path。
func EnsureTool(dataDir string, t Tool, arch string, dotNet4 bool, build int) (*Asset, error) {
	names := candidateNames(t, arch, dotNet4, build)
	if len(names) == 0 {
		return nil, errors.New("工具没有可执行文件")
	}
	for _, name := range names {
		if a, ok := LocalAsset(dataDir, name); ok {
			return a, nil
		}
	}
	for _, dir := range SidecarDirs() {
		for _, name := range names {
			path := filepath.Join(dir, name)
			if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
				return &Asset{Name: name, Path: path, Size: st.Size(), Bundled: true}, nil
			}
		}
	}
	for _, name := range names {
		if data, err := bundledFS.ReadFile("assets/" + name); err == nil {
			return &Asset{Name: name, Data: data, Size: int64(len(data)), Bundled: true}, nil
		}
	}
	return nil, fmt.Errorf("本机缺少 %s：请在页面导入官方 exe，或使用包含内置工具的完整构建（缓存目录：%s）", names[0], AssetDir(dataDir))
}

// IsPE 判断内容是否是 Windows PE（MZ 头）。
func IsPE(data []byte) bool {
	return len(data) >= 2 && data[0] == 'M' && data[1] == 'Z'
}

// SaveTool 把用户导入的 exe 原子写入缓存目录。
func SaveTool(dataDir, name string, data []byte) (*Asset, error) {
	if name != filepath.Base(name) || !strings.EqualFold(filepath.Ext(name), ".exe") {
		return nil, errors.New("工具文件名不合法")
	}
	if _, ok := ToolForExe(name); !ok {
		return nil, fmt.Errorf("未知工具文件名: %s", name)
	}
	if !IsPE(data) {
		return nil, errors.New("文件不是 Windows PE（缺少 MZ 头）")
	}
	dir := AssetDir(dataDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("创建工具目录失败: %w", err)
	}
	path := filepath.Join(dir, name)
	tmp, err := os.CreateTemp(dir, ".potato-*")
	if err != nil {
		return nil, fmt.Errorf("创建临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("写入工具失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("写入工具失败: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return nil, fmt.Errorf("保存工具失败: %w", err)
	}
	sum := sha256.Sum256(data)
	return &Asset{Name: name, Path: path, Size: int64(len(data)), Bundled: false, SHA256: hex.EncodeToString(sum[:])}, nil
}

// ToolStatus 返回某个工具在目标架构下的可用性（供探测接口展示）。
// 数据目录 → 旁置目录 → 内置资源，任意一处存在即视为可用。
func ToolStatus(dataDir string, t Tool, arch string, dotNet4 bool, build int) (Asset, bool) {
	names := candidateNames(t, arch, dotNet4, build)
	if len(names) == 0 {
		return Asset{}, false
	}
	for _, name := range names {
		if a, ok := LocalAsset(dataDir, name); ok {
			a.Bundled = bundledSize(name) == a.Size
			return *a, true
		}
	}
	for _, dir := range SidecarDirs() {
		for _, name := range names {
			path := filepath.Join(dir, name)
			if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
				return Asset{Name: name, Path: path, Size: st.Size(), Bundled: true}, true
			}
		}
	}
	for _, name := range names {
		if st, err := fs.Stat(bundledFS, "assets/"+name); err == nil {
			return Asset{Name: name, Size: st.Size(), Bundled: true}, true
		}
	}
	return Asset{Name: names[0]}, false
}

// bundledSize 返回内置资源或旁置目录里同名文件的尺寸
// （用于区分"随包分发"与用户导入）。
func bundledSize(name string) int64 {
	if st, err := fs.Stat(bundledFS, "assets/"+name); err == nil {
		return st.Size()
	}
	for _, dir := range SidecarDirs() {
		if st, err := os.Stat(filepath.Join(dir, name)); err == nil && st.Mode().IsRegular() {
			return st.Size()
		}
	}
	return -1
}
