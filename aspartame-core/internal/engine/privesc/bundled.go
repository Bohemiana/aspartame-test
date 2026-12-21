package privesc

import (
	"embed"
	"os"
	"path/filepath"
	"strings"
)

// bundledFS 是编译时打包的提权脚本（把文件放进 assets/ 目录即可）。
//
//go:embed all:assets
var bundledFS embed.FS

// SyncBundled 把内置脚本释放到缓存目录，并删除对应下载元数据，
// 使其作为"本地脚本"优先使用（不再联网下载）。README.txt 不参与释放。
func SyncBundled(dataDir string) error {
	entries, err := bundledFS.ReadDir("assets")
	if err != nil {
		return err
	}
	dir := AssetDir(dataDir)
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.EqualFold(name, "README.txt") {
			continue
		}
		data, err := bundledFS.ReadFile("assets/" + name)
		if err != nil {
			continue
		}
		path := filepath.Join(dir, name)
		if st, err := os.Stat(path); err == nil && st.Size() == int64(len(data)) {
			_ = os.Remove(path + ".meta.json")
			continue
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, data, 0o755); err != nil {
			return err
		}
		if err := os.Rename(tmp, path); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		_ = os.Remove(path + ".meta.json")
	}
	return nil
}
