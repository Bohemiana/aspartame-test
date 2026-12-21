// Package config 解析 Aspartame 运行期的目录与日志配置。
//
// 默认数据目录按平台放用户配置目录（master-plan §4.4）：
//
//	Windows: %APPDATA%\Aspartame\        (os.UserConfigDir)
//	Linux:   ~/.config/aspartame/
//	macOS:   ~/Library/Application Support/Aspartame/
//
// 两个覆盖开关（D3）：
//   - --data-dir <path>：显式指定（最高优先级）；
//   - --portable：用可执行文件同目录（U 盘 / 绿色版场景）。
//
// 桌面壳默认走便携语义（库跟程序走）；从旧的用户目录升级时由 AdoptLegacyDB 平滑接管。
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// DBName 是本地 SQLite 库文件名（与 Java 版 GUI 主库同名，方便叙述与迁移）。
const DBName = "aspartame.db"

// Options 是目录解析的输入。
type Options struct {
	// DataDir 显式数据目录（--data-dir）；非空时优先于 Portable 与默认目录。
	DataDir string
	// Portable 为真时用可执行文件同目录（--portable）。
	Portable bool
	// AppName 覆盖默认目录名（测试/多实例用）；空则按平台取名。
	AppName string
	// ExecDir 覆盖"可执行文件目录"（测试用）；空则取 os.Executable 所在目录。
	ExecDir string
}

// Config 是解析结果（所有路径均为绝对路径）。
type Config struct {
	DataDir  string // 数据根目录
	DBPath   string // SQLite 主库：<DataDir>/aspartame.db
	LogDir   string // 日志目录：<DataDir>/logs
	Portable bool   // 是否 portable 形态（影响提示文案）
}

// Resolve 解析数据目录（不创建目录，落地由 EnsureDirs 负责）。
func Resolve(opts Options) (Config, error) {
	var dir string
	switch {
	case opts.DataDir != "":
		dir = opts.DataDir
	case opts.Portable:
		execDir := opts.ExecDir
		if execDir == "" {
			exe, err := os.Executable()
			if err != nil {
				return Config{}, fmt.Errorf("portable 模式需要可执行文件路径: %w", err)
			}
			execDir = filepath.Dir(exe)
		}
		dir = execDir
	default:
		base, err := os.UserConfigDir()
		if err != nil {
			return Config{}, fmt.Errorf("无法定位用户配置目录（可改用 --data-dir）: %w", err)
		}
		dir = filepath.Join(base, opts.AppName+defaultAppSuffix(opts.AppName))
	}

	abs, err := filepath.Abs(dir)
	if err != nil {
		return Config{}, fmt.Errorf("数据目录不是有效路径 %q: %w", dir, err)
	}
	return Config{
		DataDir: abs,
		DBPath:  filepath.Join(abs, DBName),
		LogDir:  filepath.Join(abs, "logs"),
		// --data-dir 显式指定时路径已由用户决定，便携语义不再适用
		Portable: opts.Portable && opts.DataDir == "",
	}, nil
}

// EnsureDirs 创建数据目录（幂等）。日志目录由 SetupLogging 启用文件日志时按需创建，
// 桌面版不写文件日志，不留空 logs/ 目录。
func (c Config) EnsureDirs() error {
	if err := os.MkdirAll(c.DataDir, 0o755); err != nil {
		return fmt.Errorf("创建目录 %s 失败: %w", c.DataDir, err)
	}
	return nil
}

// LegacyDefaultDataDir 返回改造前（数据放用户目录）的默认数据目录。
//
// Windows: %APPDATA%\Aspartame；macOS: ~/Library/Application Support/Aspartame；
// Linux: ~/.config/aspartame。现在桌面版默认把库放在程序/工作目录，首次启动用它做一次接管。
func LegacyDefaultDataDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, defaultAppSuffix("")), nil
}

// AdoptLegacyDB 在目标库不存在时，把旧默认目录里的 SQLite 库（含 WAL/SHM）复制过来。
//
// 只用于「数据库从用户目录改放程序目录」后的平滑过渡：绝不覆盖已有库；
// 找不到旧库时静默跳过。复制做临时文件 + rename，避免留下半个库。
func (c Config) AdoptLegacyDB() (bool, error) {
	if _, err := os.Stat(c.DBPath); err == nil {
		if isAspartameDB(c.DBPath) {
			return false, nil
		}
		// 目标位置是空文件/不相干的 SQLite（例如仓库根目录的历史占位库）：
		// 改名留档后继续接管，避免用户以为卡片丢了。
		stamp := time.Now().Format("20060102-150405")
		for _, suffix := range []string{"", "-wal", "-shm"} {
			_ = os.Rename(c.DBPath+suffix, c.DBPath+suffix+".bak-"+stamp)
		}
	}
	oldDir, err := LegacyDefaultDataDir()
	if err != nil || oldDir == c.DataDir {
		return false, nil
	}
	src := filepath.Join(oldDir, DBName)
	if _, err := os.Stat(src); err != nil {
		return false, nil
	}
	if err := os.MkdirAll(c.DataDir, 0o755); err != nil {
		return false, fmt.Errorf("创建数据目录失败: %w", err)
	}

	var files []pendingCopy
	for _, suffix := range []string{"", "-wal", "-shm"} {
		from := src + suffix
		if _, err := os.Stat(from); err != nil {
			continue
		}
		dst := c.DBPath + suffix
		tmp := dst + ".adopt"
		if err := copyFile(from, tmp); err != nil {
			removePending(files)
			return false, fmt.Errorf("复制 %s 失败: %w", from, err)
		}
		files = append(files, pendingCopy{tmp: tmp, dst: dst})
	}
	for _, f := range files {
		if err := os.Rename(f.tmp, f.dst); err != nil {
			removePending(files)
			return false, fmt.Errorf("落盘 %s 失败: %w", f.dst, err)
		}
	}
	return true, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

type pendingCopy struct{ tmp, dst string }

func removePending(files []pendingCopy) {
	for _, f := range files {
		_ = os.Remove(f.tmp)
	}
}

// LogFile 返回主日志文件路径。
func (c Config) LogFile() string { return filepath.Join(c.LogDir, "aspartame.log") }

// defaultAppSuffix 决定默认目录名：Windows/macOS 用 "Aspartame"，其余平台用小写（§4.4）。
// 传入非空 AppName 时由调用方完全负责命名。
func defaultAppSuffix(appName string) string {
	if appName != "" {
		return ""
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return "Aspartame"
	}
	return "aspartame"
}

// ErrNotExist 便于调用方区分"目录不存在"（迁移探测等场景）。
var ErrNotExist = errors.New("路径不存在")

// isAspartameDB 粗略判断文件是不是 Aspartame 的 SQLite 库（有 SQLite 头且包含 aspartames 表）。
// 只读前 1MB：建表语句在 sqlite_master 里，很小的库也能命中。
func isAspartameDB(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 1<<20)
	n, _ := io.ReadFull(f, buf)
	data := buf[:n]
	return bytes.HasPrefix(data, []byte("SQLite format 3\x00")) &&
		bytes.Contains(data, []byte("aspartames"))
}
