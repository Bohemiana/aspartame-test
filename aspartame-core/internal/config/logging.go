package config

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// 日志轮转默认值（master-plan §5.1：自写 ~50 行，不引第三方）。
const (
	defaultMaxBytes = int64(5 << 20) // 5 MB
	defaultKeep     = 5              // 连同当前文件最多保留几个
)

// LogOptions 是日志安装参数。
type LogOptions struct {
	// ToFile 写文件（桌面模式没有控制台，必须开；服务模式默认也开）。
	ToFile bool
	// ToStderr 写标准错误（前台运行时看得见）。
	ToStderr bool
	// Level 最低日志级别。
	Level slog.Level
	// MaxBytes/Keep 轮转阈值；0 用默认值。
	MaxBytes int64
	Keep     int
}

// SetupLogging 安装 slog 默认 logger（可选终端 + 轮转文件双写）。
// 返回的 close 用于退出前 flush/关闭文件（幂等）。
func SetupLogging(cfg Config, opts LogOptions) (func(), error) {
	var sinks []io.Writer
	closers := []func(){}

	if opts.ToStderr {
		sinks = append(sinks, os.Stderr)
	}
	if opts.ToFile {
		if err := os.MkdirAll(cfg.LogDir, 0o755); err != nil {
			return nil, fmt.Errorf("创建日志目录失败: %w", err)
		}
		rw, err := newRotatingWriter(cfg.LogDir, "aspartame", orDefault(opts.MaxBytes, defaultMaxBytes), orDefaultInt(opts.Keep, defaultKeep))
		if err != nil {
			return nil, fmt.Errorf("打开日志文件失败: %w", err)
		}
		sinks = append(sinks, rw)
		closers = append(closers, func() { _ = rw.Close() })
	}
	if len(sinks) == 0 {
		return func() {}, nil
	}

	handler := slog.NewTextHandler(io.MultiWriter(sinks...), &slog.HandlerOptions{Level: opts.Level})
	slog.SetDefault(slog.New(handler))

	var once sync.Once
	return func() {
		once.Do(func() {
			for i := len(closers) - 1; i >= 0; i-- {
				closers[i]()
			}
		})
	}, nil
}

// rotatingWriter 是"按大小轮转"的日志写入器：
// 当前文件写满 maxBytes 后改名为 aspartame-YYYYMMDD-HHMMSS.log，并只保留最新 keep-1 个历史文件。
type rotatingWriter struct {
	dir      string
	base     string // 不含扩展名，如 "aspartame"
	maxBytes int64
	keep     int

	mu   sync.Mutex
	f    *os.File
	size int64
}

func newRotatingWriter(dir, base string, maxBytes int64, keep int) (*rotatingWriter, error) {
	w := &rotatingWriter{dir: dir, base: base, maxBytes: maxBytes, keep: keep}
	if err := w.open(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *rotatingWriter) name() string { return filepath.Join(w.dir, w.base+".log") }

func (w *rotatingWriter) open() error {
	f, err := os.OpenFile(w.name(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	w.f, w.size = f, st.Size()
	return nil
}

func (w *rotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.f == nil {
		if err := w.open(); err != nil {
			return 0, err
		}
	}
	if w.size+int64(len(p)) > w.maxBytes {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

// rotate 关闭当前文件、改名归档、重开新文件并清理超量的历史文件。
// 任何一步失败都尽量保持"至少还有一个可写文件"。
func (w *rotatingWriter) rotate() error {
	if w.f != nil {
		_ = w.f.Close()
		w.f = nil
	}
	archive := w.archiveName()
	if err := os.Rename(w.name(), archive); err != nil && !os.IsNotExist(err) {
		// 改名失败：继续用原文件（宁可大一点也不丢日志）
		_ = err
	}
	if err := w.open(); err != nil {
		return err
	}
	w.prune()
	return nil
}

// archiveName 生成归档文件名；同一秒内多次轮转时补 -N 后缀避免互相覆盖。
func (w *rotatingWriter) archiveName() string {
	base := fmt.Sprintf("%s-%s.log", w.base, time.Now().Format("20060102-150405"))
	name := filepath.Join(w.dir, base)
	if _, err := os.Stat(name); os.IsNotExist(err) {
		return name
	}
	for i := 1; ; i++ {
		cand := filepath.Join(w.dir, fmt.Sprintf("%s-%d.log", strings.TrimSuffix(base, ".log"), i))
		if _, err := os.Stat(cand); os.IsNotExist(err) {
			return cand
		}
	}
}

// prune 删除超量的历史归档（按文件名=时间排序，保留最新 keep-1 个）。
func (w *rotatingWriter) prune() {
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return
	}
	var archives []string
	prefix := w.base + "-"
	for _, e := range entries {
		n := e.Name()
		if !e.IsDir() && strings.HasPrefix(n, prefix) && strings.HasSuffix(n, ".log") {
			archives = append(archives, n)
		}
	}
	sort.Strings(archives)
	limit := w.keep - 1 // 当前文件占 1 个名额
	if limit < 1 {
		limit = 1
	}
	for len(archives) > limit {
		_ = os.Remove(filepath.Join(w.dir, archives[0]))
		archives = archives[1:]
	}
}

func (w *rotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	return err
}

func orDefault(v, def int64) int64 {
	if v <= 0 {
		return def
	}
	return v
}

func orDefaultInt(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}
