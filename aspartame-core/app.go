// Package aspartame 是 Aspartame 的统一入口：业务引擎 + 本地 HTTP 服务 + 本地数据层。
//
// 两种运行形态共用本包：
//   - 桌面形态（aspartame-desktop，Wails 壳）：进程内调用 Start，优先复用上次端口（可回退随机端口）；
//   - 服务形态（cmd/aspartame serve）：监听显式地址，即 Linux「Web 版」。
//
// 壳与服务不 fork 子进程：壳直接 import 本包调 Start，退出时用 Shutdown 回收资源。
// 资源归属（master-plan §8.5）：本包持有 store 与 HTTP 服务，ctx 取消 / Shutdown 时按序回收。
package aspartame

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"aspartame/internal/api"
	"aspartame/internal/config"
	"aspartame/internal/engine"
	"aspartame/internal/model"
	"aspartame/internal/store"
)

// DefaultAddr 是服务形态（serve）的默认监听地址。
// 沿用 Java 版默认端口 9876，方便过渡与对照；桌面壳不使用它（用随机端口）。
const DefaultAddr = "127.0.0.1:9876"

// Options 是启动参数。零值可用：Addr 为空时用 DefaultAddr。
type Options struct {
	// Addr 监听地址；空则用 DefaultAddr。桌面壳应传 "127.0.0.1:0"（系统分配空闲端口）。
	Addr string
	// UIDir 外部 UI 目录（排障/便携场景，优先级最高）；
	// 空则依次探测 exe 同目录 ui/dist（便携分发）、内嵌 UI。
	UIDir string
	// Dev 开发模式：放行 vite dev server 的跨域请求，配合 npm run dev 使用。
	Dev bool
	// DataDir 数据目录（--data-dir）；PORTABLE 时忽略。
	DataDir string
	// Portable 用可执行文件同目录作数据目录（--portable）。
	Portable bool
	// AdoptLegacyDB 目标库不存在时，从旧默认用户目录复制一份库过来（桌面壳升级用）。
	AdoptLegacyDB bool
	// Token 覆盖访问令牌（测试/嵌入式场景）；空则每次启动随机生成。
	Token string
	// AutoMigrate 启动时自动探测旧库并导入（仅在尚无迁移标记时；桌面形态默认开）。
	AutoMigrate bool
	// MigrateFrom 显式指定旧库文件（最高优先级，配合 AutoMigrate 或单独使用）。
	MigrateFrom string
	// ForceLogin 强制密码登录（即使只绑回环；serve --force-login 用，§8.11）。
	ForceLogin bool
	// Debug 调试模式：启用 httpx 原始报文日志（等价 ASPARTAME_HTTP_DEBUG=1），
	// 调用方负责把 slog 级别调到 Debug（serve --debug / 桌面 --debug 已接好）。
	Debug bool
	// ResetPassword 启动时清除已存登录密码并重新初始化（锁死自救）。
	ResetPassword bool
	// InitPassword 首次登录密码；空则再读环境变量 ASPARTAME_PASSWORD，仍为空则随机生成并打印一次。
	InitPassword string
	// Version/Commit/Date 构建信息，`/api/version` 与日志用（由 -ldflags -X 注入）。
	Version string
	Commit  string
	Date    string
	// EnableLocalTerminal 启用本机终端（serve --enable-local-terminal；仅 Linux 生效）。
	EnableLocalTerminal bool
	// UpdateURL 自动更新源（serve --update-url）；空则用设置页保存的地址。
	UpdateURL string
	// Desktop 桌面壳（Win/Mac 客户端）标记：不是「平台」，
	// 不同步生成平台密钥、界面不提供「复制同步配置」。
	Desktop bool

	// RememberPort 为真且 Addr 端口为 0 时：优先复用数据目录记录的上次端口，
	// 被占用再回退随机端口。桌面壳用它稳定 origin —— localStorage 按 origin
	// （含端口）隔离，端口每次都变会导致界面偏好（笔记/侧栏/会话恢复）永远丢。
	RememberPort bool
}

// Instance 是一个已启动的 Aspartame 实例。
type Instance struct {
	api   *api.Server
	store *store.Store
	cfg   config.Config
	addr  string // 实际监听地址（host:port，端口可能由系统分配）
	base  string // 实际监听地址的 http:// URL
}

// SetWindowController 注入桌面窗口控制（桌面壳在窗口创建后调用）。
// Web/服务版不调用即可，界面不会显示自定义窗口按钮。
func (i *Instance) SetWindowController(c api.WindowController) {
	if i != nil && i.api != nil {
		i.api.SetWindowController(c)
	}
}

// Start 启动本地服务（非阻塞）。ctx 取消时服务自动优雅关闭。
func Start(ctx context.Context, opts Options) (*Instance, error) {
	if opts.Addr == "" {
		opts.Addr = DefaultAddr
	}
	if opts.UIDir == "" {
		opts.UIDir = detectPortableUI()
	}
	// 首次登录密码：显式参数 → 环境变量 ASPARTAME_PASSWORD（systemd/容器友好）。
	if opts.InitPassword == "" {
		opts.InitPassword = os.Getenv("ASPARTAME_PASSWORD")
	}

	// 1) 数据目录与本地库
	cfg, err := config.Resolve(config.Options{DataDir: opts.DataDir, Portable: opts.Portable})
	if err != nil {
		return nil, err
	}
	if err := cfg.EnsureDirs(); err != nil {
		return nil, err
	}
	if opts.AdoptLegacyDB {
		if ok, err := cfg.AdoptLegacyDB(); err != nil {
			slog.Warn("旧默认目录数据接管失败（不影响启动）", "err", err)
		} else if ok {
			slog.Info("已把旧默认目录的数据库迁到新的数据目录", "dir", cfg.DataDir, "db", cfg.DBPath)
		}
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return nil, err
	}
	slog.Info("数据目录就绪", "dir", cfg.DataDir, "db", cfg.DBPath, "portable", cfg.Portable)

	// 1.5) 旧库迁移（可选）：只在参数要求时做；已有迁移标记时跳过。
	if opts.AutoMigrate || opts.MigrateFrom != "" {
		if err := migrateOnStartup(ctx, st, cfg, opts); err != nil {
			slog.Warn("旧库迁移未完成（不影响启动）", "err", err)
		}
	}

	// 2) 业务引擎（Stage 3 起接入 HTTP 层：测试连接 / 同步出站动作）。
	// dispatcher 依赖 RSA 密钥表：启动时装载一次，新增/删除密钥后再热加载。
	if opts.Debug {
		// httpx.New 在 engine.New 里创建，调试开关必须在这之前打开。
		_ = os.Setenv("ASPARTAME_HTTP_DEBUG", "1")
	}
	eng := engine.New(st)
	if err := eng.LoadRSAKeys(ctx); err != nil {
		slog.Warn("RSA 密钥装载失败（相关加密器不可用，其余功能不受影响）", "err", err)
	}

	// 3) HTTP 服务
	srv, err := api.New(api.Options{
		Version:             opts.Version,
		Commit:              opts.Commit,
		Date:                opts.Date,
		UIDir:               opts.UIDir,
		Dev:                 opts.Dev,
		Addr:                opts.Addr,
		DataDir:             cfg.DataDir,
		Token:               opts.Token,
		Store:               st,
		Engine:              eng,
		ForceLogin:          opts.ForceLogin,
		ResetPassword:       opts.ResetPassword,
		InitPassword:        opts.InitPassword,
		EnableLocalTerminal: opts.EnableLocalTerminal,
		UpdateURL:           opts.UpdateURL,
		Desktop:             opts.Desktop,
	})
	if err != nil {
		_ = st.Close()
		return nil, err
	}

	ln, err := listenLocal(opts.Addr, cfg.DataDir, opts.RememberPort)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("监听 %s 失败: %w", opts.Addr, err)
	}

	in := &Instance{api: srv, store: st, cfg: cfg,
		addr: ln.Addr().String(), base: "http://" + ln.Addr().String()}
	srv.Serve(ctx, ln)
	return in, nil
}

// listenLocal 监听本地地址；RememberPort 开启且端口为 0 时优先复用上次端口并写回记录。
func listenLocal(addr, dataDir string, remember bool) (net.Listener, error) {
	if !remember {
		return net.Listen("tcp", addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port != "0" || dataDir == "" {
		return net.Listen("tcp", addr)
	}
	portFile := filepath.Join(dataDir, "ui-port")
	if raw, err := os.ReadFile(portFile); err == nil {
		if p, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && p > 0 && p <= 65535 {
			if ln, lerr := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(p))); lerr == nil {
				return ln, nil
			}
		}
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if tcp, ok := ln.Addr().(*net.TCPAddr); ok {
		_ = os.WriteFile(portFile, []byte(strconv.Itoa(tcp.Port)), 0o644)
	}
	return ln, nil
}

// BaseURL 返回实际监听地址（如 http://127.0.0.1:43121）。
// 桌面壳用它拼窗口 URL（端口为系统分配，不能写死）。
func (in *Instance) BaseURL() string { return in.base }

// Addr 返回实际监听地址（host:port）。Addr 传 ":0" 时这里是系统分配后的真实端口。
func (in *Instance) Addr() string { return in.addr }

// Token 返回本次启动的一次性访问令牌。桌面壳把它拼进窗口 URL（?t=…），不要写日志。
func (in *Instance) Token() string { return in.api.Token() }

// LoginRequired 报告服务是否处于强制密码登录模式（serve 绑非回环 / --force-login）。
func (in *Instance) LoginRequired() bool { return in.api.LoginRequired() }

// InitialPassword 返回首次启动生成的随机登录密码（非该情形时为空串）；
// 调用方只在终端打印一次，不要写日志。
func (in *Instance) InitialPassword() string { return in.api.InitialPassword() }

// DataDir 返回数据目录（迁移引导/日志提示用）。
func (in *Instance) DataDir() string { return in.cfg.DataDir }

// SplashSettings 返回启动画面配置（GL4）：桌面壳在开窗前调用，决定是否显示启动画面与图片路径。
// 读取失败时回落默认值（开 + /icons/manic.jpg），对齐 Java `AppSettings` 缺省行为。
func (in *Instance) SplashSettings() (enabled bool, imagePath string) {
	st, err := in.store.LoadSettings(context.Background())
	if err != nil {
		d := model.DefaultSettings()
		return d.SplashEnabled, d.SplashImagePath
	}
	return st.SplashEnabled, st.SplashImagePath
}

// DarkMode 返回当前主题是否为暗色（settings.dark_mode）。
// 桌面壳用它同步 Windows 原生标题栏：网页切换主题后标题栏也能跟着变。
// 读取失败时按暗色处理，与前端默认主题保持一致。
func (in *Instance) DarkMode() bool {
	st, err := in.store.LoadSettings(context.Background())
	if err != nil {
		return true
	}
	return st.DarkMode
}

// DBPath 返回本地库文件路径。
func (in *Instance) DBPath() string { return in.cfg.DBPath }

// Shutdown 优雅关闭（幂等）：HTTP → 本地库。
func (in *Instance) Shutdown(ctx context.Context) error {
	httpErr := in.api.Shutdown(ctx)
	dbErr := in.store.Close()
	if httpErr != nil {
		return httpErr
	}
	return dbErr
}

// detectPortableUI 在可执行文件旁边找 ui/dist（便携分发：exe + ui/ 同目录）。
// 找不到返回空串，由 api 层回落到内嵌 UI。
func detectPortableUI() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	dir := filepath.Dir(exe)
	for _, c := range []string{
		filepath.Join(dir, "ui", "dist"),
		filepath.Join(dir, "ui"),
	} {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			return c
		}
	}
	return ""
}

// migrateOnStartup 执行启动期迁移：
//   - 已有迁移标记 → 直接跳过（幂等，避免每次启动重复扫描）；
//   - MigrateFrom 指定了文件 → 只导入它；
//   - 否则扫描 数据目录 / exe 目录 / 当前目录，导入所有"含卡片的主库"。
//
// 旧库只读 + 先备份，失败只记日志，绝不阻断启动（master-plan §8.9）。
func migrateOnStartup(ctx context.Context, st *store.Store, cfg config.Config, opts Options) error {
	if ok, marker, err := st.Migrated(ctx); err != nil {
		return err
	} else if ok {
		slog.Info("旧库迁移：已有标记，跳过", "marker", marker)
		return nil
	}

	var sources []store.LegacySource
	if opts.MigrateFrom != "" {
		src, err := store.InspectLegacy(ctx, opts.MigrateFrom)
		if err != nil {
			return err
		}
		sources = []store.LegacySource{src}
	} else {
		dirs := []string{cfg.DataDir}
		if exe, err := os.Executable(); err == nil {
			dirs = append(dirs, filepath.Dir(exe))
		}
		if cwd, err := os.Getwd(); err == nil {
			dirs = append(dirs, cwd)
		}
		sources = store.ScanLegacy(ctx, st.Path(), dirs)
	}

	imported := 0
	for _, src := range sources {
		// 自动迁移只导入"含卡片的主库"：工作台连接库/空库留给显式操作（aspartame migrate）。
		if src.Kind != "main" || src.CardTotal == 0 {
			continue
		}
		sum, err := st.ImportLegacy(ctx, src)
		if err != nil {
			return err
		}
		imported++
		slog.Info("旧库迁移：已导入", "source", src.Path, "backup", sum.Backup,
			"cards", sum.Counts["aspartames"], "counts", sum.Counts)
	}
	if imported == 0 {
		slog.Info("旧库迁移：没有发现可自动导入的旧库（可用 aspartame migrate 手动处理）")
	}
	return nil
}
