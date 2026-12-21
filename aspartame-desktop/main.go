// Command aspartame-desktop 是 Aspartame 的 Wails v3 桌面壳（Windows / macOS）。
//
// 它只做三件事（master-plan §4.3）：
//  1. 在进程内启动同一份 Go 服务（根包 aspartame，监听 127.0.0.1:0，端口由系统分配、绝不写死）；
//  2. 用系统 WebView 打开它托管的地址（Windows=WebView2，macOS=WKWebView）；
//  3. 系统级细节：单实例、暗色标题栏、日志落盘（GUI 无控制台）、优雅退出。
//
// 硬约束：
//   - Linux 服务版（=Web 版）不编译本目录：用 cmd/aspartame serve，不依赖 webkit2gtk/cgo；
//   - Windows 无 cgo，可在任意平台交叉编译（见 ../aspartame-core/scripts/build-windows.sh）；
//   - macOS 需要 cgo + Cocoa，必须在 Mac 上构建（master-plan §8.10）。
package main

import (
	"context"
	_ "embed"
	"flag"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	"aspartame"
)

// appIcon 窗口/任务栏图标（Java 桌面版同样用 icons/manic.jpg 作 Stage 图标）。
// 资源管理器里的 exe 图标由同目录的 rsrc_windows_amd64.syso 提供（scripts/build-windows.sh 生成）。
//
//go:embed icon.png
var appIcon []byte

// 构建信息：由 -ldflags -X main.version=... 注入（见 ../aspartame-core/scripts/build-windows.sh）。
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:0", "本地服务监听地址（默认系统分配空闲端口）")
	uiDir := flag.String("ui-dir", "", "外部 UI 目录（排障/便携；默认内嵌 UI）")
	dataDir := flag.String("data-dir", "", "数据目录（默认：发布版=exe 同目录；开发版=当前工作目录）")
	portable := flag.Bool("portable", version != "dev", "用可执行文件同目录当数据目录（发布版默认开启；开发版默认当前工作目录）")
	migrateFrom := flag.String("migrate-from", "", "启动时导入指定的旧库文件（database.db/aspartame.db）")
	noMigrate := flag.Bool("no-migrate", false, "关闭启动时的旧库自动迁移")
	debug := flag.Bool("debug", false, "调试日志（HTTP 原始报文 + 终端/命令执行明细；等价 ASPARTAME_HTTP_DEBUG=1）")
	flag.Parse()
	explicitDataDir := *dataDir != ""

	// 数据目录策略（产品要求：数据库跟着程序走）：
	//   - 显式 --data-dir 优先；
	//   - 开发构建（GoLand / go run 的 exe 在临时目录）用当前工作目录，避免每次重建丢库；
	//   - 发布构建用 exe 同目录（--portable 默认开启）。
	if *dataDir == "" && !*portable && version == "dev" {
		*dataDir = "."
	}

	setupLogFile()

	// 调试开关：--debug 或环境变量；开发构建（GoLand 的 version=dev）默认开启，x1
	// 发布版仍只由 --debug / 环境变量控制。配置文件日志里能看到 HTTP/终端明细。
	debugOn := *debug || envDebug() || version == "dev"
	if debugOn {
		slog.SetDefault(slog.New(slog.NewTextHandler(log.Writer(), &slog.HandlerOptions{Level: slog.LevelDebug})))
		slog.Info("desktop: 调试日志已开启（写入 aspartame-desktop.log）")
	}

	// ctx 就是整个核心的生命周期：窗口关闭 → cancel → core 按序回收（HTTP → 后续 Stage 的隧道/DB）。
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	inst, err := aspartame.Start(ctx, aspartame.Options{
		Addr:          *addr,
		UIDir:         *uiDir,
		DataDir:       *dataDir,
		Portable:      *portable,
		AutoMigrate:   !*noMigrate,
		MigrateFrom:   *migrateFrom,
		Debug:         debugOn,
		Version:       version,
		Commit:        commit,
		Date:          date,
		AdoptLegacyDB: !explicitDataDir,
		Desktop:       true,
		// 默认随机端口时复用上次端口：稳定 origin 才能让界面偏好跨启动保留。
		RememberPort: *addr == "127.0.0.1:0",
	})
	if err != nil {
		log.Fatalf("desktop: 本地服务启动失败: %v", err)
	}
	// 日志里只写 base URL（不含令牌）；令牌只进窗口 URL（master-plan §8.12 第 8 条）。
	log.Printf("desktop: 本地服务 %s（version=%s dataDir=%s db=%s）",
		inst.BaseURL(), version, inst.DataDir(), inst.DBPath())

	// 第二次启动（单实例）→ 唤醒已有窗口；回调在 App 初始化期间注册，先留一个信号通道。
	focusCh := make(chan struct{}, 1)

	darkMode := inst.DarkMode()
	winTheme := application.Light
	winBg := application.NewRGB(0xf5, 0xf4, 0xf0)
	if darkMode {
		winTheme = application.Dark
		winBg = application.NewRGB(0x1c, 0x1b, 0x19)
	}

	wailsApp := application.New(application.Options{
		Name:        "Aspartame",
		Description: "Aspartame —— webshell 管理工具",
		Icon:        appIcon,
		LogLevel:    slog.LevelInfo,
		Mac: application.MacOptions{
			// 关闭窗口只是收进托盘，不退出应用
			ApplicationShouldTerminateAfterLastWindowClosed: false,
		},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: "com.aspartame.desktop",
			OnSecondInstanceLaunch: func(application.SecondInstanceData) {
				// 第二次启动：把已有窗口叫回前台（窗口可能已收进托盘）
				select {
				case focusCh <- struct{}{}:
				default:
				}
			},
		},
	})

	// GL4：启动动画内嵌在主窗口里（index.html 的启动骨架 + GET /api/settings/splash-image），
	// 由网页把自定义启动图（GIF 可动）放进工具窗口框内展示，不再单开「裸图片」无边框窗。
	// settings.splash_enabled=false 时给 URL 带 splash=0，让网页跳过启动骨架。
	splashEnabled, _ := inst.SplashSettings()
	log.Printf("desktop: 启动画面 enabled=%v（内嵌主窗）", splashEnabled)

	mainURL := inst.BaseURL() + "/?t=" + inst.Token()
	if !splashEnabled {
		mainURL += "&splash=0"
	}
	// 窗口先以隐藏状态创建：Wails 在 Run() 之前 Screen 管理器还没初始化，
	// 这里拿不到工作区；等 ApplicationStarted 后再按屏幕工作区调整尺寸/位置，
	// 避免 1440×920 在小屏上被居中到屏幕外（原生标题栏跑到屏幕上方）。
	mainWin := wailsApp.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:            "Aspartame",
		Width:            1440,
		Height:           920,
		MinWidth:         960,
		MinHeight:        620,
		URL:              mainURL,
		Hidden:           true,
		BackgroundColour: winBg,
		// Windows 使用网页内的自定义标题栏（最小化/最大化/关闭由界面绘制）；
		// macOS 保持 hidden-inset（原生红绿灯），其它平台维持系统标题栏。
		Frameless: runtime.GOOS == "windows",
		// 去掉 WebView2 默认右键菜单（刷新/另存为/检查等）；右键交互由前端统一接管。
		DefaultContextMenuDisabled: true,
		Mac: application.MacWindow{
			TitleBar:                application.MacTitleBarHiddenInset,
			Backdrop:                application.MacBackdropNormal,
			InvisibleTitleBarHeight: 44,
		},
		Windows: application.WindowsWindow{
			Theme: winTheme,
			// 让 WebView2 原生识别网页标题栏的 app-region: drag（否则无边框窗口拖不动）。
			NonClientRegionSupport: true,
		},
	})

	// 网页标题栏的最小化/最大化/关闭通过 /api/desktop/window 桥接到这里。
	inst.SetWindowController(wailsWindowCtl{win: mainWin})

	// 点关闭按钮 → 收进托盘（除非是托盘菜单里的「退出」）。桌面壳常驻后台，
	// 隧道/传输不因误关窗口而中断。
	var quitting atomic.Bool
	mainWin.OnWindowEvent(events.Common.WindowClosing, func(e *application.WindowEvent) {
		if quitting.Load() {
			return
		}
		e.Cancel()
		mainWin.Hide()
	})

	// 网页里切换明暗主题时，同步 Windows 原生标题栏；否则标题栏会一直停在启动时的颜色。
	go watchTitleBarTheme(ctx, mainWin, inst)

	// 把主窗限制在当前屏幕工作区内并居中（窗口实现就绪后调用）。
	fitMainWindow := func() {
		s := wailsApp.Screen.GetPrimary()
		if s == nil {
			return
		}
		w, h := initialWindowSize(s)
		mainWin.SetSize(w, h)
		x := s.WorkArea.X + (s.WorkArea.Width-w)/2
		y := s.WorkArea.Y + (s.WorkArea.Height-h)/2
		mainWin.SetPosition(x, y)
		// 窗口实现就绪后再刷一次标题栏主题：创建阶段 NativeWindow() 可能还是 nil。
		applyTitleBarTheme(mainWin, inst.DarkMode())
		log.Printf("desktop: 窗口适配工作区 %dx%d → %dx%d @ %d,%d",
			s.WorkArea.Width, s.WorkArea.Height, w, h, x, y)
	}

	var shown atomic.Bool
	showMain := func() {
		if !shown.CompareAndSwap(false, true) {
			return
		}
		fitMainWindow()
		mainWin.Show()
		mainWin.Focus()
	}

	// ApplicationStarted 之后窗口/屏幕管理器才真正就绪，此时再做尺寸与主题同步。
	wailsApp.Event.OnApplicationEvent(events.Common.ApplicationStarted, func(*application.ApplicationEvent) {
		go func() {
			fitMainWindow()
			showMain()
		}()
	})
	// 兜底：若平台侧没有派发 ApplicationStarted，5s 后无论如何显示主窗（只显示一次）。
	go func() {
		time.Sleep(5 * time.Second)
		showMain()
	}()

	// ---- 系统托盘：显示主窗 / 开机自启 / 退出 ----
	showFromTray := func() {
		if !shown.Load() {
			showMain()
			return
		}
		mainWin.Show()
		if mainWin.IsMinimised() {
			mainWin.UnMinimise()
		}
		mainWin.Focus()
	}
	go func() {
		for range focusCh {
			showFromTray()
		}
	}()

	tray := wailsApp.SystemTray.New()
	tray.SetIcon(appIcon)
	tray.SetTooltip("Aspartame")
	tray.OnClick(showFromTray)
	tray.OnDoubleClick(showFromTray)

	trayMenu := application.NewMenu()
	trayMenu.Add("显示主窗口").OnClick(func(*application.Context) { showFromTray() })
	autoItem := trayMenu.AddCheckbox("开机自启", false)
	if on, err := wailsApp.Autostart.IsEnabled(); err == nil && on {
		autoItem.SetChecked(true)
	}
	autoItem.OnClick(func(*application.Context) { toggleAutostart(wailsApp, autoItem) })
	trayMenu.AddSeparator()
	trayMenu.Add("退出").OnClick(func(*application.Context) {
		quitting.Store(true)
		wailsApp.Quit()
	})
	tray.SetMenu(trayMenu)

	go func() {
		<-wailsApp.Context().Done()
		cancel()
		shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancelShutdown()
		_ = inst.Shutdown(shutdownCtx)
	}()

	log.Printf("desktop: 窗口已创建")
	if err := wailsApp.Run(); err != nil {
		log.Fatalf("desktop: %v", err)
	}
}

// toggleAutostart 切换开机自启并同步勾选状态（失败时保持原状并记日志）。
func toggleAutostart(app *application.App, item *application.MenuItem) {
	on, err := app.Autostart.IsEnabled()
	if err == nil {
		if on {
			err = app.Autostart.Disable()
		} else {
			err = app.Autostart.Enable()
		}
	}
	if err != nil {
		log.Printf("desktop: 切换开机自启失败: %v", err)
		return
	}
	item.SetChecked(!on)
	log.Printf("desktop: 开机自启已%s", map[bool]string{true: "关闭", false: "开启"}[on])
}

// initialWindowSize 返回不超过当前屏幕工作区的初始窗口尺寸。
// Wails 默认把 1440×920 的窗口居中到工作区；小屏（如 1536×824）上会变成
// y 为负，原生标题栏被顶到屏幕外，用户看不到也拖不回来。
func initialWindowSize(s *application.Screen) (int, int) {
	const (
		defaultW = 1440
		defaultH = 920
		margin   = 24 // 四周留一点空，避免贴着任务栏/屏幕边缘
	)
	w, h := defaultW, defaultH
	if s != nil {
		if maxW := s.WorkArea.Width - margin; maxW > 0 && w > maxW {
			w = maxW
		}
		if maxH := s.WorkArea.Height - margin; maxH > 0 && h > maxH {
			h = maxH
		}
	}
	return w, h
}

// watchTitleBarTheme 轮询本地设置里的 dark_mode，变化时同步 Windows 原生标题栏。
// Wails v3 beta.31 没有运行时改标题栏主题的公开 API，这里用 DWM 属性直接改；
// 其他平台是空实现（macOS 的标题栏本来就由网页 TopBar 呈现，自动跟随主题）。
func watchTitleBarTheme(ctx context.Context, win *application.WebviewWindow, inst *aspartame.Instance) {
	dark := inst.DarkMode()
	applyTitleBarTheme(win, dark)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if d := inst.DarkMode(); d != dark {
				dark = d
				applyTitleBarTheme(win, dark)
			}
		}
	}
}

// envDebug 读 ASPARTAME_HTTP_DEBUG / ASPARTAME_DEBUG（1/true/on/yes）。
func envDebug() bool {
	for _, k := range []string{"ASPARTAME_HTTP_DEBUG", "ASPARTAME_DEBUG"} {
		switch strings.ToLower(strings.TrimSpace(os.Getenv(k))) {
		case "1", "true", "on", "yes":
			return true
		}
	}
	return false
}

// setupLogFile 把日志同时写到可执行文件旁边（GUI 构建没有控制台，
// "双击没反应"时可以直接打开 aspartame-desktop.log 定位）。
func setupLogFile() {
	open := func(path string) *os.File {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return nil
		}
		return f
	}

	// 开发构建（GoLand 的 version=dev）把日志放到当前工作目录，方便直接打开；
	// 发布版仍放在 exe 同目录（便携/单文件分发）。
	var logPath string
	var f *os.File
	if version == "dev" {
		if wd, err := os.Getwd(); err == nil {
			logPath = filepath.Join(wd, "aspartame-desktop.log")
			f = open(logPath)
		}
	}
	if f == nil {
		exe, err := os.Executable()
		if err != nil {
			return
		}
		logPath = filepath.Join(filepath.Dir(exe), "aspartame-desktop.log")
		if f = open(logPath); f == nil {
			return
		}
	}

	// f 放在前面：GUI 进程没有控制台时 os.Stderr 写入会失败，
	// io.MultiWriter 在第一个 writer 出错后就不再写后面的文件了。
	log.SetOutput(io.MultiWriter(f, os.Stderr))
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.Printf("---- 启动 pid=%d version=%s commit=%s date=%s log=%s ----", os.Getpid(), version, commit, date, logPath)
}

// wailsWindowCtl 把 Wails 窗口能力桥接给 HTTP API（网页标题栏按钮）。
type wailsWindowCtl struct{ win *application.WebviewWindow }

func (c wailsWindowCtl) Minimise()       { c.win.Minimise() }
func (c wailsWindowCtl) ToggleMaximise() { c.win.ToggleMaximise() }
func (c wailsWindowCtl) Close()          { c.win.Close() }
