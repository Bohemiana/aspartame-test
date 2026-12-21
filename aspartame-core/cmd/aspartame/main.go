// Command aspartame 是 Aspartame 的 CLI 入口（服务形态）。
//
// 职责边界：
//   - Linux 上它就是"Web 版"本身：`aspartame serve` 起 HTTP 服务，浏览器访问，无 GUI 依赖；
//   - 桌面形态（Windows/macOS）不经过本命令：Wails 壳直接 import 根包调 aspartame.Start；
//   - `migrate` 子命令做旧库探测/导入（无 GUI 场景与排障用）。
//
// 构建信息（version/commit/date）由 -ldflags -X 注入，见 scripts/build-*.sh。
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"aspartame"
	"aspartame/internal/config"
	"aspartame/internal/store"
)

// 构建信息：由 -ldflags -X main.version=... 注入（go run / go build 不带时为默认值）。
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

const usage = `Aspartame —— webshell 管理工具（Web 版）

快速开始：
  ./aspartame                        启动面板（默认 http://127.0.0.1:9876，Ctrl+C 停止）
  ./aspartame --addr 0.0.0.0:9876    对外监听（自动启用密码登录，首次密码打印在终端）
  ./aspartame -dev                   开发模式（127.0.0.1:7717，配合 vite dev server）

命令（直接运行 ./aspartame 等价于 serve）：
  serve      启动 HTTP 服务
  probe      测试卡片连接（--name <卡片>；或内联 --url <url> --type <PHP|JSP|ASP|ASPX|ASHX|ASMX>）
  exec       在卡片上执行命令（--name <卡片> --cmd <命令>）
  speed      实测上传吞吐与块大小上限（--name <卡片>）
  migrate    探测/导入旧 Java 版数据库（--import 才执行导入）
  version    版本信息
  help       本帮助

serve 参数：
  --addr <host:port>        监听地址（默认 127.0.0.1:9876）
  --data-dir <path>         数据目录（默认 = 程序所在目录；db/logs/tools 都放这里）
  --portable                用程序所在目录当数据目录（Linux 默认即如此）
  --print-token             打印完整访问令牌（默认掩码）
  --quiet                   不写日志文件
  --force-login             强制密码登录（反代/测试）
  --reset-password          忘记密码时重置（可配 ASPARTAME_PASSWORD）
  --migrate                 启动时自动导入旧 Java 版数据库
  --migrate-from <旧库路径>  指定旧库并导入
  --ui-dir <path>           用外部 UI 目录（排障）
  --debug                   调试日志（HTTP 原始报文等）
  --enable-local-terminal   启用本机 Linux 终端（危险，仅可信环境）
  --update-url <url>        自动更新清单地址

示例：
  ./aspartame                                    直接启动，浏览器开 http://127.0.0.1:9876
  ./aspartame --addr 0.0.0.0:9876 --print-token  服务器上用；登录后右上角可改密码
  ./aspartame probe --url http://x/shell.aspx --type ASPX --password pwd
`

func main() {
	// 无参数 = 直接启动服务（最常用路径）；要看帮助用 ./aspartame help。
	if len(os.Args) < 2 {
		os.Exit(runServe(nil))
	}
	switch os.Args[1] {
	case "serve":
		os.Exit(runServe(os.Args[2:]))
	case "migrate":
		os.Exit(runMigrate(os.Args[2:]))
	case "probe":
		os.Exit(runProbe(os.Args[2:]))
	case "exec":
		os.Exit(runExec(os.Args[2:]))
	case "speed":
		os.Exit(runSpeed(os.Args[2:]))
	case "version", "--version", "-v":
		os.Exit(runVersion())
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		// 顶层直接给 serve 的参数也照常工作：./aspartame -dev / --addr ...
		if strings.HasPrefix(os.Args[1], "-") {
			os.Exit(runServe(os.Args[1:]))
		}
		fmt.Fprintf(os.Stderr, "未知命令 %q；直接运行 ./aspartame 启动服务，./aspartame help 查看帮助\n", os.Args[1])
		os.Exit(2)
	}
}

func runVersion() int {
	fmt.Printf("aspartame %s\n", version)
	fmt.Printf("  commit:   %s\n", commit)
	fmt.Printf("  built:    %s\n", date)
	fmt.Printf("  go:       %s\n", runtime.Version())
	fmt.Printf("  platform: %s/%s\n", runtime.GOOS, runtime.GOARCH)
	return 0
}

// envDebug 读 ASPARTAME_HTTP_DEBUG / ASPARTAME_DEBUG（1/true/on/yes）。
// 桌面与 serve 共用同一口径；env 在 Start 前设置也能生效。
func envDebug() bool {
	for _, k := range []string{"ASPARTAME_HTTP_DEBUG", "ASPARTAME_DEBUG"} {
		switch strings.ToLower(strings.TrimSpace(os.Getenv(k))) {
		case "1", "true", "on", "yes":
			return true
		}
	}
	return false
}

// logLevel 把调试开关映射成 slog 级别。
func logLevel(debugOn bool) slog.Level {
	if debugOn {
		return slog.LevelDebug
	}
	return slog.LevelInfo
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "", "监听地址（默认 127.0.0.1:9876；--dev 时 127.0.0.1:7717）")
	dev := fs.Bool("dev", false, "开发模式：默认端口 7717，放行 vite(5173) 跨域")
	uiDir := fs.String("ui-dir", "", "外部 UI 产物目录（排障/便携；默认内嵌 UI）")
	dataDir := fs.String("data-dir", "", "数据目录（默认用户配置目录下的 Aspartame）")
	portable := fs.Bool("portable", false, "用可执行文件同目录当数据目录")
	printToken := fs.Bool("print-token", false, "在终端打印完整访问令牌（默认掩码）")
	quiet := fs.Bool("quiet", false, "不写日志文件")
	migrate := fs.Bool("migrate", false, "启动时自动探测并导入旧 Java 版数据库（首次先备份）")
	migrateFrom := fs.String("migrate-from", "", "指定旧库文件并在启动时导入它")
	forceLogin := fs.Bool("force-login", false, "强制密码登录（默认仅绑非回环时启用；反代/测试用）")
	resetPassword := fs.Bool("reset-password", false, "清除已存登录密码并重新初始化（锁死自救；配合 ASPARTAME_PASSWORD）")
	debug := fs.Bool("debug", false, "调试日志（HTTP 原始报文 + 终端/命令执行明细；等价 ASPARTAME_HTTP_DEBUG=1）")
	enableLocalTerm := fs.Bool("enable-local-terminal", false, "启用本机 Linux 终端（默认关闭；仅 Linux）")
	updateURL := fs.String("update-url", "", "自动更新清单地址（update.json）")
	_ = fs.Parse(args)

	// Linux 服务版默认便携：数据目录 = 程序所在目录（db/logs/tools/updates 都在这里），
	// 与桌面版语义一致；显式 --data-dir 优先。
	if runtime.GOOS == "linux" && *dataDir == "" {
		*portable = true
	}

	if *enableLocalTerm {
		fmt.Fprintln(os.Stderr, "警告：本机终端已启用——任何可登录本服务的用户都能以当前系统用户身份执行命令，请仅在可信环境使用。")
	}

	// 调试开关：--debug 或环境变量（desktop/serve 同一口径）。
	// 开发构建（version=dev）默认开启，发布版仍由显式开关控制。
	debugOn := *debug || envDebug() || version == "dev"

	// 端口绝不写死在这里：非 --dev 用 DefaultAddr，--dev 用 vite 代理目标 7717。
	if *addr == "" {
		if *dev {
			*addr = "127.0.0.1:7717"
		} else {
			*addr = aspartame.DefaultAddr
		}
	}

	// 日志：前台看 stderr；服务模式默认同时落盘（logs/aspartame.log，5MB 轮转）。
	cfg, err := config.Resolve(config.Options{DataDir: *dataDir, Portable: *portable})
	if err != nil {
		fmt.Fprintf(os.Stderr, "aspartame: %v\n", err)
		return 1
	}
	if !*quiet {
		if err := cfg.EnsureDirs(); err != nil {
			fmt.Fprintf(os.Stderr, "aspartame: %v\n", err)
			return 1
		}
	}
	closeLog, err := config.SetupLogging(cfg, config.LogOptions{
		ToStderr: true, ToFile: !*quiet, Level: logLevel(debugOn),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "aspartame: %v\n", err)
		return 1
	}
	defer closeLog()

	// Ctrl+C / SIGTERM → ctx 取消 → core 内部按序回收（HTTP → 隧道/DB）。
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	inst, err := aspartame.Start(ctx, aspartame.Options{
		Addr:        *addr,
		UIDir:       *uiDir,
		Dev:         *dev,
		DataDir:     *dataDir,
		Portable:    *portable,
		AutoMigrate: *migrate,
		// 未显式指定数据目录（便携默认）时，把旧位置 ~/.config/aspartame 的库接管过来，
		// 密码/卡片/平台密钥不丢；--data-dir 显式指定则不做任何搬运。
		AdoptLegacyDB:       *dataDir == "",
		MigrateFrom:         *migrateFrom,
		ForceLogin:          *forceLogin,
		ResetPassword:       *resetPassword,
		Debug:               debugOn,
		Version:             version,
		Commit:              commit,
		Date:                date,
		EnableLocalTerminal: *enableLocalTerm,
		UpdateURL:           *updateURL,
	})
	if err != nil {
		slog.Error("启动失败", "err", err)
		fmt.Fprintf(os.Stderr, "aspartame: %v\n", err)
		return 1
	}

	webURL := browserURL(inst.BaseURL())
	fmt.Printf("Aspartame %s 已启动：%s\n", version, webURL)
	fmt.Printf("数据目录：%s\n", inst.DataDir())
	if inst.LoginRequired() {
		fmt.Println("鉴权模式：密码登录（强）—— 只绑回环时默认不需要，绑非回环 / --force-login 时启用")
		if pw := inst.InitialPassword(); pw != "" {
			fmt.Printf("首次登录密码：%s\n", pw)
			fmt.Println("（仅本次显示；登录后在右上角「登录与安全」里修改）")
		} else {
			fmt.Println("登录密码：已存在（遗忘就加 --reset-password 重新初始化）")
		}
		fmt.Printf("浏览器打开：%s\n", webURL)
	} else {
		if *printToken {
			fmt.Printf("访问令牌：%s\n", inst.Token())
			fmt.Printf("浏览器直开：%s/?t=%s\n", webURL, inst.Token())
		} else {
			fmt.Printf("访问令牌：%s（默认掩码；需要直开浏览器请加 --print-token）\n", mask(inst.Token()))
		}
	}
	if !isLoopback(*addr) {
		fmt.Println("⚠ 已绑定非回环地址：请仅在可信内网/VPN 使用，并建议在前面配一层反代 TLS。")
	}
	if *dev {
		fmt.Println("开发模式：vite dev server 请另开终端运行（cd aspartame-ui && npm run dev），浏览器访问 http://localhost:5173")
	}
	fmt.Println("按 Ctrl+C 退出")

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := inst.Shutdown(shutdownCtx); err != nil {
		slog.Error("关闭时出错", "err", err)
		return 1
	}
	fmt.Println("已退出")
	return 0
}

// runMigrate 探测/导入旧 Java 版数据库（只读拷贝 + 备份）。
func runMigrate(args []string) int {
	fs := flag.NewFlagSet("migrate", flag.ExitOnError)
	from := fs.String("from", "", "指定旧库路径（默认自动探测数据目录/exe 目录/当前目录）")
	doImport := fs.Bool("import", false, "真的执行导入（默认只预览）")
	dataDir := fs.String("data-dir", "", "新库所在数据目录")
	portable := fs.Bool("portable", false, "用可执行文件同目录当数据目录")
	_ = fs.Parse(args)

	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	ctx := context.Background()

	cfg, err := config.Resolve(config.Options{DataDir: *dataDir, Portable: *portable})
	if err != nil {
		fmt.Fprintf(os.Stderr, "aspartame: %v\n", err)
		return 1
	}
	if err := cfg.EnsureDirs(); err != nil {
		fmt.Fprintf(os.Stderr, "aspartame: %v\n", err)
		return 1
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aspartame: %v\n", err)
		return 1
	}
	defer st.Close()

	fmt.Printf("新库：%s\n", st.Path())
	if ok, marker, _ := st.Migrated(ctx); ok {
		fmt.Printf("提示：本库已有迁移标记，重复导入是幂等的。标记内容：%s\n", marker)
	}

	var dirs []string
	if *from != "" {
		dirs = append(dirs, dirOf(*from))
	}
	dirs = append(dirs, cfg.DataDir)
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, dirOf(exe))
	}
	if cwd, err := os.Getwd(); err == nil {
		dirs = append(dirs, cwd)
	}

	sources := store.ScanLegacy(ctx, st.Path(), dirs)
	if *from != "" {
		// 指定了具体文件时，把该文件对应的探测结果放最前（其他保留供参考）
		sources = prioritize(sources, *from)
	}
	if len(sources) == 0 {
		fmt.Println("没有探测到旧 Java 版数据库（database.db / aspartame.db）。")
		return 0
	}

	for i, src := range sources {
		fmt.Printf("\n[%d] %s\n    类型：%s  大小：%d 字节  修改：%s\n", i+1, src.Path, kindName(src.Kind),
			src.Size, src.ModTime.Format("2006-01-02 15:04:05"))
		for _, t := range sortedKeys(src.Tables) {
			fmt.Printf("    %-22s %d 行\n", t+":", src.Tables[t])
		}
		for _, c := range src.Cards {
			fmt.Printf("    - %s\n", c.Display())
		}
		if src.CardTotal > len(src.Cards) {
			fmt.Printf("    … 共 %d 张卡片（预览只列前 %d 张）\n", src.CardTotal, len(src.Cards))
		}
	}

	if !*doImport {
		fmt.Println("\n预览结束。加 --import 执行导入（会先备份旧库，再按表复制进新库）。")
		return 0
	}

	for _, src := range sources {
		sum, err := st.ImportLegacy(ctx, src)
		if err != nil {
			fmt.Fprintf(os.Stderr, "导入失败 %s: %v\n", src.Path, err)
			return 1
		}
		fmt.Printf("\n已导入 %s\n  备份：%s\n", src.Path, sum.Backup)
		for _, t := range sortedKeys(sum.Counts) {
			fmt.Printf("  %-22s 新导入 %d 行（源 %d 行）\n", t+":", sum.Counts[t], sum.Scanned[t])
		}
	}
	fmt.Println("\n完成。旧库从未被写入；如需回退 Java 版，原库照用。")
	return 0
}

// ---- 小工具 ----

func mask(token string) string {
	if len(token) <= 4 {
		return "****"
	}
	return token[:4] + strings.Repeat("*", 8)
}

func isLoopback(addr string) bool {
	host := addr
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		host = addr[:i]
	}
	host = strings.Trim(host, "[]")
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

// browserURL 把监听地址换成浏览器能直接打开的地址：绑 0.0.0.0/[::] 时
// 用本机第一个非回环 IPv4 替换（没有就用 127.0.0.1），端口保持不变。
func browserURL(base string) string {
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	host := u.Hostname()
	if host != "" && host != "0.0.0.0" && host != "::" {
		return base
	}
	ip := firstLANIPv4()
	if ip == "" {
		ip = "127.0.0.1"
	}
	if port := u.Port(); port != "" {
		u.Host = net.JoinHostPort(ip, port)
	} else {
		u.Host = ip
	}
	return u.String()
}

func firstLANIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil {
				return ipnet.IP.String()
			}
		}
	}
	return ""
}

func kindName(kind string) string {
	switch kind {
	case "main":
		return "主库（卡片/设置/RSA/代理模板）"
	case "workbench":
		return "数据库工作台连接库"
	default:
		return kind
	}
}

func dirOf(path string) string {
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		return path[:i]
	}
	return "."
}

func prioritize(list []store.LegacySource, path string) []store.LegacySource {
	for i, src := range list {
		if src.Path == path {
			out := append([]store.LegacySource{src}, list[:i]...)
			return append(out, list[i+1:]...)
		}
	}
	return list
}

func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
