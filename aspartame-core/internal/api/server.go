// Package api 是 Aspartame 的本地 HTTP 层：REST + 静态 UI + 中间件。
//
// 它只做传输层的事：路由、JSON 编解码、安全/日志中间件、静态资源托管（含 WebSocket，Stage 5 加入）；
// 业务逻辑一律放 internal/engine，本地存储放 internal/store。
//
// 安全模型（master-plan §8.12，Stage 1 落地）：只绑回环地址 + 一次性令牌 + Origin/Host 校验 + 无 CORS 头，
// 详见 auth.go 顶部注释；中间件链见本文件 middleware()。
package api

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"aspartame/internal/assets"
	"aspartame/internal/auth"
	"aspartame/internal/engine"
	"aspartame/internal/engine/agent"
	"aspartame/internal/engine/bindshell"
	"aspartame/internal/engine/encryptor"
	syncpkg "aspartame/internal/engine/sync"
	"aspartame/internal/httpx"
	"aspartame/internal/store"
)

// Options 是服务的静态配置（启动后不变）。
type Options struct {
	Version string // 构建版本号，/api/version 与 /api/health 用
	Commit  string
	Date    string
	UIDir   string // 外部 UI 目录（最高优先级）；空则用内嵌 UI
	Dev     bool   // 开发模式：放行 vite(5173) 跨域调试
	Addr    string // 监听地址（用于判定是否只绑回环，决定 Host 白名单严格程度）
	DataDir string // 数据目录（/api/migrate/sources 展示用）
	Token   string // 访问令牌；空则自动生成（测试/壳可注入）
	Store   *store.Store
	Engine  *engine.Engine // 业务引擎（/api/test、/api/sync/remote/* 用）；可为 nil（部分测试）

	// 以下为服务版强制登录（master-plan §8.11；绑非回环时自动开启，也可 --force-login 强制）。
	ForceLogin    bool          // 强制密码登录（即使只绑回环）
	ResetPassword bool          // 启动时清除已存密码并重新初始化（锁死自救）
	InitPassword  string        // 首次登录密码（ASPARTAME_PASSWORD）；空则随机生成并打印一次
	SessionTTL    time.Duration // 会话有效期；0 = 默认 12h（可被库中 serve_session_ttl_hours 覆盖）
	LoginMaxFails int           // 登录失败限速阈值；0 = 默认 5
	LoginWindow   time.Duration // 限速窗口；0 = 默认 1 分钟

	// EnableLocalTerminal 启用「运行 aspartame 的主机」本机终端（仅 Linux，默认关闭）。
	EnableLocalTerminal bool

	// UpdateURL 更新源（静态 update.json）；空则读取 app_kv 中由设置页保存的地址。
	UpdateURL string

	// Desktop 为真表示运行在桌面壳里（Win/Mac 客户端）：不是「平台」，
	// 不同步生成平台密钥、界面也不提供「复制同步配置」。
	Desktop bool
}

// Server 是进程内的本地 HTTP 服务。
type Server struct {
	opts         Options
	http         *http.Server
	started      time.Time
	ui           fs.FS    // 前端产物（磁盘目录或内嵌 FS），nil 表示不可用
	uiFrom       string   // 日志用：embedded / 磁盘路径 / unavailable
	uiMissing    []string // index.html 引用但 FS 中缺失的资源（非空时页面直接报错，避免无限转圈）
	token        string   // 本次启动的一次性访问令牌（只存内存）
	loopbackOnly bool     // 只绑回环时 Host 白名单严格生效
	desktop      bool     // 桌面壳（客户端角色）：不是平台，不生成/复制同步配置
	windowMu     sync.Mutex
	windowCtl    WindowController // 桌面壳注入的窗口控制（Web 模式为 nil）
	store        *store.Store
	engine       *engine.Engine      // 业务引擎（Stage 3 起注入；nil 时相关接口 503）
	verifier     *syncpkg.Verifier   // 同步服务端验签器（fail-closed）
	encReg       *encryptor.Registry // /api/encryptors 用（构建一次）
	syncHTTP     *httpx.Client       // 出站同步用的 HTTP 客户端（懒建）
	agentMgr     *agent.Manager      // Agent 隧道管理器（Stage 8；进程内单例）
	bindShell    *bindshell.Manager  // Bind Shell 框架（执行端未启用，只做计划/会话模型）

	// 提权任务（PEASS-ng）：jobId → 状态；只驻内存，服务重启后旧任务失效。
	privescMu   sync.Mutex
	privescJobs map[string]*privescJob

	// Potato 提权任务：jobId → 状态；同样只驻内存。
	potatoMu   sync.Mutex
	potatoJobs map[string]*potatoJob

	// 传输进度注册表：上传/下载等"文件在动"的操作在这里登记，UI 轮询 /api/transfers。
	transfers *transferHub

	// 工具上传：目录/条目写入 app_kv；OS 识别做短缓存，避免每次上传都跑远端命令。
	toolsMu   sync.Mutex
	osCacheMu sync.Mutex
	osCache   map[string]targetOSCacheEntry
	// osFail 记录探活失败的目标，短期不再重复探测（卡片 os 为空且 shell 已失效时避免每次操作都等超时）。
	osFail map[string]time.Time

	// 进程列表短缓存：杀软识别与进程面板共享同一次进程枚举（少一次隧道往返）。
	procMu    sync.Mutex
	procCache map[string]procCacheEntry

	// 域 / AD 攻击面短缓存：域收集、漏洞检查、自动发现结果按卡片复用，
	// 避免域攻击页在同一轮评估里重复执行委派/CA/主机查询。
	probeMu    sync.Mutex
	probeCache map[string]*cardProbeCacheEntry

	// 自动更新：已下载待安装的新版本（只驻内存）。
	updateMu sync.Mutex
	updateDL *updateDownloadState

	// 服务版强制登录（§8.11；loginMode 时 guard 走会话校验而非令牌）。
	loginMode       bool
	sessions        *auth.Sessions
	loginLimiter    *auth.Limiter
	authMu          sync.Mutex // 保护 passwordHash
	passwordHash    string
	initialPassword string // 首次生成时暂存，供终端打印一次；已有密码时为空
}

// New 组装路由与中间件（尚未监听）。
func New(opts Options) (*Server, error) {
	token := opts.Token
	if token == "" {
		var err error
		if token, err = NewToken(); err != nil {
			return nil, err
		}
	}

	s := &Server{
		opts:         opts,
		started:      time.Now(),
		token:        token,
		loopbackOnly: isLoopbackAddr(opts.Addr),
		desktop:      opts.Desktop,
		store:        opts.Store,
		engine:       opts.Engine,
		verifier:     syncpkg.NewVerifier(),
		encReg:       encryptor.NewRegistry(),
		agentMgr:     agent.NewManager(),
		bindShell:    bindshell.NewManager(nil),
		transfers:    newTransferHub(),
	}
	s.ui, s.uiFrom, s.uiMissing = resolveUI(opts.UIDir)

	// 强制登录模式（§8.11）：绑非回环自动开启；--force-login 可在回环下强制（反代/测试）。
	s.loginMode = opts.ForceLogin || !s.loopbackOnly
	if s.loginMode {
		if s.store == nil {
			return nil, errLoginModeNeedsStore
		}
		if err := s.initLogin(context.Background()); err != nil {
			return nil, err
		}
	}

	// 同步服务端密钥：环境变量优先，随后叠加库里保存的那把（app_kv.sync_key）；
	// 都没有时自动生成平台密钥，方便对端直接「从平台拉取」。
	s.verifier.LoadFromEnv()
	if s.store != nil {
		s.applyStoredSyncKey(context.Background())
		s.ensureAutoSyncKey(context.Background())
	}

	mux := http.NewServeMux()
	// 免鉴权（guard 里放行）
	mux.HandleFunc("GET /api/health", s.handleHealth)
	// 登录（服务版强制登录，§8.11；status/login 免会话，logout/password 需已登录）
	mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/auth/login", s.handleAuthLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleAuthLogout)
	mux.HandleFunc("POST /api/auth/password", s.handleAuthPassword)
	// 卡片
	mux.HandleFunc("/api/shells", s.handleShells)
	mux.HandleFunc("/api/shells/update", s.handleShellUpdate)
	mux.HandleFunc("/api/shells/import", s.handleShellsImport)
	mux.HandleFunc("/api/shells/", s.handleShellByName)
	// 卡片辅助：加密器清单 / 测试连接 / 代理模板
	mux.HandleFunc("/api/encryptors", s.handleEncryptors)
	mux.HandleFunc("/api/test", s.handleTestShell)
	mux.HandleFunc("/api/proxy-templates", s.handleProxyTemplates)
	// 文件管理（Stage 4；路径沿用 web 契约）
	mux.HandleFunc("/api/files", s.handleFiles)
	mux.HandleFunc("/api/tree", s.handleTree)
	mux.HandleFunc("/api/shell/workspace", s.handleWorkspace)
	mux.HandleFunc("/api/folder", s.handleFolder)
	mux.HandleFunc("/api/file", s.handleFileDelete)
	mux.HandleFunc("/api/file/rename", s.handleFileRename)
	mux.HandleFunc("/api/file/content", s.handleFileContent)
	mux.HandleFunc("/api/file/save", s.handleFileSave)
	mux.HandleFunc("/api/file-bytes", s.handleFileBytes)
	mux.HandleFunc("/api/download/save", s.handleDownloadSave)
	mux.HandleFunc("/api/upload", s.handleUpload)
	// 本机文件：导出落盘 / 目录浏览（自绘文件选择器；浏览器原生弹层一律不用）
	mux.HandleFunc("GET /api/local/fs/roots", s.handleLocalRoots)
	mux.HandleFunc("GET /api/local/fs/list", s.handleLocalList)
	mux.HandleFunc("POST /api/local/file/save", s.handleLocalSaveText)
	mux.HandleFunc("POST /api/local/reveal", s.handleLocalReveal)
	// 传输进度（上传/下载/组件分发）：UI 轮询列表、按需取消
	mux.HandleFunc("/api/transfers", s.handleTransfers)
	mux.HandleFunc("/api/transfers/cancel", s.handleTransferCancel)
	mux.HandleFunc("/api/transfers/clear", s.handleTransferClear)
	mux.HandleFunc("/api/fs/rename", s.handleFSRename)
	mux.HandleFunc("/api/fs/copy", s.handleFSCopy)
	mux.HandleFunc("/api/fs/move", s.handleFSMove)
	mux.HandleFunc("/api/fs/chmod", s.handleFSChmod)
	mux.HandleFunc("/api/fs/batch-delete", s.handleFSBatchDelete)
	mux.HandleFunc("/api/fs/compress", s.handleFSCompress)
	mux.HandleFunc("/api/fs/stat", s.handleFSStat)
	mux.HandleFunc("/api/fs/search", s.handleFSSearch)
	mux.HandleFunc("/api/fs/disk", s.handleDiskInfo)
	// 终端（Stage 5）：WebSocket 交互 + Java web /command 兼容端点
	mux.HandleFunc("/api/ws/terminal", s.handleTerminalWS)
	mux.HandleFunc("/api/ws/pipe", s.handlePipeWS)
	mux.HandleFunc("/api/ws/local-terminal", s.handleLocalTerminalWS)

	// 自动更新：检查 / 配置更新源 / 下载校验 / 替换重启
	mux.HandleFunc("/api/update/check", s.handleUpdateCheck)
	mux.HandleFunc("/api/update/config", s.handleUpdateConfig)
	mux.HandleFunc("/api/update/download", s.handleUpdateDownload)
	mux.HandleFunc("/api/update/apply", s.handleUpdateApply)
	mux.HandleFunc("/api/command", s.handleCommand)
	mux.HandleFunc("/api/memshell/inject", s.handleMemshellInject)
	mux.HandleFunc("/api/memshell/uninstall", s.handleMemshellUninstall)
	mux.HandleFunc("/api/memshell/records", s.handleMemshellRecords)
	// 凭据收集 / 敏感文件扫描 / 态势 / 漏洞 / 域枚举 / 截屏
	mux.HandleFunc("/api/collect/creds", s.handleCollectCreds)
	mux.HandleFunc("/api/collect/creds/clear", s.handleCollectCredsClear)
	mux.HandleFunc("/api/collect/mimikatz/upload", s.handleCollectMimikatzUpload)
	mux.HandleFunc("/api/collect/scan", s.handleCollectScan)
	mux.HandleFunc("/api/collect/sitrep", s.handleCollectSitrep)
	mux.HandleFunc("/api/collect/vuln", s.handleCollectVuln)
	mux.HandleFunc("/api/collect/kerberos", s.handleCollectKerberos)
	mux.HandleFunc("/api/collect/screen", s.handleCollectScreen)
	mux.HandleFunc("/api/collect/reuse", s.handleCollectReuse)
	mux.HandleFunc("/api/collect/lateral", s.handleCollectLateral)
	mux.HandleFunc("/api/collect/attack-surface", s.handleCollectAttackSurface)
	mux.HandleFunc("/api/collect/attack-surface/discover", s.handleCollectAttackSurfaceDiscover)
	// 数据库工作台（Stage 6）
	mux.HandleFunc("/api/db/connections", s.handleDBConnections)
	mux.HandleFunc("/api/db/connections/", s.handleDBConnectionByID)
	mux.HandleFunc("/api/db/test", s.handleDBTest)
	mux.HandleFunc("/api/db/databases", s.handleDBDatabases)
	mux.HandleFunc("/api/db/tables", s.handleDBTables)
	mux.HandleFunc("/api/db/table-design", s.handleDBTableDesign)
	mux.HandleFunc("/api/db/table-data", s.handleDBTableData)
	mux.HandleFunc("/api/db/table-update", s.handleDBTableUpdate)
	mux.HandleFunc("/api/db/table-count", s.handleDBTableCount)
	mux.HandleFunc("/api/db/query", s.handleDBQuery)
	// 系统信息 / 内网 / 安全信息（Stage 7）
	mux.HandleFunc("/api/sysinfo", s.handleSysinfo)
	mux.HandleFunc("/api/ping-test", s.handlePingTest)
	mux.HandleFunc("/api/dns-test", s.handleDNSTest)
	mux.HandleFunc("/api/egress-test", s.handleEgressTest)
	mux.HandleFunc("/api/intranet/scan", s.handleIntranetScan)
	mux.HandleFunc("/api/intranet/ports", s.handleIntranetPorts)
	mux.HandleFunc("/api/intranet/discover-segments", s.handleDiscoverSegments)
	mux.HandleFunc("/api/av-detect", s.handleAVDetect)
	mux.HandleFunc("/api/process-list", s.handleProcessList)
	mux.HandleFunc("/api/netstat", s.handleNetstat)
	mux.HandleFunc("/api/domain/collect", s.handleDomainCollect)
	mux.HandleFunc("/api/domain/attacks", s.handleDomainAttacks)
	mux.HandleFunc("/api/domain/attacks/verify", s.handleDomainAttackVerify)
	// 提权信息收集（PEASS-ng）
	mux.HandleFunc("/api/privesc/probe", s.handlePrivescProbe)
	mux.HandleFunc("/api/privesc/start", s.handlePrivescStart)
	mux.HandleFunc("/api/privesc/status", s.handlePrivescStatus)
	mux.HandleFunc("/api/privesc/cancel", s.handlePrivescCancel)
	mux.HandleFunc("/api/privesc/upload", s.handlePrivescUploadAsset)
	mux.HandleFunc("/api/privesc/cleanup", s.handlePrivescCleanup)
	// Windows Potato 家族提权（JuicyPotato/RoguePotato/...）
	mux.HandleFunc("/api/potato/probe", s.handlePotatoProbe)
	mux.HandleFunc("/api/potato/upload", s.handlePotatoUpload)
	mux.HandleFunc("/api/potato/start", s.handlePotatoStart)
	mux.HandleFunc("/api/potato/status", s.handlePotatoStatus)
	mux.HandleFunc("/api/potato/exec", s.handlePotatoExec)
	mux.HandleFunc("/api/potato/console", s.handlePotatoConsole)
	mux.HandleFunc("/api/potato/restore", s.handlePotatoRestore)
	mux.HandleFunc("/api/potato/cleanup", s.handlePotatoCleanup)
	mux.HandleFunc("/api/potato/aie/run", s.handlePotatoAIERun)
	mux.HandleFunc("/api/potato/svc/scan", s.handlePotatoServiceScan)
	mux.HandleFunc("/api/potato/svc/run", s.handlePotatoServiceRun)
	mux.HandleFunc("/api/potato/mimikatz", s.handlePotatoMimikatz)
	// 杀软进程强杀（lsass 注入，AVKiller 思路）
	mux.HandleFunc("/api/avkill/probe", s.handleAVKillProbe)
	mux.HandleFunc("/api/avkill/start", s.handleAVKillStart)
	mux.HandleFunc("/api/avkill/status", s.handleAVKillStatus)
	mux.HandleFunc("/api/avkill/stop", s.handleAVKillStop)
	// 常用工具包（本机路径 → 目标端一键上传）
	mux.HandleFunc("/api/tools", s.handleTools)
	mux.HandleFunc("/api/tools/import", s.handleToolImport)
	mux.HandleFunc("/api/tools/upload", s.handleToolUpload)
	mux.HandleFunc("/api/tools/uploads", s.handleToolUploads)
	mux.HandleFunc("/api/tools/cleanup", s.handleToolCleanup)
	// 反弹 Shell（Stage 8）
	mux.HandleFunc("/api/reverse-shell/methods", s.handleRevshellMethods)
	mux.HandleFunc("/api/reverse-shell/generate", s.handleRevshellGenerate)
	mux.HandleFunc("/api/reverse-shell/execute", s.handleRevshellExecute)
	mux.HandleFunc("/api/reverse-shell/test-all", s.handleRevshellTestAll)
	mux.HandleFunc("/api/reverse-shell/history", s.handleRevshellHistory)
	// PHP disable_functions 绕过（Stage 8）
	mux.HandleFunc("/api/php-bypass/methods", s.handlePhpBypassMethods)
	mux.HandleFunc("/api/php-bypass/probe", s.handlePhpBypassProbe)
	mux.HandleFunc("/api/php-bypass/exec", s.handlePhpBypassExec)
	mux.HandleFunc("/api/php-bypass/complete", s.handlePhpBypassComplete)
	mux.HandleFunc("/api/php-bypass/create-card", s.handlePhpBypassCreateCard)
	mux.HandleFunc("/api/php-bypass/batch", s.handlePhpBypassBatch)
	mux.HandleFunc("/api/php-bypass/assets", s.handlePhpBypassAssets)
	mux.HandleFunc("/api/php-bypass/prepare", s.handlePhpBypassPrepare)
	// Webshell 生成器（Stage 8）
	mux.HandleFunc("/api/webshell/options", s.handleWebshellOptions)
	mux.HandleFunc("/api/webshell/generate", s.handleWebshellGenerate)
	mux.HandleFunc("/api/webshell/download", s.handleWebshellDownload)
	mux.HandleFunc("/api/webshell/upload", s.handleWebshellUpload)
	mux.HandleFunc("/api/webshell/connect", s.handleWebshellConnect)
	// Agent 隧道（Stage 8）
	mux.HandleFunc("/api/agent/generate", s.handleAgentGenerate)
	mux.HandleFunc("/api/agent/upload", s.handleAgentUpload)
	mux.HandleFunc("/api/agent/handshake", s.handleAgentHandshake)
	mux.HandleFunc("/api/agent/tunnel/start", s.handleAgentTunnelStart)
	mux.HandleFunc("/api/agent/tunnel/stop", s.handleAgentTunnelStop)
	mux.HandleFunc("/api/agent/tunnels", s.handleAgentTunnels)
	mux.HandleFunc("/api/agent/logs", s.handleAgentLogs)
	// 密钥
	mux.HandleFunc("/api/rsa-keys", s.handleRSAKeys)
	mux.HandleFunc("/api/rsa-keys/", s.handleRSAKeyByName)
	mux.HandleFunc("/api/sync-key", s.handleSyncKey)
	// 同步（入站三端点鉴权 = HMAC，guard 白名单免令牌；出站动作走默认闸门）
	mux.HandleFunc("/api/sync/ping", s.handleSyncServer)
	mux.HandleFunc("/api/sync/push", s.handleSyncServer)
	mux.HandleFunc("/api/sync/pull", s.handleSyncServer)
	mux.HandleFunc("/api/sync/remote/ping", s.handleSyncRemote)
	mux.HandleFunc("/api/sync/remote/push", s.handleSyncRemote)
	mux.HandleFunc("/api/sync/remote/pull", s.handleSyncRemote)
	// 设置 / 迁移
	mux.HandleFunc("/api/settings", s.handleSettings)
	mux.HandleFunc("/api/settings/splash-image", s.handleSplashImage)
	// 右上角全局 Markdown 笔记
	mux.HandleFunc("/api/note", s.handleNote)
	// Bind Shell 框架（执行端未启用：只做 dry-run 计划与只读列表）
	mux.HandleFunc("/api/bindshell", s.handleBindShell)
	mux.HandleFunc("/api/bindshell/start", s.handleBindShellStart)
	mux.HandleFunc("/api/bindshell/stop", s.handleBindShellStop)
	mux.HandleFunc("/api/migrate/sources", s.handleMigrateSources)
	mux.HandleFunc("/api/migrate/import", s.handleMigrateImport)
	// 构建信息 / 本机运行信息
	mux.HandleFunc("GET /api/version", s.handleVersion)
	mux.HandleFunc("GET /api/info", s.handleAppInfo)
	mux.HandleFunc("/api/desktop/window", s.handleDesktopWindow)
	// 只读审计（登录 / 平台同步；数据库触发器禁止改删）
	mux.HandleFunc("GET /api/audit", s.handleAudit)
	// 未命中的 /api/* → JSON 404；其余 → 静态 UI
	mux.Handle("/api/", http.HandlerFunc(s.handleAPINotFound))
	mux.Handle("/", s.uiHandler())

	s.http = &http.Server{
		Handler:           s.middleware(mux),
		ReadHeaderTimeout: 5 * time.Second,
		// 只设空闲超时回收 keep-alive 连接；不设 ReadTimeout/WriteTimeout，
		// 否则大文件上传和长任务（扫描/爆破）会被硬切断。
		IdleTimeout: 120 * time.Second,
	}
	return s, nil
}

// Serve 在 ln 上开始服务（非阻塞）；ctx 取消时自动优雅关闭。
func (s *Server) Serve(ctx context.Context, ln net.Listener) {
	authMode := "token"
	if s.loginMode {
		authMode = "password-login"
	}
	slog.Info("http: 开始监听", "addr", ln.Addr().String(), "ui", s.uiFrom,
		"loopbackOnly", s.loopbackOnly, "auth", authMode, "token", maskToken(s.token))
	if !s.loopbackOnly {
		if s.loginMode {
			slog.Warn("http: 服务绑定了非回环地址：已强制启用密码登录（§8.11）；" +
				"建议仅在可信内网/VPN 使用，并在前面配一层反代 TLS（终端 WebSocket 要透传 Upgrade）")
		} else {
			slog.Warn("http: 服务绑定了非回环地址：局域网内任何能访问该端口的人都能使用全部功能；" +
				"请仅在你信任的内网/VPN 中使用（master-plan §8.11/§8.12）")
		}
	}
	if s.loginMode && s.initialPassword != "" {
		slog.Info("http: 首次启动已生成随机登录密码（仅在终端打印一次，登录后可在界面修改）")
	}
	go func() {
		if err := s.http.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("http: 服务异常退出", "err", err)
		}
	}()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.Shutdown(shutdownCtx)
	}()
}

// Handler 返回完整中间件链（测试用）。
func (s *Server) Handler() http.Handler { return s.http.Handler }

// Token 返回本次启动的访问令牌（壳拼窗口 URL 用）。
func (s *Server) Token() string { return s.token }

// LoginRequired 报告是否处于强制密码登录模式（serve 绑非回环 / --force-login）。
func (s *Server) LoginRequired() bool { return s.loginMode }

// InitialPassword 返回首次启动时生成的随机登录密码（仅当本次新生成且未用 ASPARTAME_PASSWORD 时非空）；
// 调用方应只在终端打印一次，不要写日志、不要第二次打印。
func (s *Server) InitialPassword() string { return s.initialPassword }

// Shutdown 优雅关闭（幂等；重复调用返回 nil）。
func (s *Server) Shutdown(ctx context.Context) error {
	err := s.http.Shutdown(ctx)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// legacyDirs 返回旧库探测目录：数据目录（用户可能把旧库拷进来）、exe 目录、工作目录。
func (s *Server) legacyDirs() []string {
	dirs := []string{s.opts.DataDir}
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Dir(exe))
	}
	if cwd, err := os.Getwd(); err == nil {
		dirs = append(dirs, cwd)
	}
	return dirs
}

// ---- handlers ----

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"service":   "aspartame",
		"version":   s.opts.Version,
		"uptimeSec": int(time.Since(s.started).Seconds()),
		"time":      time.Now().Format(time.RFC3339),
	})
}

func (s *Server) handleVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"service": "aspartame",
		"version": s.opts.Version,
		"commit":  s.opts.Commit,
		"date":    s.opts.Date,
		"go":      runtime.Version(),
		"os":      runtime.GOOS,
		"arch":    runtime.GOARCH,
	})
}

// handleAPINotFound 给未实现的 /api/* 返回统一 JSON 错误（而不是静态 UI 的 index.html）。
func (s *Server) handleAPINotFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusNotFound, "not_found", "接口不存在: "+r.Method+" "+r.URL.Path)
}

// resolveUI 按优先级解析前端产物：--ui-dir（磁盘）→ 内嵌 FS。
// 返回的 missing 非空表示 index.html 引用的资源缺失：启动日志要报错，页面也要直接显示
// 明确的错误页（而不是加载一个永远不消失的启动遮罩）。
func resolveUI(uiDir string) (fs.FS, string, []string) {
	if uiDir != "" {
		if st, err := os.Stat(uiDir); err == nil && st.IsDir() {
			ui := os.DirFS(uiDir)
			return ui, uiDir, checkUIAssets(ui, uiDir)
		}
		slog.Warn("http: --ui-dir 不存在，回落内嵌 UI", "dir", uiDir)
	}
	sub, err := assets.WebUI()
	if err != nil {
		slog.Error("http: 内嵌 UI 不可用", "err", err)
		return nil, "unavailable", nil
	}
	return sub, "embedded", checkUIAssets(sub, "embedded")
}

// urlPathUnescape 是 net/url.PathUnescape 的薄封装（集中一处便于替换实现）。
func urlPathUnescape(s string) (string, error) {
	out, err := url.PathUnescape(s)
	if err != nil {
		return "", fmt.Errorf("路径解码失败: %w", err)
	}
	return out, nil
}
