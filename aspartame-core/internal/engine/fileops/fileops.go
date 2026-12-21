// Package fileops 是文件管理业务层，对等 Java
// service/fileops/{FileService(1219),FileManageService(1456)}.java +
// service/network/{UploadService,DownloadService}.java + util/AspUtils.java。
//
// 设计（Stage 4 细化计划 §1/§4）：
//   - 不直接碰 HTTP/加密器/隧道：一切 payload 都交给注入的 Exec（dispatcher.Execute），
//     由它完成 协议分流 + encryptor 编解码 + charset/proxy。
//   - 每种语言（PHP/JSP/ASP/ASPX/ASHX/ASMX）各自生成 payload；解析器与 Java 同口径。
//   - 上传/下载走 base64 直写/直读；ASP 大文件分块（32KB）与 Java UploadService 一致。
//   - Windows/Linux 判定统一用 connection.DetectOS（master-plan §8.2）。
package fileops

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"aspartame/internal/engine/connection"
	"aspartame/internal/engine/shell"
	"aspartame/internal/model"
)

// ExecFunc 是一次 shell 往返（由 engine/dispatcher 注入）。
type ExecFunc func(ctx context.Context, card *model.Card, payload string, timeout time.Duration) *shell.Response

// CmdFunc 把"系统命令"（wmic/df/findstr/grep…）翻译成目标语言 payload
// （由 engine 层注入 command.Payload）。
type CmdFunc func(card *model.Card, syscmd string) string

// ShellFunc 直接在目标上执行一条系统命令（由 engine 注入 e.Exec，含
// disable_functions 自动绕过）。仅用于 PHP open_basedir 越界时的文件操作降级；
// 命令必须只作用于用户指定的单个路径，禁止 find 这类递归扫描。
type ShellFunc func(ctx context.Context, card *model.Card, command string, timeout time.Duration) *shell.Response

// MultiSessFunc 报告目标壳是否支持多会话（并行 lane）。
// 旧 ASP shell 只有单会话，必须回退到串行分块。
type MultiSessFunc func(ctx context.Context, card *model.Card) bool

// BulkPostFunc 发送一个原生 bulk 分块（body 为原始密文，contentType 通常 octet-stream）。
type BulkPostFunc func(ctx context.Context, card *model.Card, query map[string]string, body []byte, contentType string, timeout time.Duration) (string, error)

// RawWriteFunc 发送一段 U1 原生上传帧（文件字节直接进加密帧），返回壳端输出。
type RawWriteFunc func(ctx context.Context, card *model.Card, payload []byte, timeout time.Duration) (string, error)

// RawBulkPostFunc 发送一个 U2 原生分块（原始 AES-CBC+HMAC 密文 POST，token+偏移在 query）。
type RawBulkPostFunc func(ctx context.Context, card *model.Card, token string, offset int64, body []byte, timeout time.Duration) (string, error)

// BulkCloseFunc 发送 U3 收尾帧：壳端 flush+关闭该 token 的上传流并注销。
type BulkCloseFunc func(ctx context.Context, card *model.Card, token string, timeout time.Duration) (string, error)

// BulkRegisterFunc 发送 bulk 注册帧（'U','2'+token+enc+mac+path+0 明文）：
// PHP/JSP 原生分块上传的注册通道，壳端在执行 payload 前按前缀拦截。
type BulkRegisterFunc func(ctx context.Context, card *model.Card, payload []byte, timeout time.Duration) (string, error)

// Service 是文件管理的业务入口（并发安全：自身无状态，仅 cache.go 的短窗缓存有锁）。
type Service struct {
	run        ExecFunc
	translate  CmdFunc
	shell      ShellFunc
	shellPaths sync.Map // card URL + path -> 该路径 PHP 文件 API 已确认受 open_basedir 限制

	cacheMu      sync.Mutex
	listCache    map[string]listCacheEntry
	wsCache      map[string]workspaceCacheEntry
	multiSess    MultiSessFunc
	bulkCap      MultiSessFunc
	bulkPost     BulkPostFunc
	rawCap       MultiSessFunc
	rawWrite     RawWriteFunc
	rawBulkCap   MultiSessFunc
	rawBulkPost  RawBulkPostFunc
	bulkCloseCap MultiSessFunc
	bulkClose    BulkCloseFunc
	bulkRegister BulkRegisterFunc
	rawBulk4Cap  MultiSessFunc

	// bulkOff 记录已探明不支持原生 bulk 的卡片（注册帧被壳拒绝）：进程内缓存，
	// 避免每次上传都先浪费一个必然失败的注册包。仅在注册得到明确拒绝时写入。
	bulkMu  sync.Mutex
	bulkOff map[string]bool
}

// SetShell 注入目标端系统命令执行器（PHP open_basedir 越界时的文件操作降级）。
func (s *Service) SetShell(f ShellFunc) { s.shell = f }

// SetBulk 注入原生 bulk 上传能力（仅 ECDH ASP 新壳；未注入时走旧分块路径）。
func (s *Service) SetBulk(cap MultiSessFunc, post BulkPostFunc) {
	s.bulkCap = cap
	s.bulkPost = post
}

// SetRawUpload 注入 U1 原生上传帧能力（仅 ECDH ASPX 新壳；未注入时走 C# 源码分块）。
func (s *Service) SetRawUpload(cap MultiSessFunc, w RawWriteFunc) {
	s.rawCap = cap
	s.rawWrite = w
}

// SetBulkClose 注入 U3 收尾帧能力：上传完成后及时关闭壳端文件流，
// 否则目标 ASP.NET 编译刚上传的页面（如 agent）会因文件被占用而 500。
func (s *Service) SetBulkClose(cap MultiSessFunc, closeFn BulkCloseFunc) {
	s.bulkCloseCap = cap
	s.bulkClose = closeFn
}

// SetBulkRaw 注入 U2 原生分块通道（仅 ECDH ASPX 新壳；优先于 U1 使用）。
func (s *Service) SetBulkRaw(cap MultiSessFunc, post RawBulkPostFunc) {
	s.rawBulkCap = cap
	s.rawBulkPost = post
}

// SetBulkRaw4 注入 U4 随机偏移直写能力检测（壳报告 UPLOAD=raw4 时启用）。
func (s *Service) SetBulkRaw4(cap MultiSessFunc) {
	s.rawBulk4Cap = cap
}

// SetBulkRegister 注入 PHP/JSP 原生 bulk 注册通道（未注入时 PHP/JSP 走常规分块上传）。
func (s *Service) SetBulkRegister(f BulkRegisterFunc) {
	s.bulkRegister = f
}

// New 创建 Service（run 不能为 nil；translate 可为 nil —— 此时系统命令类操作返回明确错误）。
// multiSess 可选：为空时所有目标按单会话处理。
func New(run ExecFunc, translate CmdFunc, multiSess ...MultiSessFunc) *Service {
	s := &Service{run: run, translate: translate}
	if len(multiSess) > 0 {
		s.multiSess = multiSess[0]
	}
	return s
}

// 各类操作的读超时（对等 Java：默认 10s；压缩 120s；传输类适当放宽）。
const (
	TimeoutDefault  = 10 * time.Second
	TimeoutList     = 20 * time.Second
	TimeoutTransfer = 60 * time.Second // 单块下载
	TimeoutUpload   = 120 * time.Second
	TimeoutCompress = 120 * time.Second
)

// Entry 是一个目录项（API 层映射成 UI 的 FileEntry）。
type Entry struct {
	Name  string `json:"name"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size"`
	MTime string `json:"mtime"` // "2006-01-02 15:04:05"（本地时区；CS 目标直接给服务器字符串）
	Perms string `json:"perms,omitempty"`
	Owner string `json:"owner,omitempty"`
	Group string `json:"group,omitempty"`
}

// OpResult 是各 CRUD 操作的结果（API 层转成 {success,message}）。
type OpResult struct {
	Success bool
	Message string
	Detail  string // 服务端原始输出（排障用）
}

// Fail 构造一个失败结果（供 API 层参数校验等场景复用）。
func Fail(msg, detail string) OpResult { return failResult(msg, detail) }

func okResult(msg string) OpResult { return OpResult{Success: true, Message: msg} }
func failResult(msg, detail string) OpResult {
	return OpResult{Success: false, Message: msg, Detail: strings.TrimSpace(detail)}
}

// exec 执行一次 payload；timeout<=0 用默认值。
func (s *Service) exec(ctx context.Context, card *model.Card, payload string, timeout time.Duration) *shell.Response {
	if timeout <= 0 {
		timeout = TimeoutDefault
	}
	resp := s.run(ctx, card, payload, timeout)
	if resp == nil {
		return shell.Failure(errors.New("空响应"))
	}
	return resp
}

// translate 把系统命令翻译成目标语言 payload（需要 engine 注入翻译器）。
func (s *Service) translateCmd(card *model.Card, syscmd string) (string, error) {
	if s.translate == nil {
		return "", errors.New("系统命令翻译器未注入（engine.New 创建的引擎会自动注入）")
	}
	payload := s.translate(card, syscmd)
	if strings.TrimSpace(payload) == "" {
		return "", errors.New("系统命令翻译结果为空")
	}
	return payload, nil
}

// execOp 执行并以 OK/EXISTS/FAIL 前缀判定成败（对等 parseOpStatus 流程）。
func (s *Service) execOp(ctx context.Context, card *model.Card, payload string, timeout time.Duration) (shell.OpStatus, string, error) {
	resp := s.exec(ctx, card, payload, timeout)
	body := strings.TrimSpace(resp.RawBody)
	if resp.Err != nil && resp.Status != 404 {
		return shell.ParseOpStatus(body), body, resp.Err
	}
	if resp.Status != 0 && !resp.OK && resp.Status != 404 {
		return shell.ParseOpStatus(body), body, fmt.Errorf("HTTP请求失败: %d", resp.Status)
	}
	return shell.ParseOpStatus(body), body, nil
}

// ---- 语言与 OS 工具 ----

func langOf(card *model.Card) string {
	if card == nil {
		return ""
	}
	return strings.ToUpper(strings.TrimSpace(card.Type))
}

func isWindowsTarget(card *model.Card) bool { return connection.DetectOS(card).IsWindows() }

// isCS 判断是否编译执行型（C#）目标。
func isCS(lang string) bool {
	switch lang {
	case "ASPX", "ASHX", "ASMX":
		return true
	}
	return false
}

// sanitizePath 路径防注入（对等 Java FileManageService.sanitizePath）。
//
//	PHP → 单引号转义；其余语言 → 双引号转义。
func sanitizePath(p, lang string) string {
	if strings.EqualFold(lang, "PHP") {
		return strings.ReplaceAll(p, "'", `\'`)
	}
	return strings.ReplaceAll(p, `"`, `\"`)
}

// normPath 归一化路径：反斜杠 → 正斜杠；压掉重复斜杠；去掉末尾斜杠（根除外）。
func normPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, `\`, "/")
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		// 盘符根 "C:/" 必须保留尾部斜杠：Windows 上 "C:" 表示 C 盘当前目录，
		// 不是盘根，列目录/展开目录树会跑错地方。
		if !(len(p) == 3 && isDriveLetter(p[0]) && p[1] == ':' && p[2] == '/') {
			p = strings.TrimSuffix(p, "/")
		}
	}
	return p
}

// joinPath 拼接目录与名称（目录为空/"." 时只返回名称）。
func joinPath(dir, name string) string {
	dir = normPath(dir)
	if dir == "" || dir == "." {
		return name
	}
	if strings.HasSuffix(dir, "/") {
		return dir + name
	}
	return dir + "/" + name
}

// baseName 取路径末段（兼容 \ 与 /）。
func baseName(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	idx := strings.LastIndex(p, "/")
	if idx < 0 {
		return p
	}
	return p[idx+1:]
}

// dirName 取父目录（兼容 \ 与 /；无分隔符时返回 "."）。
func dirName(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	idx := strings.LastIndex(p, "/")
	if idx < 0 {
		return "."
	}
	if idx == 0 {
		return "/"
	}
	// "C:/foo" 的父目录是 "C:/"，不是 "C:"（后者在 Windows 上表示盘符当前目录）。
	if idx == 2 && isDriveLetter(p[0]) && p[1] == ':' {
		return p[:3]
	}
	return p[:idx]
}

// isRootLike 判断是否文件系统根（"/"、"\"、"C:/"、"C:" 等）。
func isRootLike(p string) bool {
	t := strings.TrimSpace(p)
	if t == "" {
		return true
	}
	if t == "/" || t == `\` {
		return true
	}
	if len(t) >= 2 && len(t) <= 3 && isDriveLetter(t[0]) && t[1] == ':' {
		return len(t) == 2 || t[2] == '/' || t[2] == '\\'
	}
	return false
}

func isDriveLetter(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

// formatUnix 把 unix 秒格式化成 "2006-01-02 15:04:05"（对等 Java FileService.formatTimestamp）。
func formatUnix(sec int64) string {
	if sec <= 0 {
		return ""
	}
	return time.Unix(sec, 0).Format("2006-01-02 15:04:05")
}

// urlDir 返回 shell URL 的目录段（对等 AspUtils.urlDirectory，用于 ASP 物理路径探测）。
func urlDir(raw string) string {
	if raw == "" {
		return "/"
	}
	u, err := url.Parse(raw)
	if err == nil {
		p := u.Path
		if p == "" {
			return "/"
		}
		if i := strings.LastIndex(p, "/"); i >= 0 {
			return p[:i+1]
		}
		return "/"
	}
	return "/"
}

// methodNotSupported 生成统一错误。
func methodNotSupported(lang string) error {
	return fmt.Errorf("不支持的Shell类型: %s", lang)
}
