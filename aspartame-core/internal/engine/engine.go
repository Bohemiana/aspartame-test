// Package engine 是业务引擎的门面：把"本地数据（store）"与"对目标端的操作（shell/协议/加密器）"接起来。
//
// 分层（master-plan §4.5）：api ─▶ engine ─▶ {shell, encryptor, proto, command, httpx} ─▶ 目标端
//
//	└▶ store（本地 SQLite）
//
// CLI（probe/exec）与后续 HTTP 接口都走这一层，保证"浏览器能做的，命令行也能做"。
package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"aspartame/internal/engine/bypass"
	"aspartame/internal/engine/command"
	"aspartame/internal/engine/csgen"
	"aspartame/internal/engine/dbscript"
	"aspartame/internal/engine/encryptor"
	"aspartame/internal/engine/fileops"
	"aspartame/internal/engine/shell"
	"aspartame/internal/engine/terminal"
	"aspartame/internal/engine/tunnel"
	"aspartame/internal/httpx"
	"aspartame/internal/model"
	"aspartame/internal/store"
)

// Engine 持有本地库与 dispatcher。
type Engine struct {
	store *store.Store
	disp  *shell.Dispatcher
	files *fileops.Service
	term  *terminal.Manager
	dbs   *dbscript.Service

	// jspShell 是 JSP EVAL 终端的常驻命令 Shell（进程只创建一次）。
	jspShell *jspShellRunner

	// ptyReady 记录已确认上传过 PtyHost 组件的卡片，避免重复上传。
	ptyMu    sync.Mutex
	ptyReady map[string]bool

	// phpBypass 缓存「disable_functions 目标」上已经验证可用的绕过手法，
	// 避免终端/命令执行每敲一条命令都重新探测一遍 PHP 环境。
	phpBypassMu sync.Mutex
	phpBypass   map[string]string

	// phpUse 记录每张卡片最近一次成功执行实际用的绕过手法（method 为空表示直接执行）。
	// 仅驻内存：用于终端/卡片列表向用户展示「这次到底怎么跑通的」。
	phpUseMu sync.Mutex
	phpUse   map[string]phpBypassUse
}

// New 创建引擎（st 可为 nil —— 纯在线操作如 probe 内联 URL 时不需要本地库）。
// 隧道驱动（ECDH/MAGIC）在这里注入：与 dispatcher 共用同一个 httpx 客户端，
// 会话落 store.shell_sessions（st 为 nil 时只驻内存）。
func New(st *store.Store) *Engine {
	client := httpx.New()
	disp := shell.New(client)
	disp.Tunnel = tunnel.New(client, st)
	e := &Engine{store: st, disp: disp, phpBypass: map[string]string{}, phpUse: map[string]phpBypassUse{}, ptyReady: map[string]bool{}}
	e.jspShell = newJSPShellRunner(disp)
	e.files = fileops.New(
		func(ctx context.Context, card *model.Card, payload string, timeout time.Duration) *shell.Response {
			return disp.Execute(ctx, card, payload, timeout)
		},
		func(card *model.Card, syscmd string) string {
			// 与 engine.Exec 同口径：PHP 优先用探活得到的可用执行函数。
			return command.Payload(card, syscmd, command.BuildOptions{ExecFunc: card.AvailableExecFunc})
		},
		func(ctx context.Context, card *model.Card) bool {
			return disp.Tunnel.MultiSess(ctx, card)
		},
	)
	// PHP open_basedir 越界时文件面板降级到 shell：必须走 e.Exec 而不是
	// disp.Execute，这样 disable_functions 的自动绕过仍然生效。
	e.files.SetShell(func(ctx context.Context, card *model.Card, cmd string, timeout time.Duration) *shell.Response {
		return e.Exec(ctx, card, cmd, ExecOptions{Timeout: timeout})
	})
	e.files.SetBulk(
		func(ctx context.Context, card *model.Card) bool {
			return disp.Tunnel.BulkUpload(ctx, card)
		},
		func(ctx context.Context, card *model.Card, query map[string]string, body []byte, contentType string, timeout time.Duration) (string, error) {
			return disp.Tunnel.BulkPost(ctx, card, query, body, contentType, timeout)
		},
	)
	e.files.SetRawUpload(
		func(ctx context.Context, card *model.Card) bool {
			return disp.Tunnel.RawUploadCap(ctx, card)
		},
		func(ctx context.Context, card *model.Card, payload []byte, timeout time.Duration) (string, error) {
			return disp.Tunnel.RawUploadFrame(ctx, card, payload, timeout)
		},
	)
	e.files.SetBulkClose(
		func(ctx context.Context, card *model.Card) bool {
			return disp.Tunnel.RawBulkCloseCap(ctx, card)
		},
		func(ctx context.Context, card *model.Card, token string, timeout time.Duration) (string, error) {
			return disp.Tunnel.RawBulkClose(ctx, card, token, timeout)
		},
	)
	e.files.SetBulkRaw4(
		func(ctx context.Context, card *model.Card) bool {
			return disp.Tunnel.RawBulk4Cap(ctx, card)
		},
	)
	e.files.SetBulkRaw(
		func(ctx context.Context, card *model.Card) bool {
			return disp.Tunnel.RawBulkCap(ctx, card)
		},
		func(ctx context.Context, card *model.Card, token string, offset int64, body []byte, timeout time.Duration) (string, error) {
			return disp.Tunnel.RawBulkPost(ctx, card, token, offset, body, timeout)
		},
	)
	e.files.SetBulkRegister(func(ctx context.Context, card *model.Card, payload []byte, timeout time.Duration) (string, error) {
		return disp.Tunnel.BulkRegister(ctx, card, payload, timeout)
	})
	e.term = terminal.New(
		func(ctx context.Context, card *model.Card, cmd string, timeout time.Duration) *shell.Response {
			return e.Exec(shell.WithLongCommand(ctx), card, cmd, ExecOptions{Timeout: timeout})
		},
		func(ctx context.Context, card *model.Card) (string, error) { return e.files.Workspace(ctx, card) },
	)
	e.term.SetNative(e.nativeTerminal)
	scriptDB := dbscript.New(func(ctx context.Context, card *model.Card, payload string, timeout time.Duration) *shell.Response {
		return e.disp.Execute(ctx, card, payload, timeout)
	})
	// 数据库操作一律交给目标机的 WebShell 脚本运行时执行，不向目标上传任何组件。
	e.dbs = scriptDB
	return e
}

// Files 暴露文件管理业务（Stage 4）。
func (e *Engine) Files() *fileops.Service { return e.files }

// Terminal 暴露交互式终端业务（Stage 5）。
func (e *Engine) Terminal() *terminal.Manager { return e.term }

// DBScript 暴露"经目标机执行 SQL"的数据库业务（必须有卡片）：
// 由 WebShell 语言运行时执行（PHP PDO/mysqli、JSP JDBC、ASP ADODB、ASPX ADO.NET）。
func (e *Engine) DBScript() *dbscript.Service { return e.dbs }

// Dispatcher 暴露底层 dispatcher（隧道驱动等由上层注入）。
func (e *Engine) Dispatcher() *shell.Dispatcher { return e.disp }

// Store 暴露本地库（可能为 nil）。
func (e *Engine) Store() *store.Store { return e.store }

// LoadRSAKeys 把本地库里的 RSA 密钥装载进 dispatcher（卡片 rsa_key_id 引用它们）。
func (e *Engine) LoadRSAKeys(ctx context.Context) error {
	if e.store == nil {
		return nil
	}
	keys, err := e.store.ListRSAKeys(ctx)
	if err != nil {
		return err
	}
	for _, k := range keys {
		key, err := encryptor.ParseKey(k.PublicKey, k.PrivateKey)
		if err != nil {
			// 单把密钥坏掉不该拖垮整个引擎
			continue
		}
		e.disp.SetRSAKey(k.Name, key)
		if k.ID != 0 {
			e.disp.SetRSAKey(fmt.Sprintf("%d", k.ID), key)
		}
	}
	return nil
}

// Card 按名称取卡片（同名取最新，与 Java 语义一致）。
func (e *Engine) Card(ctx context.Context, name string) (*model.Card, error) {
	if e.store == nil {
		return nil, errors.New("未打开本地库（请传 --data-dir）")
	}
	card, err := e.store.GetCardByName(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("卡片不存在: %s", name)
	}
	if err != nil {
		return nil, err
	}
	return card, nil
}

// ExecOptions 是 Exec 的可选参数。
type ExecOptions struct {
	Build         command.BuildOptions
	Timeout       time.Duration
	RawPayload    string // 非空时直接发送它（不做命令翻译）
	SkipTranslate bool   // true 时把 Cmd 当 payload 直接发
}

// Exec 执行一条命令（自动翻译成目标语言 payload）。
//
// PHP 卡片若探活已记录 availableExecFunc，则用它生成 payload（对齐
// Java CommandService：availableFunc 默认 system，探测后用目标实际可用的函数）。
// 探活显示全部函数被 disable_functions 禁用（none）时不再直接拦截，而是先自动
// 跑一遍绕过探测并按可用手法重试（见 php_bypass.go）；全部失败才返回明确错误。
func (e *Engine) Exec(ctx context.Context, card *model.Card, cmd string, opts ExecOptions) *shell.Response {
	if opts.Build.ExecFunc == "" && card != nil {
		opts.Build.ExecFunc = card.AvailableExecFunc
	}
	// 「安全 → 绕过 Disable」创建的新卡片带有固定手法；命令/终端优先走它。
	// 失败时不缓存失败状态，继续走自动绕过或普通执行，避免卡片完全不可用。
	if opts.RawPayload == "" && !opts.SkipTranslate && card != nil &&
		strings.EqualFold(strings.TrimSpace(card.Type), "PHP") &&
		strings.TrimSpace(card.BypassMethod) != "" &&
		!strings.EqualFold(strings.TrimSpace(card.BypassMethod), "direct_exec") {
		files := bypass.ParseFiles(card.BypassFiles)
		if strings.EqualFold(strings.TrimSpace(card.BypassMethod), "m_fpm") {
			// m_fpm 的 files[0] 必须是当前卡片的 $_POST 字段名，旧卡片可能
			// 保存的是源壳密码；统一以 card.Password 为准。
			files = []string{card.Password}
		}
		// 带成功标记执行：标记回来才算手法真的跑通（空输出命令不再误判），
		// 返回前剥掉标记行；标记缺失继续走下面的自动绕过/普通执行。
		payload := bypass.BuildPayloadWith(card.BypassMethod, bypassMarkerCmd(cmd), files, card.BypassTrigger)
		resp := e.disp.Execute(ctx, card, payload, opts.Timeout)
		if bypassMarkerOK(resp) {
			stripRespBypassMarker(resp)
			e.recordPHPBypassUse(card, card.BypassMethod, false)
			return resp
		}
		slog.Debug("engine: 固定绕过手法失败，回退自动绕过",
			"card", card.Name, "method", card.BypassMethod)
	}
	if opts.RawPayload == "" && !opts.SkipTranslate && card != nil &&
		strings.EqualFold(strings.TrimSpace(card.Type), "PHP") &&
		strings.EqualFold(strings.TrimSpace(opts.Build.ExecFunc), "none") {
		if bypassNeedsConsent(ctx) {
			return shell.Failure(ErrPHPBypassRequired)
		}
		return e.execPHPAutoBypass(ctx, card, cmd, opts.Timeout)
	}
	// JSP EVAL 终端：优先走目标 JVM 里的常驻 cmd；老壳/不支持时返回 handled=false，
	// 继续下面的原有一次性路径。魔法请求在旧壳上只会执行无副作用的 AsProbe。
	if resp, handled := e.jspPersistExec(ctx, card, cmd, opts); handled {
		return resp
	}
	payload := cmd
	if !opts.SkipTranslate {
		payload = command.Payload(card, cmd, opts.Build)
	}
	if opts.RawPayload != "" {
		payload = opts.RawPayload
	}
	start := time.Now()
	resp := e.disp.Execute(ctx, card, payload, opts.Timeout)
	// 探活没来得及回填 / 目标运行期改了 disable_functions：从真实响应里识别
	// 「函数被禁用」并自动切到绕过路径，而不是把 PHP Fatal error 原样丢给用户。
	if opts.RawPayload == "" && !opts.SkipTranslate && card != nil &&
		strings.EqualFold(strings.TrimSpace(card.Type), "PHP") &&
		phpResponseIndicatesDisabled(resp) {
		if bypassNeedsConsent(ctx) {
			return shell.Failure(ErrPHPBypassRequired)
		}
		return e.execPHPAutoBypass(ctx, card, cmd, opts.Timeout)
	}
	// 普通命令成功且没有触发禁用函数：记录为“直接执行”，用于清掉终端/列表上
	// 上一次自动绕过留下的状态（目标可能后来恢复了某个执行函数）。
	if opts.RawPayload == "" && !opts.SkipTranslate && card != nil &&
		strings.EqualFold(strings.TrimSpace(card.Type), "PHP") &&
		resp != nil && resp.OK && !phpResponseIndicatesDisabled(resp) {
		e.recordPHPBypassUse(card, "", false)
	}
	if slog.Default().Enabled(ctx, slog.LevelDebug) {
		cardName, cardType, execFunc := "", "", ""
		if card != nil {
			cardName, cardType, execFunc = card.Name, card.Type, opts.Build.ExecFunc
		}
		slog.Debug("engine: 执行命令",
			"card", cardName, "type", cardType, "execFunc", execFunc,
			"cmd", cmd, "payloadBytes", len(payload),
			"status", resp.Status, "respBytes", len(resp.Body),
			"elapsed", time.Since(start).Round(time.Millisecond), "err", resp.Err)
	}
	return resp
}

// ProbeResult 是探活结果。
type ProbeResult struct {
	OK       bool
	Info     string            // ASPARTAME_TEST_OK 之后的那串（未拆分）
	Fields   map[string]string // 已知字段（os/host/user/ver/addr/exec）
	Status   int
	Body     string
	Err      error
	Elapsed  time.Duration
	RawBody  string
	Response *shell.Response
}

// Probe 执行测试连接（对等 Java ConnectionService.buildTestParams + ASPARTAME_TEST_OK 解析）。
func (e *Engine) Probe(ctx context.Context, card *model.Card, opts ExecOptions) *ProbeResult {
	start := time.Now()
	payload := command.ProbePayload(card, opts.Build)
	// 标记本次请求是探活：dispatcher 只在探活响应上做一次前后缀校准
	// （frame.go），普通命令不会因此多扫描或多发包。
	resp := e.disp.Execute(shell.WithProbe(ctx), card, payload, opts.Timeout)
	res := &ProbeResult{
		Status:   resp.Status,
		Body:     resp.Body,
		RawBody:  resp.RawBody,
		Err:      resp.Err,
		Elapsed:  time.Since(start),
		Response: resp,
		Fields:   map[string]string{},
	}
	const marker = "ASPARTAME_TEST_OK|"
	idx := strings.Index(resp.Body, marker)
	if idx < 0 {
		slog.Debug("engine: 探活失败", "card", card.Name, "type", card.Type,
			"status", resp.Status, "elapsed", res.Elapsed.Round(time.Millisecond),
			"err", resp.Err, "body", httpx.Clip(resp.Body, 200))
		return res
	}
	res.OK = true
	slog.Debug("engine: 探活成功", "card", card.Name, "type", card.Type,
		"status", resp.Status, "elapsed", res.Elapsed.Round(time.Millisecond))
	info := resp.Body[idx+len(marker):]
	if i := strings.IndexAny(info, "\r\n"); i >= 0 {
		info = info[:i]
	}
	res.Info = info

	parts := strings.Split(info, "|")
	names := []string{"os", "host", "user", "ver", "addr", "exec"}
	for i, p := range parts {
		if i < len(names) {
			// 有些 webshell 会把页面 HTML 紧贴在输出后面，字段里可能混入
			// "<code>..."；这里截断，避免把 HTML 当成执行函数名保存进卡片。
			if j := strings.IndexByte(p, '<'); j >= 0 {
				p = p[:j]
			}
			res.Fields[names[i]] = strings.TrimSpace(p)
		}
	}
	// exec 只接受已知值；历史坏数据/HTML 污染统一按 none 处理，走自动绕过。
	execFn := strings.ToLower(res.Fields["exec"])
	switch execFn {
	case "shell_exec", "system", "exec", "passthru", "popen", "proc_open", "none":
		res.Fields["exec"] = execFn
	default:
		res.Fields["exec"] = "none"
	}
	// PHP 探活的第 7 段在 exec 之后（exec 是第 6 段）——上面已按名映射，够用。
	return res
}

// DialectFromString 解析 --dialect 取值（context / response）。
func DialectFromString(s string) (csgen.Dialect, bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return csgen.DialectContext, false, nil
	case "context", "ctx", "run":
		return csgen.DialectContext, true, nil
	case "response", "resp", "aspx":
		return csgen.DialectResponse, true, nil
	default:
		return csgen.DialectContext, false, fmt.Errorf("未知 dialect %q（可选 context / response）", s)
	}
}
