package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"aspartame/internal/config"
	"aspartame/internal/engine"
	"aspartame/internal/engine/command"
	"aspartame/internal/engine/shell"
	"aspartame/internal/model"
	"aspartame/internal/store"
)

// 本文件是 CLI 的在线子命令（probe / exec）——直接调 engine，不经 HTTP（master-plan §4.5），
// 用于对真实靶机排障与写测试。

// targetFlags 是"卡片来源"的公共参数：要么 --name 从本地库取，要么用 --url/--type 内联。
type targetFlags struct {
	name          string
	url           string
	typ           string
	password      string
	encryptor     string
	charset       string
	remark        string
	osField       string
	timeout       time.Duration
	dialect       string
	dataDir       string
	portable      bool
	execFunc      string
	hmacKey       string
	magicPrime    string
	magicRoot     string
	magicRootPath string
	jsonOut       bool
}

func (tf *targetFlags) bind(fs *flag.FlagSet) {
	fs.StringVar(&tf.name, "name", "", "卡片名（从本地库读取）")
	fs.StringVar(&tf.url, "url", "", "目标 URL（不建卡片时用）")
	fs.StringVar(&tf.typ, "type", "", "目标类型：PHP/JSP/ASP/ASPX/ASHX/ASMX")
	fs.StringVar(&tf.password, "password", "", "密码（FormPost 参数名 / XOR 密码）")
	fs.StringVar(&tf.encryptor, "encryptor", "", "加密器：None/EVAL/INPUT_EVAL/Base64/ROT13/XOR/Base58/ASCII/HEX/ECDH/MAGIC/MAGIC2")
	fs.StringVar(&tf.charset, "charset", "", "卡片 charset（默认 UTF-8；中文 Windows 目标常用 GBK）")
	fs.StringVar(&tf.remark, "remark", "", "备注（OS 判定的启发式之一）")
	fs.StringVar(&tf.osField, "os", "", "目标 OS（windows/linux；等价卡片的 os 字段）")
	fs.DurationVar(&tf.timeout, "timeout", 15*time.Second, "读超时（命令执行/压缩等可能要调大）")
	fs.StringVar(&tf.dialect, "dialect", "", "ASPX C# 方言：context（默认，Run(HttpContext)）/ response（run(HttpResponse)）")
	fs.StringVar(&tf.dataDir, "data-dir", "", "数据目录（--name 时用）")
	fs.BoolVar(&tf.portable, "portable", false, "用可执行文件同目录当数据目录")
	fs.StringVar(&tf.execFunc, "exec-func", "", "PHP 执行函数：system/exec/shell_exec/passthru/popen/proc_open（默认 system）")
	fs.StringVar(&tf.hmacKey, "hmac-key", "", "ECDH/MAGIC/MAGIC2 的 32 字节 HMAC 共享密钥（base64；等价卡片的 hmacKeyBase64）")
	fs.StringVar(&tf.magicPrime, "magic-prime", "", "MAGIC/MAGIC2 的 2048 位素数（hex；等价卡片的 magicPrimeHex）")
	fs.StringVar(&tf.magicRoot, "magic-root", "", "Classic ASP MAGIC 的 32 字节链根（hex；等价卡片的 magicRootHex）")
	fs.StringVar(&tf.magicRootPath, "magic-root-path", "", "Classic ASP 链根副文件路径（仅记录）")
	fs.BoolVar(&tf.jsonOut, "json", false, "以 JSON 输出")
}

// resolveCard 组装卡片并返回引擎：优先 --name（本地库 + 引擎），否则用内联参数（无库引擎）。
// 返回的引擎已注入隧道驱动（ECDH/MAGIC 可用）且与本地库共享（会话/RSA 可持久化）。
func (tf *targetFlags) resolveCard(ctx context.Context) (*model.Card, *engine.Engine, func(), error) {
	noop := func() {}

	if tf.name == "" {
		if tf.url == "" || tf.typ == "" {
			return nil, nil, noop, fmt.Errorf("请用 --name <卡片名>，或用 --url 与 --type 内联指定目标")
		}
		card := &model.Card{
			Name:          "cli-target",
			URL:           tf.url,
			Type:          strings.ToUpper(tf.typ),
			Password:      tf.password,
			Encryptor:     tf.encryptor,
			Charset:       tf.charset,
			Remark:        tf.remark,
			OS:            tf.osField,
			HMACKeyBase64: tf.hmacKey,
			MagicPrimeHex: tf.magicPrime,
			MagicRootHex:  tf.magicRoot,
			MagicRootPath: tf.magicRootPath,
		}
		if card.Charset == "" {
			card.Charset = "UTF-8"
		}
		return card, engine.New(nil), noop, nil
	}

	cfg, err := config.Resolve(config.Options{DataDir: tf.dataDir, Portable: tf.portable})
	if err != nil {
		return nil, nil, noop, err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return nil, nil, noop, err
	}
	eng := engine.New(st)
	card, err := eng.Card(ctx, tf.name)
	if err != nil {
		_ = st.Close()
		return nil, nil, noop, err
	}
	// 内联参数覆盖卡片字段（排障时先试不同 charset/encryptor/密钥，不改库）
	if tf.charset != "" {
		card.Charset = tf.charset
	}
	if tf.encryptor != "" {
		card.Encryptor = tf.encryptor
	}
	if tf.password != "" {
		card.Password = tf.password
	}
	if tf.hmacKey != "" {
		card.HMACKeyBase64 = tf.hmacKey
		if tf.magicPrime != "" {
			card.MagicPrimeHex = tf.magicPrime
		}
		if tf.magicRoot != "" {
			card.MagicRootHex = tf.magicRoot
		}
		if tf.magicRootPath != "" {
			card.MagicRootPath = tf.magicRootPath
		}
	}
	if err := eng.LoadRSAKeys(ctx); err != nil {
		slog.Debug("装载 RSA 密钥失败", "err", err)
	}
	return card, eng, func() { _ = st.Close() }, nil
}

// buildOptions 组装 payload 构建参数。
func (tf *targetFlags) buildOptions() (command.BuildOptions, error) {
	dialect, set, err := engine.DialectFromString(tf.dialect)
	if err != nil {
		return command.BuildOptions{}, err
	}
	return command.BuildOptions{ExecFunc: tf.execFunc, Dialect: dialect, DialectSet: set}, nil
}

// ---- probe ----

func runProbe(args []string) int {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	var tf targetFlags
	tf.bind(fs)
	_ = fs.Parse(args)

	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	ctx := context.Background()

	card, eng, closer, err := tf.resolveCard(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aspartame probe: %v\n", err)
		return 2
	}
	defer closer()

	buildOpts, err := tf.buildOptions()
	if err != nil {
		fmt.Fprintf(os.Stderr, "aspartame probe: %v\n", err)
		return 2
	}

	res := eng.Probe(ctx, card, engine.ExecOptions{Build: buildOpts, Timeout: tf.timeout})

	if tf.jsonOut {
		out := map[string]any{
			"ok":      res.OK,
			"status":  res.Status,
			"elapsed": res.Elapsed.String(),
			"info":    res.Info,
			"fields":  res.Fields,
			"body":    res.Body,
		}
		if res.Err != nil {
			out["error"] = res.Err.Error()
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Printf("目标：%s (%s, encryptor=%s, charset=%s)\n", card.URL, card.Type, orDash(card.Encryptor), orDash(card.Charset))
		fmt.Printf("HTTP：%d  耗时：%s\n", res.Status, res.Elapsed.Round(time.Millisecond))
		if res.Err != nil {
			fmt.Printf("错误：%v\n", res.Err)
		}
		if res.OK {
			fmt.Println("结果：OK（ASPARTAME_TEST_OK）")
			for _, k := range []string{"os", "host", "user", "ver", "addr", "exec"} {
				if v := res.Fields[k]; v != "" {
					fmt.Printf("  %-5s %s\n", k+":", v)
				}
			}
		} else {
			fmt.Println("结果：未识别到 ASPARTAME_TEST_OK（可能协议/密码/加密器不匹配）")
			if res.Body != "" {
				fmt.Printf("  响应预览：%s\n", preview(res.Body, 300))
			}
		}
	}

	if res.OK {
		return 0
	}
	if res.Err != nil {
		return 2
	}
	return 1
}

// ---- exec ----

func runExec(args []string) int {
	fs := flag.NewFlagSet("exec", flag.ExitOnError)
	var tf targetFlags
	tf.bind(fs)
	cmd := fs.String("cmd", "", "要执行的命令（会按目标语言翻译成 payload）")
	payload := fs.String("payload", "", "直接发送的 payload（不做命令翻译）")
	_ = fs.Parse(args)

	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	ctx := context.Background()
	// CLI exec 也走 JSP 常驻 Shell 诊断路径（固定 key）；/api/command 仍保持一次性。
	ctx = shell.WithJSPKey(ctx, "cli")

	if *cmd == "" && *payload == "" {
		fmt.Fprintln(os.Stderr, "aspartame exec: 需要 --cmd 或 --payload")
		return 2
	}

	card, eng, closer, err := tf.resolveCard(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aspartame exec: %v\n", err)
		return 2
	}
	defer closer()

	buildOpts, err := tf.buildOptions()
	if err != nil {
		fmt.Fprintf(os.Stderr, "aspartame exec: %v\n", err)
		return 2
	}

	if *payload != "" {
		res := eng.Exec(ctx, card, *cmd, engine.ExecOptions{
			Build:      buildOpts,
			Timeout:    tf.timeout,
			RawPayload: *payload,
		})
		if tf.jsonOut {
			out := map[string]any{
				"ok":      res.OK,
				"status":  res.Status,
				"body":    res.Body,
				"rawBody": res.RawBody,
			}
			if res.Err != nil {
				out["error"] = res.Err.Error()
			}
			b, _ := json.MarshalIndent(out, "", "  ")
			fmt.Println(string(b))
		} else {
			if res.RawBody != "" {
				fmt.Print(res.RawBody)
				if !strings.HasSuffix(res.RawBody, "\n") {
					fmt.Println()
				}
			}
			if res.Err != nil {
				fmt.Fprintf(os.Stderr, "aspartame exec: %v\n", res.Err)
				return 2
			}
			if !res.OK {
				fmt.Fprintf(os.Stderr, "aspartame exec: HTTP %d（输出见上）\n", res.Status)
				return 1
			}
		}
		if !res.OK {
			return 1
		}
		return 0
	}

	// 普通命令走终端会话：常用命令由 Java 原生 ops 执行，其余走 JMX 常驻 cmd。
	mgr := eng.Terminal()
	sess := mgr.Create(ctx, card)
	out, cwd, runErr := sess.Exec(ctx, mgr, card, *cmd)
	if tf.jsonOut {
		payload := map[string]any{"ok": runErr == nil, "status": 200, "body": out, "rawBody": out, "cwd": cwd}
		if runErr != nil {
			payload["ok"] = false
			payload["status"] = 0
			payload["error"] = runErr.Error()
		}
		b, _ := json.MarshalIndent(payload, "", "  ")
		fmt.Println(string(b))
	} else {
		if out != "" {
			fmt.Print(out)
			if !strings.HasSuffix(out, "\n") {
				fmt.Println()
			}
		}
		if runErr != nil {
			fmt.Fprintf(os.Stderr, "aspartame exec: %v\n", runErr)
			return 2
		}
	}
	if runErr != nil {
		return 2
	}
	return 0
}

// ---- 小工具 ----

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func preview(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", "\\n")
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
