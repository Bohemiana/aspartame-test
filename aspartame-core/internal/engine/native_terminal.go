package engine

import (
	"context"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"

	"aspartame/internal/engine/command"
	"aspartame/internal/engine/connection"
	"aspartame/internal/engine/fileops"
	"aspartame/internal/model"
)

// nativeTerminal 是终端的常用命令执行器：dir/cd/type/del/... 直接调用目标端
// 现有的 Java op（AsList/AsRead/AsStat/...），不创建任何进程；未识别或带 shell
// 语法的命令返回 handled=false，由 Session 回退到 JMX 常驻 cmd / 一次性路径。
func (e *Engine) nativeTerminal(ctx context.Context, card *model.Card, cwd, raw string) (string, string, bool, error) {
	if e == nil || e.files == nil || card == nil {
		return "", "", false, nil
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || nativeUnsafe(raw) || command.IsWindowsDetached(raw) {
		return "", "", false, nil
	}
	args, ok := splitNativeArgs(raw)
	if !ok || len(args) == 0 {
		return "", "", false, nil
	}
	name := strings.ToLower(args[0])
	windows := connection.DetectOS(card).IsWindows()

	// cmd 把 echo. 当成无空格分隔的 echo：echo. 输出空行，echo.abc 输出 .abc。
	if strings.HasPrefix(name, "echo.") {
		if name == "echo." {
			return "\r\n", "", true, nil
		}
		return raw[4:] + "\r\n", "", true, nil
	}

	switch name {
	case "dir":
		return e.nativeDir(ctx, card, cwd, args[1:], windows)
	case "ls":
		// Linux 的 ls 交给目标 shell：原生实现只覆盖 Windows dir 的格式，
		// 且 ls 的 -a/-l/-al 等参数必须原样保留；否则会被当成路径。
		if !windows {
			return "", "", false, nil
		}
		return e.nativeDir(ctx, card, cwd, args[1:], windows)
	case "cd", "chdir":
		return e.nativeCd(ctx, card, cwd, args[1:], windows)
	case "pwd":
		if len(args) > 1 {
			return "", "", false, nil
		}
		return cwd + "\r\n", cwd, true, nil
	case "type", "cat":
		return e.nativeType(ctx, card, cwd, args[1:], windows)
	case "del", "erase":
		return e.nativeDelete(ctx, card, cwd, args[1:], windows, false)
	case "rmdir", "rd":
		return e.nativeDelete(ctx, card, cwd, args[1:], windows, true)
	case "mkdir", "md":
		return e.nativeMkdir(ctx, card, cwd, args[1:], windows)
	case "copy":
		return e.nativeCopyMove(ctx, card, cwd, args[1:], windows, false)
	case "move":
		return e.nativeCopyMove(ctx, card, cwd, args[1:], windows, true)
	case "drives":
		if len(args) > 1 {
			return "", "", false, nil
		}
		return e.nativeDrives(ctx, card)
	case "echo":
		return nativeEcho(raw, args)
	case "cls", "clear":
		if len(args) > 1 {
			return "", "", false, nil
		}
		return "\x1b[2J\x1b[H", cwd, true, nil
	// whoami 不再走探针缓存：探针的 user 字段是脚本文件属主（常见 root），
	// 不是进程有效用户；交给目标 shell/自动绕过执行真实 whoami。
	case "hostname":
		if len(args) > 1 {
			return "", "", false, nil
		}
		return e.nativeProbeField(ctx, card, "host")
	}
	return "", "", false, nil
}

func nativeUnsafe(s string) bool {
	return strings.ContainsAny(s, "|&<>^%*?\r\n")
}

func splitNativeArgs(s string) ([]string, bool) {
	out := make([]string, 0, 8)
	var b strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				b.WriteByte(c)
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case ' ', '\t':
			if b.Len() > 0 {
				out = append(out, b.String())
				b.Reset()
			}
		default:
			b.WriteByte(c)
		}
	}
	if quote != 0 {
		return nil, false
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out, true
}

func nativeIsAlpha(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func nativeCleanWin(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	p = path.Clean(p)
	if p == "." {
		return "."
	}
	if len(p) == 2 && p[1] == ':' {
		return p + "/"
	}
	return p
}

// nativeResolvePath 把用户路径解析成目标端绝对路径（Windows 统一正斜杠，
// Unix 保持 /）。不做远端校验；cd 用 Stat 校验，其余 op 自己会报错。
func nativeResolvePath(cwd, arg string, windows bool) string {
	arg = strings.TrimSpace(arg)
	arg = strings.ReplaceAll(arg, `\`, "/")
	if windows {
		if len(arg) >= 2 && nativeIsAlpha(arg[0]) && arg[1] == ':' {
			return nativeCleanWin(arg)
		}
		if strings.HasPrefix(arg, "//") {
			return arg // UNC 原样交给目标端
		}
		if strings.HasPrefix(arg, "/") {
			drive := "C:"
			if len(cwd) >= 2 && nativeIsAlpha(cwd[0]) && cwd[1] == ':' {
				drive = cwd[:2]
			}
			return nativeCleanWin(drive + arg)
		}
		if arg == "" {
			return nativeCleanWin(cwd)
		}
		c := strings.TrimRight(cwd, "/")
		if c == "" {
			c = "."
		}
		return nativeCleanWin(c + "/" + arg)
	}
	if arg == "" {
		return cwd
	}
	if strings.HasPrefix(arg, "/") {
		return path.Clean(arg)
	}
	c := strings.TrimRight(cwd, "/")
	if c == "" {
		c = "."
	}
	return path.Clean(c + "/" + arg)
}

// hasUnixFlag 判断参数里是否带 -a/-l/-al 这类 Unix 开关：
// 原生实现只理解 Windows 的 /a、/b、/w，遇到 - 开关必须回退给 shell。
func hasUnixFlag(args []string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "-") && a != "-" {
			return true
		}
	}
	return false
}

func (e *Engine) nativeDir(ctx context.Context, card *model.Card, cwd string, args []string, windows bool) (string, string, bool, error) {
	if hasUnixFlag(args) {
		return "", "", false, nil
	}
	bare := false
	var p string
	for _, a := range args {
		if strings.HasPrefix(a, "/") {
			switch strings.ToLower(a) {
			case "/b":
				bare = true
			case "/a", "/w":
				// List 本身包含全部条目；/w 只影响排版，忽略。
			default:
				return "", "", false, nil
			}
			continue
		}
		if p != "" {
			return "", "", false, nil
		}
		p = a
	}
	dir := cwd
	if p != "" {
		dir = nativeResolvePath(cwd, p, windows)
	}
	entries, err := e.files.List(ctx, card, dir)
	if err != nil {
		return "dir: " + err.Error() + "\r\n", cwd, true, err
	}
	if len(entries) == 0 {
		// fileops.List 对“目录不存在/不可读”返回空；这里用 Exists 区分真正的空目录。
		ok, existsErr := e.files.Exists(ctx, card, dir)
		if existsErr != nil {
			return "dir: " + existsErr.Error() + "\r\n", cwd, true, existsErr
		}
		if !ok {
			return "File Not Found\r\n", cwd, true, fmt.Errorf("File Not Found: %s", dir)
		}
	}
	if bare {
		var b strings.Builder
		for _, it := range entries {
			b.WriteString(it.Name)
			b.WriteString("\r\n")
		}
		return b.String(), cwd, true, nil
	}
	return formatNativeDir(dir, entries), cwd, true, nil
}

func formatNativeDir(dir string, entries []fileops.Entry) string {
	var b strings.Builder
	b.WriteString("\r\n ")
	b.WriteString(dir)
	b.WriteString(" 的目录\r\n\r\n")
	var files, dirs int
	var total int64
	for _, it := range entries {
		mt := it.MTime
		if mt == "" {
			mt = "                   "
		}
		if it.Dir {
			dirs++
			fmt.Fprintf(&b, "%-19s    <DIR>          %s\r\n", mt, it.Name)
		} else {
			files++
			total += it.Size
			fmt.Fprintf(&b, "%-19s    %15s    %s\r\n", mt, nativeSize(it.Size), it.Name)
		}
	}
	fmt.Fprintf(&b, "\r\n               %d 个文件 %s\r\n", files, nativeSize(total))
	fmt.Fprintf(&b, "               %d 个目录\r\n", dirs)
	return b.String()
}

func nativeSize(n int64) string {
	s := strconv.FormatInt(n, 10)
	if n < 1000 {
		return s
	}
	var b strings.Builder
	pre := len(s) % 3
	if pre > 0 {
		b.WriteString(s[:pre])
	}
	for i := pre; i < len(s); i += 3 {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func (e *Engine) nativeCd(ctx context.Context, card *model.Card, cwd string, args []string, windows bool) (string, string, bool, error) {
	if hasUnixFlag(args) {
		return "", "", false, nil
	}
	paths := make([]string, 0, 1)
	for _, a := range args {
		if strings.EqualFold(a, "/d") && windows {
			continue
		}
		paths = append(paths, a)
	}
	if len(paths) == 0 {
		return cwd + "\r\n", cwd, true, nil
	}
	if len(paths) > 1 {
		return "", "", false, nil
	}
	target := nativeResolvePath(cwd, paths[0], windows)
	st, err := e.files.Stat(ctx, card, target, false)
	if err != nil {
		// 目标 PHP 常把 open_basedir 限制在 webshell 目录，PHP 的 stat 可能
		// 无法访问 / 或上级目录，但 shell 的 cd 可以。交给 shell 的 cd 分支，
		// 由 "cd dir && pwd" 真实校验并更新会话 cwd。
		return "", "", false, nil
	}
	if !strings.EqualFold(strings.TrimSpace(st.Fields["ISDIR"]), "true") {
		err = fmt.Errorf("不是目录: %s", target)
		return "cd: " + err.Error() + "\r\n", cwd, true, err
	}
	if p := strings.TrimSpace(st.Fields["PATH"]); p != "" {
		if windows {
			p = nativeCleanWin(p)
		}
		target = p
	}
	return target + "\r\n", target, true, nil
}

func (e *Engine) nativeType(ctx context.Context, card *model.Card, cwd string, args []string, windows bool) (string, string, bool, error) {
	if len(args) != 1 || strings.HasPrefix(args[0], "/") || strings.HasPrefix(args[0], "-") {
		return "", "", false, nil
	}
	p := nativeResolvePath(cwd, args[0], windows)
	text, _, _, err := e.files.ReadText(ctx, card, p)
	if err != nil {
		// open_basedir / 权限限制可能只挡 PHP 文件 API，不挡 shell；回退 shell。
		return "", "", false, nil
	}
	return text, cwd, true, nil
}

func (e *Engine) nativeDelete(ctx context.Context, card *model.Card, cwd string, args []string, windows, wantDir bool) (string, string, bool, error) {
	if hasUnixFlag(args) {
		return "", "", false, nil
	}
	var paths []string
	for _, a := range args {
		if strings.HasPrefix(a, "/") {
			switch strings.ToLower(a) {
			case "/q", "/f":
				// 无交互模式；fileops 本来就不弹确认。
			case "/s":
				return "", "", false, nil // 递归删除交给 shell
			default:
				return "", "", false, nil
			}
			continue
		}
		paths = append(paths, a)
	}
	if len(paths) == 0 {
		return "", "", true, nil
	}
	var out strings.Builder
	for _, a := range paths {
		p := nativeResolvePath(cwd, a, windows)
		st, err := e.files.Stat(ctx, card, p, false)
		if err != nil {
			return out.String() + "del: " + err.Error() + "\r\n", cwd, true, err
		}
		isDir := strings.EqualFold(strings.TrimSpace(st.Fields["ISDIR"]), "true")
		if isDir != wantDir {
			msg := "不是文件: " + p
			if wantDir {
				msg = "不是目录: " + p
			}
			return out.String() + msg + "\r\n", cwd, true, fmt.Errorf("%s", msg)
		}
		res := e.files.Delete(ctx, card, p, isDir)
		if !res.Success {
			return out.String() + res.Message + "\r\n", cwd, true, fmt.Errorf("%s", res.Message)
		}
		out.WriteString(res.Message)
		out.WriteString("\r\n")
	}
	return out.String(), cwd, true, nil
}

func (e *Engine) nativeMkdir(ctx context.Context, card *model.Card, cwd string, args []string, windows bool) (string, string, bool, error) {
	if len(args) == 0 || hasUnixFlag(args) {
		return "", "", false, nil
	}
	var out strings.Builder
	for _, a := range args {
		if strings.HasPrefix(a, "/") {
			return "", "", false, nil
		}
		p := nativeResolvePath(cwd, a, windows)
		res := e.files.Mkdir(ctx, card, p)
		if !res.Success {
			return out.String() + res.Message + "\r\n", cwd, true, fmt.Errorf("%s", res.Message)
		}
		out.WriteString(res.Message)
		out.WriteString("\r\n")
	}
	return out.String(), cwd, true, nil
}

func (e *Engine) nativeCopyMove(ctx context.Context, card *model.Card, cwd string, args []string, windows, move bool) (string, string, bool, error) {
	if hasUnixFlag(args) {
		return "", "", false, nil
	}
	paths := make([]string, 0, 2)
	for _, a := range args {
		if strings.HasPrefix(a, "/") {
			switch strings.ToLower(a) {
			case "/y", "/v":
			default:
				return "", "", false, nil
			}
			continue
		}
		paths = append(paths, a)
	}
	if len(paths) != 2 {
		return "", "", false, nil
	}
	src := nativeResolvePath(cwd, paths[0], windows)
	dst := nativeResolvePath(cwd, paths[1], windows)
	var res fileops.OpResult
	if move {
		res = e.files.MovePath(ctx, card, src, dst)
	} else {
		res = e.files.CopyPath(ctx, card, src, dst)
	}
	if !res.Success {
		return res.Message + "\r\n", cwd, true, fmt.Errorf("%s", res.Message)
	}
	return res.Message + "\r\n", cwd, true, nil
}

func (e *Engine) nativeDrives(ctx context.Context, card *model.Card) (string, string, bool, error) {
	entries, err := e.files.List(ctx, card, "/")
	if err != nil {
		return "drives: " + err.Error() + "\r\n", "", true, err
	}
	var b strings.Builder
	for _, it := range entries {
		b.WriteString(it.Name)
		b.WriteString("\r\n")
	}
	return b.String(), "", true, nil
}

func nativeEcho(raw string, args []string) (string, string, bool, error) {
	if len(args) == 1 {
		if strings.EqualFold(args[0], "echo.") {
			return "\r\n", "", true, nil
		}
		return "ECHO is on.\r\n", "", true, nil
	}
	lower := strings.ToLower(args[1])
	if lower == "off" || lower == "on" {
		return "", "", false, nil // 改变 shell 状态，交给 shell
	}
	if len(args) == 2 && args[1] == "." {
		return "\r\n", "", true, nil
	}
	idx := strings.Index(strings.ToLower(raw), "echo")
	body := ""
	if idx >= 0 {
		body = strings.TrimLeft(raw[idx+4:], " \t")
	}
	return body + "\r\n", "", true, nil
}

func (e *Engine) nativeProbeField(ctx context.Context, card *model.Card, field string) (string, string, bool, error) {
	res := e.Probe(ctx, card, ExecOptions{Timeout: 15 * time.Second})
	if res == nil || !res.OK {
		return "", "", false, nil
	}
	v := strings.TrimSpace(res.Fields[field])
	if v == "" {
		return "", "", false, nil
	}
	return v + "\r\n", "", true, nil
}
