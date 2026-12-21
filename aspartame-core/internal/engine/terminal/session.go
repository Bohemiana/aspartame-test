package terminal

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"aspartame/internal/engine/shell"
	"aspartame/internal/model"
)

// Session 是一个终端会话（每卡片可多个；cwd 由服务端跟踪）。
type Session struct {
	ID       string
	CardName string

	mu       sync.Mutex // 串行化执行（completion 与 exec 互斥）
	cwd      string
	windows  bool
	user     string
	created  time.Time
	lastSeen time.Time
}

// Cwd 返回当前工作目录。
func (s *Session) Cwd() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cwd
}

// User 返回初始化时探测到的身份（可能为空）。
func (s *Session) User() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.user
}

// Windows 返回目标是否 Windows（用于命令翻译与补全策略）。
func (s *Session) Windows() bool { return s.windows }

// SetCwd 覆盖会话 cwd（不做远端校验，仅供内部初始化/兜底）。
func (s *Session) SetCwd(p string) {
	p = strings.TrimSpace(p)
	if p == "" {
		return
	}
	s.mu.Lock()
	s.cwd = p
	s.mu.Unlock()
}

// SyncCwd 把会话 cwd 切到 dir，并在目标端真实执行 cd + pwd 校验。
// 校验成功返回远端确认后的目录；失败保持原目录并返回错误。
func (s *Session) SyncCwd(ctx context.Context, m *Manager, card *model.Card, dir string) (string, error) {
	dir = strings.TrimSpace(dir)
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx = shell.WithJSPKey(ctx, s.ID)
	if dir == "" {
		return s.cwd, nil
	}
	s.lastSeen = m.now()
	if m.native != nil {
		if _, newCwd, handled, err := m.native(ctx, card, s.cwd, "cd "+dir); handled {
			if err != nil {
				return s.cwd, err
			}
			if newCwd != "" {
				s.cwd = newCwd
			}
			return s.cwd, nil
		}
	}
	probe := `cd "` + dir + `" && pwd`
	if s.windows {
		probe = `cd /d "` + dir + `" && cd`
	}
	out, err := m.execRaw(ctx, card, probe, TimeoutExec)
	if err != nil {
		return s.cwd, err
	}
	if p := parseCdOutput(out, s.windows); p != "" {
		s.cwd = p
		return p, nil
	}
	return s.cwd, fmt.Errorf("无法进入目录: %s", dir)
}

// Exec 执行一条用户命令（含 cd 特判）；返回清洗后的输出与最新 cwd。
//
// 语义对等 Java TerminalWindow.execute：
//   - cmd 以 "cd " 开头 → cd 链（包装后取最后一条路径样行作为新 cwd）；
//   - 其余命令 → `cd "cwd" && cmd`（Windows `cd /d "cwd" && cmd`），命令原样下发；
//   - 目标无响应/超时 → 返回错误 + 已有输出（UI 提示，不改 cwd）。
func (s *Session) Exec(ctx context.Context, m *Manager, card *model.Card, raw string) (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx = shell.WithJSPKey(ctx, s.ID)
	s.lastSeen = m.now()

	cmd := strings.TrimSpace(raw)
	if cmd == "" {
		return "", s.cwd, nil
	}

	// 常用命令走 Java 原生 ops（dir/cd/type/del/whoami/...），不创建进程；
	// 未识别或带 shell 语法的命令由 native 返回 handled=false，继续走下面的
	// JMX 常驻 cmd / 一次性回退。
	if m.native != nil {
		if out, newCwd, handled, err := m.native(ctx, card, s.cwd, cmd); handled {
			if newCwd != "" {
				s.cwd = newCwd
			}
			return CleanOutput(out), s.cwd, err
		}
	}

	if strings.HasPrefix(cmd, "cd ") {
		target := strings.TrimSpace(strings.TrimPrefix(cmd, "cd "))
		out, err := m.execRaw(ctx, card, s.cdCommand(target), TimeoutExec)
		if err != nil {
			return CleanOutput(out), s.cwd, err
		}
		if p := parseCdOutput(out, s.windows); p != "" {
			s.cwd = p
		}
		return CleanOutput(out), s.cwd, nil
	}

	out, err := m.execRaw(ctx, card, s.wrapCommand(cmd), TimeoutExec)
	if err != nil {
		return CleanOutput(out), s.cwd, err
	}
	return CleanOutput(out), s.cwd, nil
}

// Complete TAB 补全：Linux 走 compgen / PATH 扫描，Windows 走 where + dir。
func (s *Session) Complete(ctx context.Context, m *Manager, card *model.Card, input string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx = shell.WithJSPKey(ctx, s.ID)
	s.lastSeen = m.now()

	line, token, firstWord := splitCompletionInput(input)
	if s.windows {
		return s.completeWindows(ctx, m, card, line, token, firstWord)
	}
	return s.completeUnix(ctx, m, card, line, token, firstWord)
}

// splitCompletionInput 取行尾最后一段；不能用 TrimSpace，否则 "cat " 会被当成在补命令本身。
func splitCompletionInput(input string) (line, token string, firstWord bool) {
	line = strings.TrimLeft(input, " \t")
	firstWord = !strings.ContainsAny(line, " \t")
	token = line
	if i := strings.LastIndexAny(line, " \t"); i >= 0 {
		token = line[i+1:]
		firstWord = false
	}
	return line, token, firstWord
}

type candidateList struct {
	seen  map[string]bool
	items []string
}

func newCandidateList() *candidateList {
	return &candidateList{seen: map[string]bool{}}
}

func (c *candidateList) add(name string) {
	if name == "" || c.seen[name] || len(c.items) >= maxCandidates {
		return
	}
	c.seen[name] = true
	c.items = append(c.items, name)
}

func (s *Session) completeUnix(ctx context.Context, m *Manager, card *model.Card, line, token string, firstWord bool) []string {
	baseDir, _ := splitDirToken(token)
	out, err := m.execRaw(ctx, card, posixCompletionProbe(s.cwd, baseDir, firstWord), TimeoutExec)
	if err != nil {
		return nil
	}
	return parseUnixCompletion(out, line, token, firstWord)
}

func posixCompletionProbe(cwd, baseDir string, withCommands bool) string {
	cmd := `cd "` + cwd + `" 2>/dev/null; `
	if withCommands {
		// compgen 是 bash 内建；dash/busybox 下回退扫 PATH 目录。
		cmd += `echo __CMD__; { if command -v compgen >/dev/null 2>&1; then compgen -c; else ls -1 /bin /usr/bin /usr/local/bin /sbin /usr/sbin 2>/dev/null; fi; } | sort -u | head -n 400; `
	}
	return cmd + `echo __FILE__; cd "` + baseDir + `" 2>/dev/null && ls -1 -p 2>/dev/null || ls -1`
}

func parseUnixCompletion(out, line, token string, firstWord bool) []string {
	baseDir, needle := splitDirToken(token)
	blocks := strings.Split(out, "__FILE__")
	res := newCandidateList()
	if firstWord && len(blocks) > 0 {
		var names []string
		for _, f := range strings.Fields(strings.ReplaceAll(blocks[0], "__CMD__", "")) {
			if strings.HasSuffix(f, ":") { // ls 多目录时的 "/bin:" 头
				continue
			}
			names = append(names, f)
		}
		sort.Strings(names)
		for _, f := range names {
			if strings.HasPrefix(f, line) {
				res.add(f)
			}
		}
	}
	if len(blocks) > 1 {
		var files []string
		for _, l := range strings.Split(blocks[1], "\n") {
			l = strings.TrimSpace(strings.TrimSuffix(l, "\r"))
			if l == "" || !strings.HasPrefix(l, needle) {
				continue
			}
			full := baseDir + l
			if (strings.HasSuffix(l, "/") || isLikelyDirectory(l)) && !strings.HasSuffix(full, "/") {
				full += "/"
			}
			files = append(files, full)
		}
		sort.Strings(files)
		for _, f := range files {
			res.add(f)
		}
	}
	return res.items
}

// windowsCommandNames 是 Windows 目标可直接补全的命令：常用 cmd 内建/工具 + 终端会把
// Linux 风格命令翻译过去的别名（cat/ls/rm…），让用户按习惯输入也能看到候选。
var windowsCommandNames = []string{
	"assoc", "attrib", "bcdedit", "bitsadmin", "cacls", "call", "cat", "cd", "certutil",
	"chdir", "chmod", "cipher", "cls", "cmd", "color", "compact", "copy", "cp", "cscript",
	"curl", "date", "del", "dir", "diskpart", "driverquery", "echo", "endlocal", "erase",
	"expand", "exit", "fc", "find", "findstr", "for", "free", "ftype", "gpresult", "gpupdate",
	"goto", "grep", "hostname", "icacls", "if", "ifconfig", "ipconfig", "kill", "killall",
	"ldifde", "ll", "logoff", "ls", "md", "mkdir", "mklink", "more", "move", "mshta", "mv",
	"net", "netstat", "nltest", "nslookup", "openfiles", "path", "pause", "ping", "pnputil",
	"popd", "powercfg", "powershell", "prompt", "ps", "pushd", "pwd", "query", "qwinsta",
	"rd", "reg", "ren", "rename", "rm", "rmdir", "robocopy", "route", "runas", "sc",
	"schtasks", "set", "setlocal", "shift", "shutdown", "start", "systeminfo", "takeown",
	"taskkill", "tasklist", "telnet", "time", "timeout", "title", "touch", "tracert", "tree",
	"type", "tzutil", "ver", "verify", "vol", "w32tm", "wevtutil", "where", "which", "whoami",
	"wmic", "wscript", "xcopy",
}

func (s *Session) completeWindows(ctx context.Context, m *Manager, card *model.Card, line, token string, firstWord bool) []string {
	baseDir, needle := splitWinDirToken(token)
	out, err := m.execRaw(ctx, card, windowsCompletionProbe(s.cwd, baseDir, needle, firstWord), TimeoutExec)
	if err != nil {
		return nil
	}
	return parseWindowsCompletion(out, line, token, firstWord)
}

// windowsCompletionProbe 生成 Windows 补全探测：where 查 PATH，dir 分列文件与目录。
func windowsCompletionProbe(cwd, baseDir, needle string, withCommands bool) string {
	remote := `cd /d "` + cwd + `" 2>nul & echo __CMD__ & `
	if withCommands {
		remote += `where "` + needle + `*" 2>nul & `
	}
	return remote + `echo __FILE__ & cd /d "` + baseDir + `" 2>nul & dir /b /a-d "` + needle + `*" 2>nul & ` +
		`echo __DIR__ & dir /b /ad "` + needle + `*" 2>nul`
}

func parseWindowsCompletion(out, line, token string, firstWord bool) []string {
	baseDir, needle := splitWinDirToken(token)
	res := newCandidateList()
	if firstWord {
		names := append([]string{}, windowsCommandNames...)
		seen := make(map[string]bool, len(names))
		for _, n := range names {
			seen[strings.ToLower(n)] = true
		}
		head := strings.Split(out, "__FILE__")[0]
		for _, l := range strings.Split(head, "\n") {
			b := windowsBaseName(l)
			if b == "" || seen[strings.ToLower(b)] {
				continue
			}
			seen[strings.ToLower(b)] = true
			names = append(names, b)
		}
		sort.Strings(names)
		prefix := strings.ToLower(line)
		for _, n := range names {
			if strings.HasPrefix(strings.ToLower(n), prefix) {
				res.add(n)
			}
		}
	}
	parts := strings.Split(out, "__DIR__")
	fileBlock := ""
	if fb := strings.Split(parts[0], "__FILE__"); len(fb) > 1 {
		fileBlock = fb[1]
	}
	dirBlock := ""
	if len(parts) > 1 {
		dirBlock = parts[1]
	}
	addWindowsEntries(res, baseDir, needle, fileBlock, "")
	addWindowsEntries(res, baseDir, needle, dirBlock, `\`)
	return res.items
}

// CompletionProbe 生成补全探测命令；终端会话与 bypass 命令输入共用。
func CompletionProbe(input, cwd string, windows bool) string {
	_, token, firstWord := splitCompletionInput(input)
	if windows {
		baseDir, needle := splitWinDirToken(token)
		return windowsCompletionProbe(cwd, baseDir, needle, firstWord)
	}
	baseDir, _ := splitDirToken(token)
	return posixCompletionProbe(cwd, baseDir, firstWord)
}

// ParseCompletion 解析补全探测输出为候选列表。
func ParseCompletion(out, input string, windows bool) []string {
	line, token, firstWord := splitCompletionInput(input)
	if windows {
		return parseWindowsCompletion(out, line, token, firstWord)
	}
	return parseUnixCompletion(out, line, token, firstWord)
}

// windowsBaseName 从 where 输出的一行里取可执行文件名（去掉 .exe/.cmd/.bat/.com）。
func windowsBaseName(line string) string {
	line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
	if line == "" || strings.Contains(line, "INFO:") {
		return ""
	}
	idx := strings.LastIndexAny(line, `\/`)
	if idx < 0 {
		return "" // 只接受路径行，过滤 where 的提示文字
	}
	base := line[idx+1:]
	lower := strings.ToLower(base)
	for _, ext := range []string{".exe", ".cmd", ".bat", ".com"} {
		if strings.HasSuffix(lower, ext) {
			return base[:len(base)-len(ext)]
		}
	}
	return base
}

func addWindowsEntries(res *candidateList, baseDir, needle, block, suffix string) {
	var entries []string
	for _, l := range strings.Split(block, "\n") {
		l = strings.TrimSpace(strings.TrimSuffix(l, "\r"))
		if l == "" || !strings.HasPrefix(strings.ToLower(l), strings.ToLower(needle)) {
			continue
		}
		entries = append(entries, l)
	}
	sort.Strings(entries)
	for _, e := range entries {
		res.add(baseDir + e + suffix)
	}
}

// ---- 命令包装（对等 Java）----

func (s *Session) cdCommand(target string) string {
	if s.windows {
		return `cd /d "` + s.cwd + `" && cd "` + target + `" 2>&1 && cd`
	}
	return `cd "` + s.cwd + `" && cd "` + target + `" 2>&1 && pwd`
}

func (s *Session) wrapCommand(cmd string) string {
	if s.windows {
		return `cd /d "` + s.cwd + `" && ` + cmd
	}
	return `cd "` + s.cwd + `" && ` + cmd
}

// parseCdOutput 从 cd 链输出里取"最后一条路径样行"（对等 Java execute 的 cd 分支）。
func parseCdOutput(out string, windows bool) string {
	lines := strings.Split(out, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(strings.TrimSuffix(lines[i], "\r"))
		if line == "" {
			continue
		}
		if windows {
			if isDrivePath(line) || strings.HasPrefix(line, `\`) || strings.HasPrefix(line, "/") {
				return line
			}
		} else {
			if strings.HasPrefix(line, "/") || strings.HasPrefix(line, "~") {
				return line
			}
		}
	}
	return ""
}

func isDrivePath(line string) bool {
	if len(line) < 2 {
		return false
	}
	c := line[0]
	return ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) && line[1] == ':'
}

// ---- 补全辅助 ----

// splitDirToken 把最后一段参数拆成 baseDir（含尾斜杠）与 token（末段前缀）。
func splitDirToken(raw string) (string, string) {
	if idx := strings.LastIndex(raw, "/"); idx >= 0 {
		return raw[:idx+1], raw[idx+1:]
	}
	return "", raw
}

// splitWinDirToken 同 splitDirToken，但 Windows 的 \ 与 / 都算分隔符。
func splitWinDirToken(raw string) (string, string) {
	if idx := strings.LastIndexAny(raw, `\/`); idx >= 0 {
		return raw[:idx+1], raw[idx+1:]
	}
	return "", raw
}

// isLikelyDirectory 名称无点号 → 大概率是目录（对等 Java；ls -p 的目录带 / 已被优先识别）。
func isLikelyDirectory(name string) bool {
	return !strings.Contains(name, ".")
}

// firstNonEmptyLine 取首个非空行（trim 后）。
func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line != "" {
			return line
		}
	}
	return ""
}
