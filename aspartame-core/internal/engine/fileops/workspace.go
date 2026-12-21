package fileops

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"path"
	"strings"

	"aspartame/internal/engine/csgen"
	"aspartame/internal/engine/jpsexec"
	"aspartame/internal/engine/shell"
	"aspartame/internal/model"
)

// 本文件对等 Java：
//   - FileService.getRemoteOsAndPwd / parseWebshellDirResponse（JSP/PHP 探测）
//   - web AspartameController.fetchShellWorkspace（各语言工作目录）
//   - GUI ShellCwdResolver（失败回落链）

// Workspace 探测目标工作目录（返回归一化后的路径；失败返回 error 让 UI 回落到 "/"）。
func (s *Service) workspaceUncached(ctx context.Context, card *model.Card) (string, error) {
	// 用户在文件管理中明确指定的目录优先于任何自动探测；标记和路径都按卡片保存。
	if card.WebshellDirManual {
		if dir := strings.ReplaceAll(strings.TrimSpace(card.WebshellDir), `\`, "/"); dir != "" {
			return dir, nil
		}
	}

	lang := langOf(card)
	var attempts []string
	record := func(step string, resp *shell.Response) {
		if resp == nil {
			attempts = append(attempts, step+"=nil")
			return
		}
		attempts = append(attempts, fmt.Sprintf("%s(status=%d,ok=%v,err=%v,body=%s)",
			step, resp.Status, resp.OK, resp.Err, clip(strings.TrimSpace(resp.RawBody), 260)))
	}

	// 各语言探针的语义并不统一：PHP getcwd 是进程 cwd、JSP user.dir 是 JVM
	// 启动目录、旧版 .NET MAGIC 壳传的是应用根而非壳目录，直接信任都会差
	// 一级或完全走错。统一以「候选目录下存在卡片 URL 的壳文件」为验收标准：
	// 先以探针值本身为候选，再按 URL 目录段逐级推导候选，Exists 验证通过
	// 才接受（推导规则见 workspaceCandidates）；全部未通过时仅把非根的
	// 探针值留作回落，兼容 URL 重写/壳文件改名等 Exists 必然失败的场景。
	var fallback string
	tryDir := func(dir string) (string, bool) {
		dir = normalizeWorkspace(dir)
		if dir == "" {
			return "", false
		}
		for _, cand := range workspaceCandidates(dir, card.URL) {
			if s.shellFileAt(ctx, card, cand) {
				return wsNorm(cand), true
			}
		}
		if !isRootLike(dir) && fallback == "" {
			fallback = wsNorm(dir)
		}
		return "", false
	}

	switch lang {
	case "PHP":
		// 优先 SCRIPT_FILENAME 经 realpath 规范化后的目录（壳文件自身路径，
		// 绝对且无相对段）：getcwd 是进程 cwd，在 FPM/面板等场景下可能落在
		// 别处；realpath 失败（如 open_basedir）才回落 getcwd 与 $_SERVER['PWD']。
		cmd := "echo '===PWDDETECT===' . php_uname('s') . '|' . " +
			"(isset($_SERVER['SCRIPT_FILENAME']) && $_SERVER['SCRIPT_FILENAME'] !== '' && ($rp = realpath($_SERVER['SCRIPT_FILENAME'])) ? dirname($rp) : " +
			"(function_exists('getcwd') ? getcwd() : (isset($_SERVER['PWD']) ? $_SERVER['PWD'] : '')));"
		resp := s.exec(ctx, card, cmd, TimeoutDefault)
		if dir := parsePwdDetect(resp.RawBody); dir != "" {
			if v, ok := tryDir(dir); ok {
				return v, nil
			}
		}
		record("php-script-dir", resp)

	case "JSP":
		// 1) 卡片缓存先验证再信任（旧探测的错误值可能已落库）：根目录视为无效
		//    缓存，历史探测在 user.dir="/" 时会把 "/" 写进卡片。
		if dir := normalizeWorkspace(card.WebshellDir); dir != "" && !isRootLike(dir) {
			if v, ok := tryDir(dir); ok {
				return v, nil
			}
		}
		// 2) 客户端推断 webapp 目录：catalina.base + URL 上下文拼候选，
		//    再用 AsExists 验证 webshell 文件确实存在（壳里不加任何逻辑）。
		//    已验证的推断必须排在未验证的 user.dir 之前：user.dir 是 JVM
		//    启动目录（常为 catalina 的 bin），非根时同样没有信息量。
		if base := s.jspCatalinaBase(ctx, card); base != "" {
			if u, err := url.Parse(strings.TrimSpace(card.URL)); err == nil {
				file := path.Base(u.Path)
				if file != "" && file != "." && file != "/" {
					for _, dir := range jspWebappDirCandidates(base, u.Path) {
						if s.jspFileExists(ctx, card, dir+"/"+file) {
							slog.Debug("fileops: JSP webapp 目录推断成功", "card", card.Name, "dir", dir, "file", file)
							return dir, nil
						}
					}
				}
			}
		}
		// 3) OpWs：壳里不加 webroot 推断，op 返回 JVM 的 user.dir（可能是根，由 tryDir 验证）。
		resp := s.exec(ctx, card, jpsexec.Call(jpsexec.OpWs), TimeoutDefault)
		record("jsp-user-dir", resp)
		if dir := parseDirLines(resp.RawBody, true); dir != "" {
			if v, ok := tryDir(dir); ok {
				slog.Debug("fileops: JSP 工作目录探测成功", "card", card.Name, "dir", v, "body", clip(resp.RawBody, 300))
				return v, nil
			}
		}

		// 4) pwd 系统命令（翻译后）
		if payload, err := s.translateCmd(card, "pwd"); err == nil {
			resp = s.exec(ctx, card, payload, TimeoutDefault)
			record("jsp-pwd", resp)
			if dir := normalizeWorkspace(lastCleanLine(stripTags(resp.RawBody))); dir != "" {
				if v, ok := tryDir(dir); ok {
					return v, nil
				}
			}
		}

	case "ASP":
		resp := s.exec(ctx, card, `Response.Write Server.MapPath(".")`, TimeoutDefault)
		if dir := normalizeWorkspace(firstCleanLine(stripTags(resp.RawBody))); dir != "" {
			if v, ok := tryDir(dir); ok {
				return v, nil
			}
		}
		record("asp-mappath", resp)

	case "ASPX", "ASHX", "ASMX":
		// OpWs 的 W 由壳装载点传入：现行壳均为壳文件所在目录，仅旧版
		// MAGIC/MAGIC_XOR 壳传应用根（MapPath("/")）。allowRoot=true 让根
		// 目录部署的壳也能进验证，是否成立由 tryDir 的 Exists 决定。
		if jpsexec.IsDotNetMode(card.Encryptor) {
			resp := s.exec(ctx, card, jpsexec.CallDotNet(jpsexec.OpWs), TimeoutDefault)
			record("dotnet-physical-path", resp)
			if dir := parseDirLines(resp.RawBody, true); dir != "" {
				if v, ok := tryDir(dir); ok {
					return v, nil
				}
			}
			break
		}
		resp := s.exec(ctx, card, csgen.PhysicalAppPath(csDialectOf(card)), TimeoutDefault)
		record("cs-physical-path", resp)
		if dir := normalizeWorkspace(firstCleanLine(stripTags(resp.RawBody))); dir != "" {
			if v, ok := tryDir(dir); ok {
				return v, nil
			}
		}
	}

	if fallback != "" {
		slog.Warn("fileops: 工作目录未通过壳文件验证，回落到未验证的探针值",
			"card", card.Name, "type", card.Type, "dir", fallback,
			"attempts", strings.Join(attempts, " | "))
		return fallback, nil
	}

	slog.Warn("fileops: 获取工作目录失败",
		"card", card.Name, "type", card.Type, "os", card.OS, "webshellDir", card.WebshellDir,
		"attempts", strings.Join(attempts, " | "))
	return "", fmt.Errorf("获取工作目录失败")
}

// parsePwdDetect 解析 "===PWDDETECT===os|dir"（对等 FileService.getRemoteOsAndPwd 后半段）。
func parsePwdDetect(body string) string {
	idx := strings.Index(body, "===PWDDETECT===")
	if idx < 0 {
		return ""
	}
	payload := strings.TrimSpace(body[idx+len("===PWDDETECT==="):])
	parts := strings.SplitN(payload, "|", 2)
	dir := payload
	if len(parts) == 2 {
		dir = parts[1]
	}
	if nl := strings.IndexAny(dir, "\r\n"); nl >= 0 {
		dir = dir[:nl]
	}
	if lt := strings.Index(dir, "<"); lt >= 0 {
		dir = dir[:lt]
	}
	dir = normalizeWorkspace(dir)
	if dir == "" {
		return ""
	}
	// 根目录也可能是真实壳目录（壳部署在盘根/站点根），是否成立由调用方
	// 的 Exists 验证决定；信息量为零的根探针验证失败后不会成为回落值。
	return dir
}

// parseDirLines 解析 v2 模板的 "DIR:<path>" 行（兼容 v1 首行结果）。
// parseDirLines 解析 DIR: 行；allowRoot=true 时根目录也算有效答案
// （JSP 壳不再计算 webroot，user.dir 就是 "/" 时如实返回）。
func parseDirLines(body string, allowRoot bool) string {
	var dir string
	sawV2 := false
	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if strings.HasPrefix(line, "DIR:") {
			sawV2 = true
			dir = strings.TrimSpace(line[len("DIR:"):])
		}
	}
	if !sawV2 {
		dir = firstCleanLine(body)
	}
	dir = normalizeWorkspace(dir)
	if dir == "" || (!allowRoot && isRootLike(dir)) {
		return ""
	}
	return dir
}

// normalizeWorkspace 归一化路径：保留盘符、正斜杠、去尾斜杠（对等 Java normalizeWorkspacePath）。
func normalizeWorkspace(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	// 去引号
	raw = strings.Trim(raw, `"'`)
	if len(raw) >= 2 && raw[1] == ':' && isDriveLetter(raw[0]) {
		drive := strings.ToUpper(raw[:2])
		rest := strings.ReplaceAll(raw[2:], `\`, "/")
		for strings.Contains(rest, "//") {
			rest = strings.ReplaceAll(rest, "//", "/")
		}
		if rest != "" && !strings.HasPrefix(rest, "/") {
			rest = "/" + rest
		}
		rest = strings.TrimSuffix(rest, "/")
		return stripShellFilename(drive + rest)
	}
	out := strings.ReplaceAll(raw, `\`, "/")
	for strings.Contains(out, "//") {
		out = strings.ReplaceAll(out, "//", "/")
	}
	if out != "" && !strings.HasPrefix(out, "/") {
		out = "/" + out
	}
	if len(out) > 1 {
		out = strings.TrimSuffix(out, "/")
	}
	return stripShellFilename(out)
}

// shellFileExts 是各语言 webshell 的后缀。执行器池的旧版本把
// Request.PhysicalPath（壳文件本身）当成工作目录返回，导致文件管理器
// 把 .aspx 当目录，列目录/上传全部失败。即使目标端 DLL 未更新，客户端
// 也在这里把壳文件归一化成其父目录。
var shellFileExts = []string{".php", ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".asmx"}

func stripShellFilename(dir string) string {
	dir = strings.ReplaceAll(strings.TrimSpace(dir), `\`, "/")
	lower := strings.ToLower(dir)
	for _, ext := range shellFileExts {
		if !strings.HasSuffix(lower, ext) {
			continue
		}
		parent := path.Dir(dir)
		if len(parent) == 2 && parent[1] == ':' {
			parent += "/" // path.Dir("C:/shell.aspx") => "C:"
		}
		if parent != "" && parent != "." {
			return parent
		}
	}
	return dir
}

// StripShellFilename 把误传的 webshell 文件路径归一化为其父目录。
// API 层（上传/文件列表）可直接用它兜底旧卡片里缓存的坏 webshellDir。
func StripShellFilename(dir string) string { return stripShellFilename(dir) }

// LooksLikeShellFile 判断路径是否指向一个 webshell 文件而不是目录。
func LooksLikeShellFile(p string) bool {
	p = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"))
	for _, ext := range shellFileExts {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

// firstCleanLine 取首个非空/非 HTML 行。
func firstCleanLine(body string) string {
	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "<") || strings.HasPrefix(line, "ERROR") {
			continue
		}
		return line
	}
	return ""
}

// lastCleanLine 取最后一个非空行（pwd 输出通常在最后）。
func lastCleanLine(body string) string {
	lines := strings.Split(body, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(strings.TrimSuffix(lines[i], "\r"))
		if line != "" && !strings.HasPrefix(line, "<") {
			return line
		}
	}
	return ""
}

// stripTags 去掉 HTML 标签（部分 shell 的 banner 会包一层 HTML）。
func stripTags(s string) string {
	var b strings.Builder
	inTag := false
	for _, r := range s {
		switch {
		case r == '<':
			inTag = true
		case r == '>':
			inTag = false
		case !inTag:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// jspCatalinaBase 从 AsSys 输出里取 "Catalina Base: <path>"（拿不到返回空串）。
func (s *Service) jspCatalinaBase(ctx context.Context, card *model.Card) string {
	resp := s.exec(ctx, card, jpsexec.Call(jpsexec.OpSys), TimeoutDefault)
	if resp == nil {
		return ""
	}
	for _, line := range strings.Split(resp.RawBody, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Catalina Base:") {
			v := strings.TrimSpace(strings.TrimPrefix(line, "Catalina Base:"))
			if v != "" && !strings.EqualFold(v, "null") {
				return v
			}
		}
	}
	return ""
}

// jspFileExists 用 AsExists 验证远端文件是否存在（OK/FAIL）。
func (s *Service) jspFileExists(ctx context.Context, card *model.Card, p string) bool {
	resp := s.exec(ctx, card, jpsexec.Call(jpsexec.OpExists, p), TimeoutDefault)
	return resp != nil && strings.EqualFold(strings.TrimSpace(resp.RawBody), "OK")
}

// jspWebappDirCandidates 由 catalina.base 与 webshell 的 URL 路径生成候选 webapp 目录：
// /manic/eval.jsp 既可能是 context=/manic 的 docBase，也可能是 ROOT 下的子目录。
func jspWebappDirCandidates(base, urlPath string) []string {
	base = strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(base), `\`, "/"), "/")
	if base == "" {
		return nil
	}
	p := path.Clean("/" + strings.TrimSpace(urlPath))
	dir := path.Dir(p)
	if dir == "/" {
		return []string{base + "/webapps/ROOT"}
	}
	return []string{base + "/webapps" + dir, base + "/webapps/ROOT" + dir}
}

// ---- 工作目录验证（统一口径）----

// wsNorm 归一化工作目录并保留盘符根的尾斜杠（normalizeWorkspace 会把
// "C:/" 压成 "C:"，而 Windows 上 "C:" 表示盘符当前目录而非盘根）。
func wsNorm(p string) string {
	p = normalizeWorkspace(p)
	if len(p) == 2 && isDriveLetter(p[0]) && p[1] == ':' {
		return p + "/"
	}
	return p
}

// shellURLBase 取卡片 URL 的末段文件名（URL 解析失败时退化为手工剥离查询/片段）。
func shellURLBase(raw string) string {
	raw = strings.TrimSpace(raw)
	p := raw
	if u, err := url.Parse(raw); err == nil {
		p = u.Path
	} else {
		if i := strings.IndexAny(p, "?#"); i >= 0 {
			p = p[:i]
		}
	}
	return path.Base(p)
}

// workspaceCandidates 由探针值推导可能的壳目录候选（按可能性排序、去重、限量）：
//  1. 探针值本身（多数语言的探针本就正确）；
//  2. 探针值 + URL 目录段的各后缀（探针值是应用根/进程 cwd 等上层目录：
//     如探针 C:/asp、壳 URL /aspartame/magic.aspx → C:/asp/aspartame）；
//  3. 探针值父目录 + 完整 URL 目录段、探针值父目录（探针值多深入一级时）。
func workspaceCandidates(primary, rawURL string) []string {
	primary = wsNorm(primary)
	if primary == "" {
		return nil
	}
	urlPath := "/"
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u.Path != "" {
		urlPath = u.Path
	}
	urlDir := path.Dir(path.Clean("/" + urlPath))
	var segs []string
	for _, seg := range strings.Split(urlDir, "/") {
		if seg != "" {
			segs = append(segs, seg)
		}
	}

	const maxCandidates = 8
	var out []string
	seen := make(map[string]bool)
	add := func(p string) {
		if len(out) >= maxCandidates {
			return
		}
		p = wsNorm(p)
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}

	add(primary)
	for i := 0; i < len(segs); i++ {
		add(joinPath(primary, strings.Join(segs[i:], "/")))
	}
	if par := dirName(primary); par != primary && par != "." {
		if len(segs) > 0 {
			add(joinPath(par, strings.Join(segs, "/")))
		}
		add(par)
	}
	return out
}

// shellFileAt 用 Exists 验证 dir 下是否存在卡片 URL 对应的壳文件。
// URL 无文件名末段（目录型 URL）时无法验证，返回 false 交回落逻辑处理。
func (s *Service) shellFileAt(ctx context.Context, card *model.Card, dir string) bool {
	file := shellURLBase(card.URL)
	if file == "" || file == "." || file == "/" {
		return false
	}
	ok, err := s.Exists(ctx, card, joinPath(dir, file))
	return err == nil && ok
}
