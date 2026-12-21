package fileops

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"

	"aspartame/internal/engine/shell"
	"aspartame/internal/model"
)

// 本文件是 PHP open_basedir 越界时的文件操作降级：
//   - 只接受用户指定的单个目录/文件，使用 ls / tail / head / base64 / rm / mv / cp 等单路径命令；
//   - 禁止 find、du、grep -r 等递归/全盘命令，避免影响目标站点；
//   - 目录删除/复制/压缩只作用于用户选中的目录本身，不扫描其他路径。

// shellReady 报告当前卡片是否允许走只读 shell 降级。
func (s *Service) shellReady(card *model.Card) bool {
	return s != nil && s.shell != nil && card != nil &&
		langOf(card) == "PHP" && !isWindowsTarget(card)
}

func (s *Service) runShell(ctx context.Context, card *model.Card, command string, timeout time.Duration) *shell.Response {
	if s.shell == nil {
		return shell.Failure(errors.New("shell 文件降级未注入"))
	}
	return s.shell(ctx, card, command, timeout)
}

// shellPathKey 按卡片 URL + 规范化路径缓存“该路径走 shell”的决定：
// 只影响已经确认被 open_basedir 挡住的具体文件/目录，不扩大到整张卡片。
func shellPathKey(card *model.Card, p string) string {
	if card == nil {
		return ""
	}
	base := strings.TrimSpace(card.URL)
	if base == "" {
		base = strings.TrimSpace(card.Name)
	}
	return base + "\x00" + normPath(p)
}

func (s *Service) preferShell(card *model.Card, p string) bool {
	if !s.shellReady(card) {
		return false
	}
	key := shellPathKey(card, p)
	if key == "" {
		return false
	}
	_, ok := s.shellPaths.Load(key)
	return ok
}

func (s *Service) markShell(card *model.Card, p string) {
	if !s.shellReady(card) {
		return
	}
	if key := shellPathKey(card, p); key != "" {
		s.shellPaths.Store(key, struct{}{})
	}
}

// shQuote 用 POSIX 单引号包住路径；内部的单引号转成 '\”。
func shQuote(p string) string {
	return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
}

// phpShellList 用 ls -la 列出单层目录（不递归）。
func (s *Service) phpShellList(ctx context.Context, card *model.Card, dir string) ([]Entry, error) {
	if !s.shellReady(card) {
		return nil, errors.New("shell 文件降级不可用")
	}
	dir = normPath(dir)
	if dir == "" {
		dir = "."
	}
	cmd := "LC_ALL=C ls -la -- " + shQuote(dir) + " 2>&1"
	resp := s.runShell(ctx, card, cmd, TimeoutList)
	if resp == nil {
		return nil, errors.New("shell ls 空响应")
	}
	if resp.Err != nil && resp.Status != 404 {
		return nil, resp.Err
	}
	entries := parseLSList(resp.RawBody)
	if len(entries) == 0 {
		body := strings.TrimSpace(resp.RawBody)
		if body == "" {
			return nil, errors.New("shell ls 无输出")
		}
		return nil, fmt.Errorf("shell ls 失败: %s", clip(body, 240))
	}
	return entries, nil
}

// phpShellStat 用 ls -ldL 取单个路径属性；hash 时额外调用 md5sum/sha1sum。
func (s *Service) phpShellStat(ctx context.Context, card *model.Card, p string, hash bool) (StatResult, error) {
	if !s.shellReady(card) {
		return StatResult{}, errors.New("shell 文件降级不可用")
	}
	p = normPath(p)
	cmd := "LC_ALL=C ls -ldL -- " + shQuote(p) + " 2>&1"
	resp := s.runShell(ctx, card, cmd, TimeoutDefault)
	if resp == nil {
		return StatResult{}, errors.New("shell ls 空响应")
	}
	if resp.Err != nil && resp.Status != 404 {
		return StatResult{}, resp.Err
	}
	first := ""
	for _, line := range strings.Split(resp.RawBody, "\n") {
		if _, ok := parseLSLine(line); ok {
			first = strings.TrimRight(line, "\r")
			break
		}
	}
	if first == "" {
		return StatResult{}, fmt.Errorf("shell ls 获取属性失败: %s", clip(strings.TrimSpace(resp.RawBody), 240))
	}
	entry, _ := parseLSLine(first)
	fields := map[string]string{
		"NAME":  path.Base(p),
		"PATH":  p,
		"SIZE":  strconv.FormatInt(entry.Size, 10),
		"MODE":  entry.Perms,
		"ATIME": entry.MTime,
		"MTIME": entry.MTime,
		"CTIME": entry.MTime,
		"ISDIR": strconv.FormatBool(entry.Dir),
		"OWNER": entry.Owner,
		"GROUP": entry.Group,
	}
	raw := first
	if hash && !entry.Dir {
		hashCmd := "md5sum -- " + shQuote(p) + " 2>/dev/null; sha1sum -- " + shQuote(p) + " 2>/dev/null"
		hresp := s.runShell(ctx, card, hashCmd, TimeoutDefault)
		if hresp != nil {
			for _, line := range strings.Split(hresp.RawBody, "\n") {
				parts := strings.Fields(strings.TrimSpace(line))
				if len(parts) < 2 {
					continue
				}
				switch len(parts[0]) {
				case 32:
					fields["MD5"] = parts[0]
				case 40:
					fields["SHA1"] = parts[0]
				}
			}
			raw += "\n" + hresp.RawBody
		}
	}
	return StatResult{Raw: raw, Fields: fields}, nil
}

// phpShellFileSize 用 ls -ldL 取单个文件大小。
func (s *Service) phpShellFileSize(ctx context.Context, card *model.Card, p string) (int64, error) {
	if !s.shellReady(card) {
		return 0, errors.New("shell 文件降级不可用")
	}
	p = normPath(p)
	cmd := "LC_ALL=C ls -ldL -- " + shQuote(p) + " 2>&1"
	resp := s.runShell(ctx, card, cmd, TimeoutDefault)
	if resp == nil {
		return 0, errors.New("shell ls 空响应")
	}
	if resp.Err != nil && resp.Status != 404 {
		return 0, resp.Err
	}
	for _, line := range strings.Split(resp.RawBody, "\n") {
		e, ok := parseLSLine(line)
		if !ok {
			continue
		}
		if e.Dir {
			return 0, fmt.Errorf("不是文件: %s", p)
		}
		return e.Size, nil
	}
	return 0, fmt.Errorf("shell ls 获取大小失败: %s", clip(strings.TrimSpace(resp.RawBody), 240))
}

// phpShellTail 读取文件末尾最多 maxBytes 字节（先 ls 取大小，再 tail+head）。
func (s *Service) phpShellTail(ctx context.Context, card *model.Card, p string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return []byte{}, nil
	}
	size, err := s.phpShellFileSize(ctx, card, p)
	if err != nil {
		return nil, err
	}
	if size <= 0 {
		return []byte{}, nil
	}
	start := size - maxBytes
	if start < 0 {
		start = 0
	}
	return s.phpShellReadChunk(ctx, card, p, start, size-start)
}

// phpShellReadChunk 用 tail+head 只读指定偏移和长度，再 base64 回传。
// 不使用 dd 的 skip 大偏移（部分环境会慢读整个文件），也不递归目录。
func (s *Service) phpShellReadChunk(ctx context.Context, card *model.Card, p string, offset, length int64) ([]byte, error) {
	if !s.shellReady(card) {
		return nil, errors.New("shell 文件降级不可用")
	}
	if length <= 0 {
		return []byte{}, nil
	}
	p = normPath(p)
	cmd := "tail -c +" + strconv.FormatInt(offset+1, 10) + " " + shQuote(p) +
		" | head -c " + strconv.FormatInt(length, 10) + " | base64"
	resp := s.runShell(ctx, card, cmd, TimeoutTransfer)
	if resp == nil {
		return nil, errors.New("shell 读取空响应")
	}
	if resp.Err != nil && resp.Status != 404 {
		return nil, resp.Err
	}
	decoded, err := shell.Decode(resp, shell.Base64, card)
	if err != nil {
		return nil, fmt.Errorf("shell 读取解码失败: %w", err)
	}
	return decoded.Bytes, nil
}

// parseLSList 解析 LC_ALL=C ls -la 的输出（只接受权限位开头的行）。
func parseLSList(body string) []Entry {
	out := make([]Entry, 0, 16)
	for _, line := range strings.Split(body, "\n") {
		if e, ok := parseLSLine(line); ok {
			out = append(out, e)
		}
	}
	return out
}

// parseLSLine 解析一行 ls -l/-la：
//
//	drwxr-xr-x 2 www-data www-data 4096 Dec  5 14:29 name with spaces
//
// 文件名从第 9 列开始，保留空格；symlink 去掉 " -> target"。
func parseLSLine(line string) (Entry, bool) {
	line = strings.TrimRight(line, "\r")
	if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "total ") {
		return Entry{}, false
	}
	if len(line) < 10 {
		return Entry{}, false
	}
	switch line[0] {
	case '-', 'd', 'l', 'b', 'c', 'p', 's':
	default:
		return Entry{}, false
	}
	fields := strings.Fields(line)
	if len(fields) < 9 {
		return Entry{}, false
	}
	size, err := strconv.ParseInt(fields[4], 10, 64)
	if err != nil {
		return Entry{}, false
	}
	name := strings.Join(fields[8:], " ")
	if name == "" {
		return Entry{}, false
	}
	if i := strings.Index(name, " -> "); i >= 0 {
		name = name[:i]
	}
	mtime := normalizeLSDate(strings.Join(fields[5:8], " "))
	return Entry{
		Name:  name,
		Dir:   line[0] == 'd',
		Size:  size,
		MTime: mtime,
		Perms: lsPermsToOctal(fields[0]),
		Owner: fields[2],
		Group: fields[3],
	}, true
}

// lsPermsToOctal 把 "drwxr-xr-x" 转成 "755"（与 PHP stat 的 MODE 字段口径一致，
// 属性弹窗的 chmod 输入框可以直接复用）。
func lsPermsToOctal(p string) string {
	if len(p) < 10 {
		return p
	}
	triplet := func(s string) int {
		v := 0
		if len(s) >= 3 {
			if s[0] == 'r' {
				v |= 4
			}
			if s[1] == 'w' {
				v |= 2
			}
			if s[2] == 'x' || s[2] == 's' || s[2] == 't' {
				v |= 1
			}
		}
		return v
	}
	mode := triplet(p[1:4])*64 + triplet(p[4:7])*8 + triplet(p[7:10])
	if p[3] == 's' || p[3] == 'S' {
		mode |= 0o4000
	}
	if p[6] == 's' || p[6] == 'S' {
		mode |= 0o2000
	}
	if p[9] == 't' || p[9] == 'T' {
		mode |= 0o1000
	}
	return strconv.FormatInt(int64(mode), 8)
}

// normalizeLSDate 把 ls 的 "Dec 5 14:29" / "Dec 5 2024" 转成标准时间。
// 解析失败时保留原字符串，不影响列表显示。
func normalizeLSDate(s string) string {
	now := time.Now()
	for _, layout := range []string{"Jan _2 15:04", "Jan 2 15:04", "Jan _2 2006", "Jan 2 2006"} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			if t.Year() == 0 {
				t = time.Date(now.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.Local)
			}
			return t.Format("2006-01-02 15:04:05")
		}
	}
	return s
}

// ---- 写操作降级：严格单路径，不递归扫描；目录删除/复制只作用于用户选中的目录本身。 ----

const shellWriteChunk = 192 << 10

func shellUnsafeTarget(p string) bool {
	p = strings.TrimSpace(p)
	return p == "" || p == "/" || p == "." || p == ".." || strings.Trim(p, "/") == ""
}

// runShellOp 执行一条返回 OK/FAIL 的命令。
func (s *Service) runShellOp(ctx context.Context, card *model.Card, cmd string, timeout time.Duration) (shell.OpStatus, string, error) {
	resp := s.runShell(ctx, card, cmd, timeout)
	if resp == nil {
		return shell.OpStatus{}, "", errors.New("shell 空响应")
	}
	body := strings.TrimSpace(resp.RawBody)
	if resp.Err != nil && resp.Status != 404 {
		return shell.ParseOpStatus(body), body, resp.Err
	}
	if resp.Status != 0 && !resp.OK && resp.Status != 404 {
		return shell.ParseOpStatus(body), body, fmt.Errorf("HTTP请求失败: %d", resp.Status)
	}
	return shell.ParseOpStatus(body), body, nil
}

func (s *Service) phpShellExists(ctx context.Context, card *model.Card, p string) (bool, error) {
	cmd := "LC_ALL=C ls -ld -- " + shQuote(p) + " >/dev/null 2>&1 && echo 1 || echo 0"
	resp := s.runShell(ctx, card, cmd, TimeoutDefault)
	if resp == nil || !resp.OK {
		return false, errors.New("shell exists 检查失败")
	}
	return strings.TrimSpace(resp.RawBody) == "1", nil
}

// phpShellWriteAll 用 base64 -d 分块写单个文件；只写用户指定的目标文件，不扫描目录。
func (s *Service) phpShellWriteAll(ctx context.Context, card *model.Card, path string, data []byte, overwrite bool, progress ProgressFunc) OpResult {
	if !s.shellReady(card) {
		return failResult("文件保存失败", "shell 文件降级不可用")
	}
	p := normPath(path)
	if shellUnsafeTarget(p) {
		return failResult("文件保存失败", "拒绝写入根目录/当前目录/上级目录")
	}
	if !overwrite {
		exists, err := s.phpShellExists(ctx, card, p)
		if err != nil {
			return failResult("无法确认目标文件是否存在，已取消写入", err.Error())
		}
		if exists {
			return failResult("文件已存在，如需覆盖请选择覆盖模式", "")
		}
	}
	total := int64(len(data))
	if total == 0 {
		op, detail, err := s.runShellOp(ctx, card, ": > "+shQuote(p)+" && echo OK || echo FAIL", TimeoutUpload)
		if err != nil || !op.OK() {
			return failResult("文件保存失败: "+opDetail(op.Detail, detail), detail)
		}
		s.markShell(card, p)
		return okResult("文件保存成功")
	}
	if progress != nil {
		progress(Progress{Total: total})
	}
	for off := 0; off < len(data); off += shellWriteChunk {
		end := off + shellWriteChunk
		if end > len(data) {
			end = len(data)
		}
		b64 := base64.StdEncoding.EncodeToString(data[off:end])
		redir := ">"
		if off > 0 {
			redir = ">>"
		}
		cmd := "printf %s '" + b64 + "' | base64 -d " + redir + " " + shQuote(p) + " && echo OK || echo FAIL"
		op, detail, err := s.runShellOp(ctx, card, cmd, TimeoutUpload)
		if err != nil || !op.OK() {
			return failResult("Shell 写入失败: "+opDetail(op.Detail, detail), detail)
		}
		if progress != nil {
			progress(Progress{Done: int64(end), Total: total})
		}
	}
	if size, err := s.phpShellFileSize(ctx, card, p); err == nil && size != total {
		return failResult(fmt.Sprintf("Shell 写入后大小不一致：本地 %d 字节，目标 %d 字节", total, size), "")
	}
	s.markShell(card, p)
	return okResult("文件保存成功")
}

func (s *Service) phpShellDelete(ctx context.Context, card *model.Card, p string, isDir bool) OpResult {
	if !s.shellReady(card) {
		return failResult("删除失败", "shell 文件降级不可用")
	}
	p = normPath(p)
	if shellUnsafeTarget(p) {
		return failResult("删除失败", "拒绝删除根目录/当前目录/上级目录")
	}
	rm := "rm -f -- " + shQuote(p)
	if isDir {
		rm = "rm -rf -- " + shQuote(p)
	}
	cmd := rm + "; if LC_ALL=C ls -ld -- " + shQuote(p) + " >/dev/null 2>&1; then echo FAIL; else echo OK; fi"
	op, detail, err := s.runShellOp(ctx, card, cmd, TimeoutDefault)
	if err != nil {
		return failResult("删除失败", err.Error())
	}
	if op.OK() {
		if isDir {
			return okResult("目录删除成功（Shell 模式）")
		}
		return okResult("文件删除成功（Shell 模式）")
	}
	return failResult("删除失败: "+opDetail(op.Detail, detail), detail)
}

func (s *Service) phpShellMkdir(ctx context.Context, card *model.Card, p string) OpResult {
	if !s.shellReady(card) {
		return failResult("创建文件夹失败", "shell 文件降级不可用")
	}
	p = normPath(p)
	if shellUnsafeTarget(p) {
		return failResult("创建文件夹失败", "路径非法")
	}
	cmd := "mkdir -p -- " + shQuote(p) + " && if LC_ALL=C ls -ld -- " + shQuote(p) + " >/dev/null 2>&1; then echo OK; else echo FAIL; fi"
	op, detail, err := s.runShellOp(ctx, card, cmd, TimeoutDefault)
	if err != nil {
		return failResult("创建文件夹失败", err.Error())
	}
	if op.OK() {
		return okResult("文件夹创建成功（Shell 模式）")
	}
	return failResult("文件夹创建失败: "+opDetail(op.Detail, detail), detail)
}

func (s *Service) phpShellMove(ctx context.Context, card *model.Card, src, dst string) OpResult {
	if !s.shellReady(card) {
		return failResult("移动失败", "shell 文件降级不可用")
	}
	src, dst = normPath(src), normPath(dst)
	if shellUnsafeTarget(src) || shellUnsafeTarget(dst) {
		return failResult("移动失败", "拒绝移动根目录/当前目录/上级目录")
	}
	parent := path.Dir(dst)
	cmd := ""
	if parent != "" && parent != "." && parent != "/" {
		cmd += "mkdir -p -- " + shQuote(parent) + "; "
	}
	cmd += "mv -- " + shQuote(src) + " " + shQuote(dst) +
		"; if LC_ALL=C ls -ld -- " + shQuote(dst) + " >/dev/null 2>&1; then echo OK; else echo FAIL; fi"
	op, detail, err := s.runShellOp(ctx, card, cmd, TimeoutDefault)
	if err != nil {
		return failResult("移动失败", err.Error())
	}
	if op.OK() {
		return okResult("移动成功（Shell 模式）")
	}
	return failResult("移动失败: "+opDetail(op.Detail, detail), detail)
}

func (s *Service) phpShellCopy(ctx context.Context, card *model.Card, src, dst string) OpResult {
	if !s.shellReady(card) {
		return failResult("复制失败", "shell 文件降级不可用")
	}
	src, dst = normPath(src), normPath(dst)
	if shellUnsafeTarget(src) || shellUnsafeTarget(dst) {
		return failResult("复制失败", "拒绝复制根目录/当前目录/上级目录")
	}
	parent := path.Dir(dst)
	cmd := ""
	if parent != "" && parent != "." && parent != "/" {
		cmd += "mkdir -p -- " + shQuote(parent) + "; "
	}
	cmd += "cp -a -- " + shQuote(src) + " " + shQuote(dst) +
		"; if LC_ALL=C ls -ld -- " + shQuote(dst) + " >/dev/null 2>&1; then echo OK; else echo FAIL; fi"
	op, detail, err := s.runShellOp(ctx, card, cmd, TimeoutDefault)
	if err != nil {
		return failResult("复制失败", err.Error())
	}
	if op.OK() {
		return okResult("复制成功（Shell 模式）")
	}
	return failResult("复制失败: "+opDetail(op.Detail, detail), detail)
}

func (s *Service) phpShellChmod(ctx context.Context, card *model.Card, p, mode string) OpResult {
	if !s.shellReady(card) {
		return failResult("权限修改失败", "shell 文件降级不可用")
	}
	p = normPath(p)
	if shellUnsafeTarget(p) {
		return failResult("权限修改失败", "拒绝修改根目录/当前目录/上级目录")
	}
	cmd := "chmod " + mode + " -- " + shQuote(p) + " && echo OK || echo FAIL"
	op, detail, err := s.runShellOp(ctx, card, cmd, TimeoutDefault)
	if err != nil {
		return failResult("权限修改失败", err.Error())
	}
	if op.OK() {
		return okResult("权限修改成功（Shell 模式）")
	}
	return failResult("权限修改失败: "+opDetail(op.Detail, detail), detail)
}

// phpShellCompress 用 zip 命令压缩用户明确选中的单个文件/目录。
// 递归范围仅限源路径本身，不遍历其他目录；目标未安装 zip 时返回明确错误。
func (s *Service) phpShellCompress(ctx context.Context, card *model.Card, src, dst string) OpResult {
	if !s.shellReady(card) {
		return failResult("压缩失败", "shell 文件降级不可用")
	}
	src, dst = normPath(src), normPath(dst)
	if shellUnsafeTarget(src) || shellUnsafeTarget(dst) || src == dst {
		return failResult("压缩失败", "源/目标路径非法")
	}
	if !path.IsAbs(src) || !path.IsAbs(dst) {
		return failResult("压缩失败", "Shell 压缩需要绝对路径")
	}
	parent, base := path.Dir(src), path.Base(src)
	dstParent := path.Dir(dst)
	cmd := ""
	if dstParent != "" && dstParent != "." && dstParent != "/" {
		cmd += "mkdir -p -- " + shQuote(dstParent) + " 2>/dev/null; "
	}
	cmd += "command -v zip >/dev/null 2>&1 || { echo NO_ZIP; exit 0; }; " +
		"if [ -d " + shQuote(src) + " ]; then " +
		"cd " + shQuote(parent) + " && zip -r -q -y " + shQuote(dst) + " " + shQuote("./"+base) + "; " +
		"else cd " + shQuote(parent) + " && zip -q -y " + shQuote(dst) + " " + shQuote("./"+base) + "; fi; " +
		"if LC_ALL=C ls -l -- " + shQuote(dst) + " >/dev/null 2>&1; then echo OK; else echo FAIL; fi"
	op, detail, err := s.runShellOp(ctx, card, cmd, TimeoutCompress)
	if err != nil {
		return failResult("压缩失败", err.Error())
	}
	if op.OK() {
		s.markShell(card, dst)
		return okResult("压缩成功（Shell 模式）: " + dst)
	}
	if strings.Contains(detail, "NO_ZIP") {
		return failResult("压缩失败", "目标未安装 zip 命令，且 PHP ZipArchive 受 open_basedir 限制")
	}
	return failResult("压缩失败: "+opDetail(op.Detail, detail), detail)
}

func (s *Service) markShellWrite(card *model.Card, p string) {
	s.markShell(card, p)
}
