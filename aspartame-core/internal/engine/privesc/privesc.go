// Package privesc 负责"目标系统识别 + PEASS-ng 提权信息收集"。
//
// 设计取舍：
//   - 脚本只用本机文件：编译内置（assets/ 目录，go:embed）或用户放入缓存目录的脚本；
//     不做任何联网下载，缺文件时直接报错提示放置位置；
//   - 目标端只负责"跑脚本 + 写结果文件"，任务在后台执行，避免 webshell
//     的 PHP max_execution_time / IIS 请求超时把提权脚本掐断；
//   - 所有远端路径、文件名由服务端生成，执行时不拼接用户输入。
package privesc

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"aspartame/internal/engine/connection"
)

// TargetInfo 是目标系统识别结果。
type TargetInfo struct {
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Windows bool   `json:"windows"`
}

// Asset 是一个已就绪的 PEASS 脚本。
type Asset struct {
	Name         string `json:"name"`
	Path         string `json:"path"`
	Size         int64  `json:"size"`
	FromCache    bool   `json:"fromCache"`
	Local        bool   `json:"local,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
	Warning      string `json:"warning,omitempty"`
}

// RunFunc 在目标端执行一条命令并返回输出（空串表示失败/无输出）。
type RunFunc func(ctx context.Context, cmd string) string

// Detect 识别目标架构。known 是卡片上已确认的 OS（connection.ExplicitOS/ensure）：
// 已知 Windows 只跑 Windows 命令，已知非 Windows 只跑 Unix 命令；
// Unknown 时不发任何 OS 专属命令（调用方应先探活并写回卡片，不能靠猜）。
func Detect(ctx context.Context, run RunFunc, known connection.OS) TargetInfo {
	info := TargetInfo{}
	switch {
	case known == connection.Unknown:
		return info
	case known.IsWindows():
		info.OS = "Windows"
		info.Windows = true
	default:
		info.OS = "Linux"
	}

	if run == nil {
		return info
	}
	if info.Windows {
		// PROCESSOR_ARCHITECTURE 是当前进程的位宽；PROCESSOR_ARCHITEW6432 只在
		// 32 位进程跑在 64 位系统上时有值，它才代表目标 OS 的真实位宽。
		// 资产选择（mimikatz/PEASS/PrintSpoofer 等）必须按 OS 位宽来，
		// 否则 32 位 WebShell 会把 64 位目标误判成 x86。
		raw := firstLine(run(ctx, "echo %PROCESSOR_ARCHITECTURE%/%PROCESSOR_ARCHITEW6432%"))
		parts := strings.SplitN(raw, "/", 2)
		arch := ""
		if len(parts) == 2 {
			if a := strings.TrimSpace(parts[1]); a != "" && !strings.Contains(a, "%") {
				arch = a
			}
		}
		if arch == "" {
			if a := strings.TrimSpace(parts[0]); a != "" && !strings.Contains(a, "%") {
				arch = a
			}
		}
		if arch != "" {
			info.Arch = arch
		}
		if info.Arch == "" {
			if out := firstLine(run(ctx, "echo %PROCESSOR_ARCHITECTURE%")); out != "" && !strings.Contains(out, "%") {
				info.Arch = out
			}
		}
	} else {
		if out := firstLine(run(ctx, "uname -m")); out != "" {
			info.Arch = out
		}
	}
	return info
}

// AssetName 根据目标系统选择 PEASS 资产。
//
// Linux 用 linpeas.sh（跨架构 shell 脚本）；Windows 默认用原生 exe，
// 32 位用 x86、ARM 用 any，lite 模式用 winPEAS.bat（体积小、上传快）。
func AssetName(info TargetInfo, lite bool) string {
	if !info.Windows {
		return "linpeas.sh"
	}
	if lite {
		return "winPEAS.bat"
	}
	arch := strings.ToLower(info.Arch)
	switch {
	case strings.Contains(arch, "arm"):
		return "winPEASany.exe"
	case strings.Contains(arch, "64") || strings.Contains(arch, "amd64") || strings.Contains(arch, "x86_64"):
		return "winPEASx64.exe"
	case strings.Contains(arch, "86") || strings.Contains(arch, "i386") || strings.Contains(arch, "i686"):
		return "winPEASx86.exe"
	default:
		return "winPEASx64.exe"
	}
}

// DefaultDir 是"留空自动"时的远端目录。
func DefaultDir(windows bool) string {
	if windows {
		return "C:/Windows/Temp"
	}
	return "/tmp"
}

// RemoteJoin 拼接远端路径（统一正斜杠，兼容 Windows cmd 与 Unix）。
func RemoteJoin(dir, name string) string {
	dir = strings.TrimSpace(strings.ReplaceAll(dir, `\`, "/"))
	name = strings.TrimLeft(strings.ReplaceAll(name, `\`, "/"), "/")
	if dir == "" || dir == "." {
		return name
	}
	for len(dir) > 1 && strings.HasSuffix(dir, "/") {
		dir = strings.TrimSuffix(dir, "/")
	}
	if len(dir) == 2 && dir[1] == ':' {
		dir += "/"
	}
	return dir + "/" + name
}

// LinuxRunner 生成 Linux 后台执行脚本。
//
//   - full=true 时给 linpeas 加 -a（完整检查，最慢，但最全）；
//   - quick=true 时加 -s（superfast：跳过最耗时的全盘特殊文件搜索，推荐默认）；
//   - 始终加 -q：不显示 banner；但**不加 -N**，保留 linpeas 的 ANSI 颜色，
//     前端按 SGR 渲染成彩色，便于区分高危项。
func LinuxRunner(dir, asset, output, done string, full, quick bool) string {
	flags := "-q"
	switch {
	case full:
		flags = "-a -q"
	case quick:
		flags = "-s -q"
	}
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("umask 077\n")
	b.WriteString("cd " + ShellQuote(dir) + " || exit 1\n")
	b.WriteString("chmod 700 " + ShellQuote(asset) + "\n")
	b.WriteString("TERM=xterm-256color sh " + ShellQuote(asset) + " " + flags +
		" > " + ShellQuote(output) + " 2>&1\n")
	b.WriteString("echo $? > " + ShellQuote(done) + "\n")
	return b.String()
}

// LinuxAliveCommand 生成检测远端 linpeas/runner 是否仍在运行的命令。
// 输出 RUNNING 或 GONE；用于 done 标记缺失时判断脚本是否已经异常退出。
func LinuxAliveCommand(id string) string {
	asset := "[p]eass_" + id
	runner := "[r]un_" + id
	quotedBoth := ShellQuote(runner + "|" + asset)
	return "if command -v pgrep >/dev/null 2>&1; then " +
		"if pgrep -f " + ShellQuote(asset) + " >/dev/null 2>&1 || pgrep -f " + ShellQuote(runner) + " >/dev/null 2>&1; then echo RUNNING; exit 0; fi; " +
		"fi; " +
		"if ps -ef 2>/dev/null | grep -E " + quotedBoth + " | grep -v grep >/dev/null 2>&1; then echo RUNNING; else echo GONE; fi"
}

// LinuxStopCommand 生成按任务 ID 结束远端 linpeas/runner 的命令。
//
// pkill 的 pattern 故意写成 "[p]eass_<id>"：执行这条命令的 shell 命令行里
// 只会出现带中括号的字面量，因此不会匹配到 pkill 自身。
func LinuxStopCommand(id string) string {
	asset := "[p]eass_" + id
	runner := "[r]un_" + id
	return "pkill -f " + ShellQuote(asset) + " 2>/dev/null; " +
		"pkill -f " + ShellQuote(runner) + " 2>/dev/null; echo STOPPED"
}

// WindowsRunner 生成 Windows 后台执行脚本。
func WindowsRunner(dir, asset, output, done string) string {
	// 用子 cmd /c 包住 asset：winPEAS.bat 之类的脚本可能直接 exit，如果这里用
	// call/直接执行，会把 runner 自身一起结束，后面的 done 标记永远不会写。
	// 子 cmd 退出后 runner 仍能继续写 %ERRORLEVEL% 和 done。
	cmd := "cmd /c " + quoteWin(asset)
	var b strings.Builder
	b.WriteString("@echo off\r\n")
	b.WriteString("cd /d " + quoteWin(dir) + "\r\n")
	b.WriteString(cmd + " > " + quoteWin(output) + " 2>&1\r\n")
	b.WriteString("echo %ERRORLEVEL% > " + quoteWin(done) + "\r\n")
	return b.String()
}

// StartCommand 返回在目标端"立即返回"的后台启动命令。
//
// Windows 不用 cmd 的 start：JSP 执行器把含 start 的命令判为 detached，
// AsCmd 会直接返回空串，上层拿不到 STARTED；start 对 .bat 还会留下 cmd /K。
// 也不要用 Start-Process：2008 R2 上目标进程退出太快时它会抛
// “进程当前未运行”，虽然子进程已启动，但会污染 STARTED 判定。
// wmic process call create 由 WMI provider 独立建进程，返回后 runner 继续跑，
// 不继承当前 stdout，也不会残留交互式 cmd。
func StartCommand(info TargetInfo, dir, runner string) string {
	if info.Windows {
		dir = winNativePath(dir)
		runner = winNativePath(runner)
		// IF 未命中时不要用 “(...) && 后续命令”，避免 errorlevel 把后半段短路。
		return "cd /d " + quoteWin(dir) +
			" && if exist " + quoteWin(runner) +
			" (wmic process call create \"cmd.exe /c \\\"" + runner + "\\\"\" && echo STARTED)" +
			" else (echo MISSING & exit /b 1)"
	}
	return "cd " + ShellQuote(dir) + " && chmod 700 " + ShellQuote(runner) +
		" && (nohup sh " + ShellQuote(runner) + " >/dev/null 2>&1 &) ; echo STARTED"
}

// winNativePath 把 API/上传层使用的正斜杠路径转成 cmd 原生反斜杠路径。
func winNativePath(s string) string {
	return strings.ReplaceAll(s, "/", `\`)
}

// ShellQuote 用单引号包裹 Unix shell 参数。
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// NormalizeShellScript 把 CRLF（以及孤立 CR）统一成 LF。
//
// linpeas.sh 带 CRLF 时，dash 会把 `case "$opt" in` 解析成 `in\r`，直接报
// “Syntax error: word unexpected (expecting "in")”；用户在 Windows 上下载/另存
// 的脚本很容易带 CRLF，所以上传前必须归一化。
func NormalizeShellScript(data []byte) []byte {
	if !bytes.ContainsRune(data, '\r') {
		return data
	}
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(data, []byte("\r"), []byte("\n"))
}

func quoteWin(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

func firstLine(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r", ""))
	if s == "" {
		return ""
	}
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

func cacheDirFor(dataDir string) string {
	if strings.TrimSpace(dataDir) == "" {
		return filepath.Join(os.TempDir(), "aspartame-tools")
	}
	return filepath.Join(dataDir, "tools")
}

// AssetDir 返回 PEASS 本地文件/缓存目录（用户可把提前下载好的脚本放这里）。
func AssetDir(dataDir string) string {
	return filepath.Join(cacheDirFor(dataDir), "peass")
}

// AssetPath 返回某个目标 OS/架构对应的本地脚本路径。
func AssetPath(dataDir string, info TargetInfo, lite bool) string {
	return filepath.Join(AssetDir(dataDir), AssetName(info, lite))
}

// LocalAsset 检查本地是否已有用户放置的 PEASS 文件。
func LocalAsset(dataDir string, info TargetInfo, lite bool) (*Asset, bool) {
	name := AssetName(info, lite)
	return localAsset(AssetPath(dataDir, info, lite), name)
}

func localAsset(path, name string) (*Asset, bool) {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 {
		return nil, false
	}
	return &Asset{
		Name:         name,
		Path:         path,
		Size:         st.Size(),
		FromCache:    true,
		Local:        true,
		LastModified: st.ModTime().UTC().Format(http.TimeFormat),
	}, true
}

// EnsureAsset 返回本机已就绪的 PEASS 脚本（只使用本地文件，完全不联网）。
//
// 查找顺序：编译内置（assets/ 释放到缓存目录）→ 用户手动放入缓存目录的文件。
// 找不到时返回明确错误，提示应放置的文件名与目录。
func EnsureAsset(_ context.Context, dataDir string, info TargetInfo, lite, _ bool) (*Asset, error) {
	_ = SyncBundled(dataDir)
	name := AssetName(info, lite)
	dir := AssetDir(dataDir)
	if a, ok := localAsset(filepath.Join(dir, name), name); ok {
		return a, nil
	}
	return nil, fmt.Errorf("本机没有 %s：请把文件放到 %s，或放到源码 internal/engine/privesc/assets/ 后重新编译", name, dir)
}

var (
	ansiCSI = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	ansiOSC = regexp.MustCompile(`\x1b\][^\x07]*(?:\x07|\x1b\\)`)
)

// StripANSI 去掉终端颜色/控制序列（复制纯文本、旧调用方使用）。
func StripANSI(s string) string {
	s = ansiOSC.ReplaceAllString(s, "")
	s = ansiCSI.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return s
}

// NormalizeANSI 只去掉 OSC 标题/超链接等控制序列并统一换行，
// 保留 SGR 颜色（\x1b[...m），供前端渲染成彩色输出。
func NormalizeANSI(s string) string {
	s = ansiOSC.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return s
}

// FormatSize 是资产/输出大小的短格式（工具页复用）。
func FormatSize(n int64) string {
	if n < 1024 {
		return strconv.FormatInt(n, 10) + " B"
	}
	units := []string{"KB", "MB", "GB"}
	v := float64(n)
	for _, u := range units {
		v /= 1024
		if v < 1024 || u == "GB" {
			return fmt.Sprintf("%.1f %s", v, u)
		}
	}
	return strconv.FormatInt(n, 10) + " B"
}
