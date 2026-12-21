package potato

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"aspartame/internal/engine/connection"
	"aspartame/internal/engine/privesc"
)

// RunFunc 在目标端执行一条命令并返回输出（空串表示失败/无输出）。
type RunFunc = func(ctx context.Context, cmd string) string

// Env 是Potato 提权所需的 Windows 环境探测结果。
type Env struct {
	Windows  bool   `json:"windows"`
	OS       string `json:"os,omitempty"`
	Arch     string `json:"arch,omitempty"`
	User     string `json:"user,omitempty"`
	IsSystem bool   `json:"isSystem"`

	Impersonate   bool `json:"impersonate"`
	AssignPrimary bool `json:"assignPrimary"`
	/** SeDebugPrivilege 存在（管理员直跑 mimikatz 的前提）。 */
	Debug bool `json:"debug"`

	Build       int    `json:"build"`
	ProductName string `json:"productName,omitempty"`
	SystemRoot  string `json:"systemRoot,omitempty"`
	TempDir     string `json:"tempDir,omitempty"`

	IIS     bool   `json:"iis"`
	AppPool string `json:"appPool,omitempty"`
	AppCmd  bool   `json:"appCmd"`

	Spooler       bool `json:"spooler"`
	DotNet4       bool `json:"dotNet4"`
	DotNetRelease int  `json:"dotNetRelease,omitempty"`

	AlwaysInstallElevated bool `json:"alwaysInstallElevated"`

	Recommended []string `json:"recommended"`
	Messages    []string `json:"messages,omitempty"`
}

// Detect 识别目标环境：身份/特权/版本/IIS 应用池/Spooler/.NET。
//
// known 来自卡片已确认的 OS；Unknown 时不发任何命令，直接判定不可用。
func Detect(ctx context.Context, run RunFunc, known connection.OS) Env {
	info := privesc.Detect(ctx, run, known)
	env := Env{Windows: info.Windows, OS: info.OS, Arch: info.Arch}
	if !env.Windows {
		env.Messages = append(env.Messages, "目标不是 Windows，Potato 家族提权不可用")
		return env
	}
	if run == nil {
		return env
	}

	if user := firstLine(run(ctx, "whoami")); user != "" {
		env.User = user
		env.IsSystem = IsSystemUser(user)
	}

	priv := run(ctx, "whoami /priv")
	env.Impersonate, env.AssignPrimary = ParsePrivileges(priv)
	env.Debug = HasDebugPrivilege(priv)

	// 32 位 WebShell 读 HKLM\SOFTWARE 会被重定向到 Wow6432Node，AIE 策略位于
	// 64 位视图，所以 /reg:64 与默认视图都要查；HKCU 不受该重定向影响。
	hklm := run(ctx, `reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer" /v AlwaysInstallElevated /reg:64 & `+
		`reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer" /v AlwaysInstallElevated`)
	hkcu := run(ctx, `reg query "HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer" /v AlwaysInstallElevated`)
	env.AlwaysInstallElevated = ParseAlwaysInstallElevated(hklm, hkcu)

	version := run(ctx, `reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentBuild & `+
		`reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v ProductName`)
	env.Build, env.ProductName = ParseVersion(version)
	if env.Build == 0 {
		if ver := run(ctx, "ver"); ver != "" {
			env.Build = ParseBuildFromVer(ver)
		}
	}

	vars := parseEnvMarkers(run(ctx,
		`echo SR=%SystemRoot%& echo TMP=%TEMP%& echo POOL=%APP_POOL_ID%& echo ARCH=%PROCESSOR_ARCHITECTURE%`))
	env.SystemRoot = normalizeEnvVar(vars["SR"])
	env.TempDir = normalizeEnvVar(vars["TMP"])
	env.AppPool = normalizeEnvVar(vars["POOL"])
	if arch := normalizeEnvVar(vars["ARCH"]); arch != "" && env.Arch == "" {
		env.Arch = arch
	}
	if env.SystemRoot == "" {
		env.SystemRoot = `C:\Windows`
	}
	env.IIS = env.AppPool != ""

	appCmd32 := strings.TrimRight(env.SystemRoot, `\`) + `\system32\inetsrv\appcmd.exe`
	appCmdWow := strings.TrimRight(env.SystemRoot, `\`) + `\Sysnative\inetsrv\appcmd.exe`
	out := run(ctx, `if exist "`+appCmd32+`" (echo APPCMD=1) else (if exist "`+appCmdWow+`" (echo APPCMD=1) else (echo APPCMD=0))`)
	env.AppCmd = strings.Contains(out, "APPCMD=1")

	env.Spooler = ParseSpoolerState(run(ctx, "sc query Spooler"))

	release := run(ctx, `reg query "HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full" /v Release`)
	if ParseDotNetRelease(release) == 0 {
		release = run(ctx, `reg query "HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full" /v Release /reg:64`)
	}
	env.DotNetRelease = ParseDotNetRelease(release)
	env.DotNet4 = env.DotNetRelease >= 378389

	env.Messages = envMessages(env)
	env.Recommended = Recommend(env)
	return env
}

// IsSystemUser 判断 whoami 输出是否是 SYSTEM。
func IsSystemUser(user string) bool {
	return strings.Contains(strings.ToLower(strings.TrimSpace(user)), `nt authority\system`)
}

// ParsePrivileges 从 whoami /priv 输出中识别两个关键特权。
// 特权名是英文标识符（不随系统语言本地化），因此只做包含判断。
func ParsePrivileges(out string) (impersonate, assignPrimary bool) {
	return strings.Contains(out, "SeImpersonatePrivilege"),
		strings.Contains(out, "SeAssignPrimaryTokenPrivilege")
}

// HasDebugPrivilege 判断当前令牌是否带 SeDebugPrivilege：
// 管理员（未被 UAC 过滤）可用它直读 LSASS，mimikatz 不必再走 Potato。
func HasDebugPrivilege(out string) bool {
	return strings.Contains(out, "SeDebugPrivilege")
}

var (
	reBuild        = regexp.MustCompile(`(?im)^\s*CurrentBuild(?:Number)?\s+REG_\w+\s+(\d+)`)
	reProduct      = regexp.MustCompile(`(?im)^\s*ProductName\s+REG_\w+\s+(.+)$`)
	reVer          = regexp.MustCompile(`(\d+)\.(\d+)\.(\d+)`)
	reRelease      = regexp.MustCompile(`(?im)Release\s+REG_\w+\s+(0x[0-9a-f]+|\d+)`)
	reEnvMark      = regexp.MustCompile(`(?m)(SR|TMP|POOL|ARCH)=([^\r\n<]*)`)
	reSpooler      = regexp.MustCompile(`(?im)^\s*(?:STATE|状态)\s*:\s*(\d+)\b`)
	reSpoolerLoose = regexp.MustCompile(`(?m):\s*4\s+\S+`)
)

// ParseVersion 解析 reg query CurrentBuild / ProductName 的输出。
func ParseVersion(out string) (build int, product string) {
	if m := reBuild.FindStringSubmatch(out); len(m) == 2 {
		build, _ = strconv.Atoi(m[1])
	}
	if m := reProduct.FindStringSubmatch(out); len(m) == 2 {
		product = strings.TrimSpace(m[1])
	}
	return build, product
}

// ParseBuildFromVer 从 ver 输出（如 10.0.19045.3803）里取 build。
func ParseBuildFromVer(out string) int {
	m := reVer.FindStringSubmatch(out)
	if len(m) != 4 {
		return 0
	}
	build, _ := strconv.Atoi(m[3])
	return build
}

// ParseDotNetRelease 解析 .NET 4 Release 值。
// reg query 对 REG_DWORD 通常输出十六进制（如 0x60632），也兼容十进制。
func ParseDotNetRelease(out string) int {
	m := reRelease.FindStringSubmatch(out)
	if len(m) != 2 {
		return 0
	}
	s := strings.ToLower(m[1])
	base := 10
	if strings.HasPrefix(s, "0x") {
		s = s[2:]
		base = 16
	}
	v, _ := strconv.ParseInt(s, base, 64)
	return int(v)
}

var reAIE = regexp.MustCompile(`(?im)^\s*AlwaysInstallElevated\s+REG_DWORD\s+0x([0-9a-f]+)`)

// ParseAlwaysInstallElevated 判断 HKLM 与 HKCU 两处策略是否都为 1。
// 两处缺一不可；使用 /reg:64 与默认视图合查，任一视图为 1 即视为 HKLM 已开启。
func ParseAlwaysInstallElevated(hklm, hkcu string) bool {
	return aieValueEnabled(hklm) && aieValueEnabled(hkcu)
}

func aieValueEnabled(out string) bool {
	for _, m := range reAIE.FindAllStringSubmatch(out, -1) {
		if m[1] == "1" {
			return true
		}
	}
	return false
}

// ParseSpoolerState 判断 sc query Spooler 是否处于 RUNNING（4）。
func ParseSpoolerState(out string) bool {
	if m := reSpooler.FindStringSubmatch(out); len(m) == 2 {
		return m[1] == "4"
	}
	return reSpoolerLoose.MatchString(out)
}

// ParseAppPoolIdentity 从 appcmd list apppool /text:processModel.identityType 结果里取值。
// appcmd 可能先输出一行警告，取最后一个非空行。
func ParseAppPoolIdentity(out string) string {
	lines := strings.Split(strings.ReplaceAll(out, "\r", ""), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		v := strings.TrimSpace(lines[i])
		switch v {
		case "ApplicationPoolIdentity", "LocalSystem", "LocalService", "NetworkService", "SpecificUser":
			return v
		}
	}
	return ""
}

func parseEnvMarkers(out string) map[string]string {
	vars := map[string]string{}
	for _, m := range reEnvMark.FindAllStringSubmatch(out, -1) {
		vars[m[1]] = strings.TrimSpace(m[2])
	}
	return vars
}

// normalizeEnvVar 过滤未展开的 %VAR% 和明显是 HTML 的脏值。
func normalizeEnvVar(v string) string {
	v = strings.TrimSpace(strings.Trim(v, `"`))
	if v == "" || strings.Contains(v, "%") || strings.ContainsAny(v, "<>") {
		return ""
	}
	return v
}

func envMessages(e Env) []string {
	var out []string
	if e.IsSystem {
		out = append(out, "当前会话已经是 SYSTEM，无需再提权；可直接做应用池持久化与生成新壳")
	} else if !e.Impersonate && !e.AssignPrimary {
		out = append(out, "当前用户没有 SeImpersonatePrivilege / SeAssignPrimaryTokenPrivilege，Potato 家族提权不可用")
	}
	if e.TempDir == "" {
		out = append(out, "未读取到 %TEMP%，上传目录请手动指定")
	}
	if e.IIS && !e.AppCmd {
		out = append(out, "检测到 IIS 工作进程，但找不到 appcmd.exe，无法自动修改应用池身份")
	}
	if !e.IIS {
		out = append(out, "未检测到 IIS 工作进程（%APP_POOL_ID% 为空）：无法自动持久化，可用单次高权限命令或自备 bind shell")
	}
	if e.Build == 0 {
		out = append(out, "无法读取 Windows build 号，工具推荐可能不准确")
	}
	if e.Spooler {
		out = append(out, "Spooler 正在运行，PrintSpoofer 可用")
	}
	if e.AlwaysInstallElevated {
		out = append(out, "AlwaysInstallElevated 已启用：可用 msiexec 以 SYSTEM 安装任意 MSI")
	}
	return out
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
