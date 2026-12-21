// Package domain 是 Windows 域环境信息收集（10 层）的命令编排。
//
// 设计取舍（性能优先）：
//   - 每条命令都必须"快"：只保留常见的域/本机信息，单条目标 ≤10s；
//     实测 nltest /dclist、nltest /dsgetdc、wmic ntdomain、schtasks 在 2 核
//     IIS 上阻塞 5~30s，会把 ASP.NET 线程池占满，拖慢上传/文件管理等所有请求，
//     因此全部移除，域/森林/域控信息改用 PowerShell DirectoryServices（约 0.5s）。
//   - 非域环境（USERDNSDOMAIN 为空）直接跳过所有域查询（DomainOnly），
//     工作组目标整轮收集 1 秒内完成。
package domain

import (
	"context"
	"strings"
)

// Runner 在目标端执行一条命令并返回输出（空串表示失败/无输出）。
type Runner func(ctx context.Context, cmd string) string

const (
	maxItemOutput    = 256 << 10
	maxSectionOutput = 4 << 20
)

// Item 是一条收集命令的结果。
type Item struct {
	Key     string `json:"key"`
	Title   string `json:"title"`
	Command string `json:"command"`
	Output  string `json:"output"`
	Success bool   `json:"success"`
	Message string `json:"message,omitempty"`
}

// Section 是一层信息收集结果。
type Section struct {
	Key      string   `json:"key"`
	Title    string   `json:"title"`
	Goal     string   `json:"goal,omitempty"`
	Items    []Item   `json:"items"`
	Output   string   `json:"output"`
	Hints    []string `json:"hints,omitempty"`
	Tools    []string `json:"tools,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// Result 是整次收集的响应。
type Result struct {
	Success  bool      `json:"success"`
	Windows  bool      `json:"windows"`
	Domain   string    `json:"domain,omitempty"`
	Sections []Section `json:"sections"`
	Message  string    `json:"message,omitempty"`
}

type cmdSpec struct {
	Key   string
	Title string
	Cmds  []string
	// DomainOnly 表示该条命令只在域环境下执行（非域跳过，避免无意义的超时等待）。
	DomainOnly bool
}

type sectionSpec struct {
	Key   string
	Title string
	Goal  string
	Hints []string
	Tools []string
	Cmds  []cmdSpec
	// DomainOnly 表示整层只在域环境下执行。
	DomainOnly bool
}

// Sections 是固定顺序的 10 层（key 与前端 DomainPanel 一致）。
// 每层只保留常用的快命令；重型/长耗时查询（nltest/wmic/schtasks/LDAP 批量）
// 已移除或换成等价 PowerShell 实现。
var Sections = []sectionSpec{
	{
		Key:   "basic",
		Title: "域基础信息",
		Goal:  "域名、单域还是域森林、域控主机 IP 等最基础信息。",
		Cmds: []cmdSpec{
			{Key: "domain_env", Title: "当前域 / 登录服务器",
				Cmds: []string{"echo USERDOMAIN=%USERDOMAIN% & echo USERDNSDOMAIN=%USERDNSDOMAIN% & echo LOGONSERVER=%LOGONSERVER%"}},
			{Key: "domain_forest", Title: "域 / 森林 / 域控", DomainOnly: true, Cmds: []string{
				`powershell -NoProfile -Command "$d=[System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain(); 'Domain='+$d.Name; 'Forest='+$d.Forest.Name; 'Parent='+$d.Parent.Name; 'DomainMode='+$d.DomainMode; 'PDC='+$d.PdcRoleOwner.Name; 'DCs'; $d.DomainControllers | ForEach-Object { $_.Name+' '+$_.IPAddress }"`,
			}},
			{Key: "domain_sid", Title: "当前用户与域 SID", Cmds: []string{"whoami /user"}},
		},
		Hints: []string{
			"域基础信息优先看 Domain / Forest / Parent / DomainMode 和每个域控的 IP。",
			"如果是子域，Parent 会显示父域。",
		},
	},
	{
		Key:        "users",
		Title:      "域内用户信息",
		Goal:       "域管组与当前用户所属组（只在域环境执行）。",
		DomainOnly: true,
		Cmds: []cmdSpec{
			{Key: "admins", Title: "Domain Admins", Cmds: []string{`net group "Domain Admins" /domain`}},
			{Key: "current_user", Title: "当前用户所属组", Cmds: []string{"whoami /groups"}},
		},
		Hints: []string{
			"中文/本地化系统里 Domain Admins 等英文组名可能查不到，可用「当前用户所属组」或工具进一步枚举。",
		},
		Tools: []string{"BloodHound / SharpHound", "PowerView"},
	},
	{
		Key:        "kerberos",
		Title:      "Kerberos 攻击面",
		Goal:       "SPN 账号（Kerberoasting）与无需预认证账号（AS-REP Roasting）清单（只在域环境执行）。",
		DomainOnly: true,
		Cmds: []cmdSpec{
			{Key: "kerberos_enum", Title: "Kerberos 枚举", Cmds: []string{KerberosEnumCommand()}},
		},
		Hints: []string{
			"SPN 行是 Kerberoasting 目标：拿到服务账号票据后可离线破解；ASREP 行是 AS-REP Roasting 目标。",
			"导出/破解票据需要 Rubeus（asktgt / kerberoast）或 impacket（GetUserSPNs / GetNPUsers）。",
		},
		Tools: []string{"Rubeus", "impacket"},
	},
	{
		Key:   "services",
		Title: "相关服务信息收集",
		Goal:  "本机服务、进程与监听端口（本地信息，任意环境可用）。",
		Cmds: []cmdSpec{
			{Key: "local_services", Title: "本机服务列表", Cmds: []string{"sc query state= all"}},
			{Key: "service_procs", Title: "服务与进程对应", Cmds: []string{"tasklist /svc"}},
			{Key: "listen_ports", Title: "本机监听端口", Cmds: []string{"netstat -ano | findstr LISTENING"}},
		},
		Hints: []string{
			"关注非标准端口、Web 服务、数据库服务、备份/监控/杀软代理等。",
		},
		Tools: []string{"fscan", "nmap", "NetExec (CrackMapExec)"},
	},
	{
		Key:   "tickets",
		Title: "票据信息收集",
		Goal:  "当前 Kerberos 票据与保存的凭据（本地信息）。",
		Cmds: []cmdSpec{
			{Key: "klist", Title: "当前 Kerberos 票据", Cmds: []string{"klist", "klist tgt"}},
			{Key: "cmdkey", Title: "保存的凭据", Cmds: []string{"cmdkey /list"}},
		},
		Hints: []string{
			"导出、注入、伪造票据需要 Rubeus / mimikatz 等工具。",
		},
		Tools: []string{"Rubeus", "mimikatz"},
	},
	{
		Key:   "logon",
		Title: "logonSession",
		Goal:  "哪些用户登录过本机。",
		Cmds: []cmdSpec{
			{Key: "query_user", Title: "当前登录用户（query user）", Cmds: []string{"query user"}},
			{Key: "net_session", Title: "本机网络会话", Cmds: []string{"net session"}},
		},
		Hints: []string{
			"query user 能看到交互式登录会话；net session 能看到由来宾/网络访问建立的会话。",
		},
	},
	{
		Key:        "acl",
		Title:      "ACL 查询",
		Goal:       "当前用户所属组；批量 ACL 分析建议用工具（只在域环境执行）。",
		DomainOnly: true,
		Cmds: []cmdSpec{
			{Key: "acl_groups", Title: "当前用户属于的组", Cmds: []string{"whoami /groups"}},
		},
		Hints: []string{
			"批量分析域内 ACL 很吃力，建议用 ADACLScanner 或 BloodHound/SharpHound。",
		},
		Tools: []string{"ADACLScanner", "BloodHound / SharpHound", "PowerView"},
	},
	{
		Key:        "delegation",
		Title:      "委派",
		Goal:       "非约束/约束/RBCD 委派与 MachineAccountQuota（单条合并 ADSI 查询，只在域环境执行）。",
		DomainOnly: true,
		Cmds: []cmdSpec{
			{Key: "delegation_surface", Title: "委派与机器账户配额", Cmds: []string{
				DelegationSurfaceCommand(),
			}},
		},
		Hints: []string{
			"MAQ 是 NoPac、RBCD、CVE-2022-26923 的常见前置条件；默认普通用户可创建约 10 个机器账户。",
			"非约束委派最危险：拿到对应主机/服务权限就能抓取经过的 TGT。约束/RBCD 的利用需要服务票据/写权限，深入分析可用 PowerView / BloodHound。",
		},
		Tools: []string{"PowerView", "Rubeus", "BloodHound / SharpHound"},
	},
	{
		Key:   "ca",
		Title: "Enterprise CA",
		Goal:  "本机 CA 信息 + 域内企业 CA/证书模板（单条 ADSI，只在域环境执行）。",
		Cmds: []cmdSpec{
			{Key: "ca_info", Title: "本机 CA 基本信息", Cmds: []string{"certutil -CAInfo"}},
			{Key: "enterprise_ca", Title: "企业 CA 与证书模板", DomainOnly: true, Cmds: []string{
				EnterpriseCACommand(),
			}},
		},
		Hints: []string{
			"企业 CA 的 dNSHostName 可用于探测 /certsrv/ 是否开放 NTLM（ESC8）；模板名可用于判断证书模板暴露面。",
			"证书模板滥用面（ESC1–ESC8）的利用需要 Certipy/Certify 或证书请求链；本工具只做发现。",
		},
		Tools: []string{"Certipy", "Certify"},
	},
	{
		Key:   "hybrid",
		Title: "Hybrid Identity 混合身份",
		Goal:  "设备注册状态与当前用户 UPN（本地信息）。",
		Cmds: []cmdSpec{
			{Key: "dsregcmd", Title: "设备注册状态（dsregcmd /status）", Cmds: []string{"dsregcmd /status"}},
			{Key: "upn", Title: "当前用户 UPN", Cmds: []string{"whoami /upn"}},
		},
		Hints: []string{
			"重点看 AzureAdJoined / DomainJoined / TenantId / SSO 状态。深入需要 AADInternals/ROADtools。",
		},
		Tools: []string{"AADInternals", "ROADtools", "AzureHound"},
	},
}

// ListKeys 返回 10 层的 key（按固定顺序）。
func ListKeys() []string {
	out := make([]string, 0, len(Sections))
	for _, s := range Sections {
		out = append(out, s.Key)
	}
	return out
}

// ExpectedItemKeys 返回某一层固定应包含的条目 key。
// 缓存复用前用它判断该层是否完整（避免用域攻击页的局部 CA 段覆盖完整域收集）。
func ExpectedItemKeys(sectionKey string) []string {
	for _, s := range Sections {
		if s.Key != sectionKey {
			continue
		}
		keys := make([]string, 0, len(s.Cmds))
		for _, c := range s.Cmds {
			keys = append(keys, c.Key)
		}
		return keys
	}
	return nil
}

// CollectOptions 允许复用已经探测过的域信息。
// Domain 为 nil 时现场执行 USERDNSDOMAIN 探测；非 nil 时直接使用（可为空，表示非域）。
type CollectOptions struct {
	Domain *string
}

// Collect 收集指定层；keys 为空时收集全部 10 层。
// 非域环境（USERDNSDOMAIN 为空）直接跳过所有 DomainOnly 的命令/层，
// 避免 nltest 等命令白白等到超时（它们会把 IIS 线程池占满）。
func Collect(ctx context.Context, run Runner, keys []string) Result {
	return CollectWithOptions(ctx, run, keys, CollectOptions{})
}

// CollectWithOptions 与 Collect 相同，但可复用已知的域信息，少发一次探测命令。
func CollectWithOptions(ctx context.Context, run Runner, keys []string, opts CollectOptions) Result {
	if run == nil {
		return Result{Success: false, Windows: true, Message: "目标端命令执行不可用"}
	}
	selected := selectSections(keys)
	res := Result{Success: true, Windows: true, Sections: []Section{}}
	if opts.Domain != nil {
		res.Domain = strings.TrimSpace(*opts.Domain)
	} else {
		res.Domain = detectDomain(ctx, run)
	}
	domainJoined := strings.TrimSpace(res.Domain) != ""
	if len(selected) == 0 {
		return Result{Success: false, Windows: true, Message: "没有匹配的收集层", Sections: []Section{}}
	}
	for _, spec := range selected {
		if ctx.Err() != nil {
			res.Sections = append(res.Sections, Section{
				Key: spec.Key, Title: spec.Title, Goal: spec.Goal,
				Items: []Item{}, Warnings: []string{"收集被取消或超时"},
			})
			continue
		}
		if spec.DomainOnly && !domainJoined {
			res.Sections = append(res.Sections, Section{
				Key: spec.Key, Title: spec.Title, Goal: spec.Goal,
				Hints: spec.Hints, Tools: spec.Tools,
				Items: []Item{{
					Key: "skipped", Title: "域查询",
					Output: "当前不是域环境（USERDNSDOMAIN 为空），已跳过此层的域查询。", Success: true,
				}},
				Output: "（当前不是域环境：USERDNSDOMAIN 为空，已跳过域查询）",
			})
			continue
		}
		res.Sections = append(res.Sections, collectSection(ctx, run, spec, domainJoined))
	}
	if !domainJoined {
		res.Message = "未检测到域环境（USERDNSDOMAIN 为空），已跳过域相关查询"
	} else {
		res.Message = "收集完成"
	}
	return res
}

func selectSections(keys []string) []sectionSpec {
	if len(keys) == 0 {
		return Sections
	}
	want := map[string]bool{}
	for _, k := range keys {
		if k = strings.TrimSpace(k); k != "" {
			want[k] = true
		}
	}
	out := make([]sectionSpec, 0, len(want))
	for _, spec := range Sections {
		if want[spec.Key] {
			out = append(out, spec)
		}
	}
	return out
}

func collectSection(ctx context.Context, run Runner, spec sectionSpec, domainJoined bool) Section {
	sec := Section{
		Key: spec.Key, Title: spec.Title, Goal: spec.Goal,
		Hints: spec.Hints, Tools: spec.Tools,
		Items: []Item{}, Warnings: []string{},
	}
	var b strings.Builder
	for _, c := range spec.Cmds {
		if c.DomainOnly && !domainJoined {
			item := Item{
				Key: c.Key, Title: c.Title, Command: c.Cmds[0],
				Output: "（非域环境，已跳过）", Success: false, Message: "非域环境，已跳过",
			}
			sec.Items = append(sec.Items, item)
			b.WriteString("===== " + item.Title + " =====\n（非域环境，已跳过）\n\n")
			continue
		}
		item := runItem(ctx, run, c)
		sec.Items = append(sec.Items, item)
		if !item.Success {
			sec.Warnings = append(sec.Warnings, item.Title+"：命令无输出或不可用")
		}
		b.WriteString("===== " + item.Title + " =====\n")
		if item.Command != "" {
			b.WriteString("> " + item.Command + "\n")
		}
		b.WriteString(item.Output)
		b.WriteString("\n\n")
	}
	sec.Output = clip(b.String(), maxSectionOutput)
	if len(sec.Warnings) == 0 {
		sec.Warnings = nil
	}
	return sec
}

func runItem(ctx context.Context, run Runner, spec cmdSpec) Item {
	lastCmd := ""
	lastOut := ""
	for _, cmd := range spec.Cmds {
		lastCmd = cmd
		out := normalizeOutput(run(ctx, cmd))
		if strings.TrimSpace(out) == "" {
			continue
		}
		lastOut = out
		// 本地化系统 / 缺少工具时命令会返回非空错误文本：继续尝试下一条回退命令。
		if looksLikeFailure(out) {
			continue
		}
		return Item{
			Key: spec.Key, Title: spec.Title, Command: cmd,
			Output: clip(out, maxItemOutput), Success: true,
		}
	}
	if lastOut != "" {
		return Item{
			Key: spec.Key, Title: spec.Title, Command: lastCmd,
			Output: clip(lastOut, maxItemOutput), Success: false,
			Message: "命令可能失败或无权限",
		}
	}
	return Item{
		Key: spec.Key, Title: spec.Title, Command: lastCmd,
		Output: "（命令无输出或不可用）", Success: false,
		Message: "命令无输出或不可用",
	}
}

func normalizeOutput(out string) string {
	out = strings.ReplaceAll(out, "\r\n", "\n")
	return strings.TrimRight(out, "\n")
}

// looksLikeFailure 识别 cmd / PowerShell 的常见错误文本，用于触发命令回退。
// 只匹配强错误特征，避免把正常输出（如 “no entries in the list”）当成失败。
func looksLikeFailure(out string) bool {
	lower := strings.ToLower(out)
	for _, marker := range []string{
		"is not recognized",
		"不是内部或外部命令",
		"the system cannot find the file specified",
		"the system cannot find the path specified",
		"系统找不到指定的文件",
		"系统找不到指定的路径",
		"access is denied",
		"拒绝访问",
		"could not find",
		"cannot find",
		"未找到",
		"找不到",
		"does not exist",
		"不存在",
		"no such file or directory",
		"command not found",
		"unknown command",
		"the rpc server is unavailable",
		"rpc 服务器不可用",
		"fullyqualifiederrorid",
		"categoryinfo",
		"at line:",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func detectDomain(ctx context.Context, run Runner) string {
	out := strings.TrimSpace(run(ctx, "echo %USERDNSDOMAIN%"))
	out = strings.ReplaceAll(out, "\r", "")
	if out == "" || strings.Contains(out, "%") {
		return ""
	}
	if i := strings.IndexByte(out, '\n'); i >= 0 {
		out = strings.TrimSpace(out[:i])
	}
	return out
}

func clip(s string, n int) string {
	if n <= 0 || len(s) <= n {
		return s
	}
	return s[:n] + "\n…（输出过长，已截断）"
}
