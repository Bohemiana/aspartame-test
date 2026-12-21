package collect

import (
	"context"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// VulnCheck 做"主机漏洞/风险"启发式检测（只判断，不利用）。
func VulnCheck(ctx context.Context, windows bool, run Runner) ([]VulnFinding, []string) {
	if run == nil {
		return nil, []string{"执行通道不可用"}
	}
	if windows {
		return vulnWindows(ctx, run)
	}
	return vulnLinux(ctx, run)
}

var reKB = regexp.MustCompile(`(?i)KB\d{6,8}`)
var reBuild = regexp.MustCompile(`(?im)CurrentBuild(?:Number)?\s+REG_\w+\s+(\d+)`)

const (
	vulnBuildMarker        = "__ASP_BUILD__"
	vulnQFEMarker          = "__ASP_QFE__"
	vulnSpoolerMarker      = "__ASP_SPOOLER__"
	vulnSMB1Marker         = "__ASP_SMB1__"
	vulnSMBSigMarker       = "__ASP_SMBSIG__"
	vulnSMBClientSigMarker = "__ASP_SMBCLIENTSIG__"
	vulnPnPMarker          = "__ASP_PNP__"
	vulnLDAPSignMarker     = "__ASP_LDAPSIGN__"
	vulnLDAPCBMarker       = "__ASP_LDAPCB__"
	vulnNTDSMarker         = "__ASP_NTDS__"
	vulnLUAMarker          = "__ASP_LUA__"
	vulnEndMarker          = "__ASP_END__"
)

// 一次 Exec 完成 build/补丁/Spooler/SMB1/SMB 签名/PointAndPrint/LDAP 签名/
// EnableLUA 检查，避免 MAGIC_XOR 单命令通道被多条探测命令反复占用。
var vulnProbeCommand = strings.Join([]string{
	"echo " + vulnBuildMarker,
	`reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentBuild 2>nul`,
	"echo " + vulnQFEMarker,
	"wmic qfe get HotFixID /format:list 2>nul",
	"echo " + vulnSpoolerMarker,
	"sc query Spooler 2>nul",
	"echo " + vulnSMB1Marker,
	`reg query "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" /v SMB1 2>nul`,
	"echo " + vulnSMBSigMarker,
	`reg query "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" /v RequireSecuritySignature 2>nul`,
	"echo " + vulnSMBClientSigMarker,
	`reg query "HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" /v RequireSecuritySignature 2>nul`,
	"echo " + vulnPnPMarker,
	`reg query "HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint" 2>nul`,
	"echo " + vulnLDAPSignMarker,
	`reg query "HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" /v LDAPServerIntegrity 2>nul`,
	"echo " + vulnLDAPCBMarker,
	`reg query "HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" /v LdapEnforceChannelBinding 2>nul`,
	"echo " + vulnNTDSMarker,
	`sc query NTDS 2>nul`,
	"echo " + vulnLUAMarker,
	`reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLUA 2>nul`,
	"echo " + vulnEndMarker,
}, " & ")

// vulnSection 允许缺少 marker 时回退整段（兼容只有单一输出的旧调用/测试）。
func vulnSection(out, start, end string) string {
	i := strings.Index(out, start)
	if i < 0 {
		return out
	}
	return vulnSectionFrom(out, i+len(start), end)
}

// vulnSectionStrict 找不到 marker 就返回空，避免把别的段里的 0x1 误判成
// SMB1/EnableLUA（例如输出被截断或命令失败）。
func vulnSectionStrict(out, start, end string) string {
	i := strings.Index(out, start)
	if i < 0 {
		return ""
	}
	return vulnSectionFrom(out, i+len(start), end)
}

func vulnSectionFrom(out string, start int, end string) string {
	if j := strings.Index(out[start:], end); j >= 0 {
		return out[start : start+j]
	}
	return out[start:]
}

// regDWORD 从 reg query 输出中提取指定值的十六进制数值。
func regDWORD(section, name string) (uint64, bool) {
	lowerName := strings.ToLower(name)
	for _, line := range strings.Split(section, "\n") {
		if !strings.Contains(strings.ToLower(line), lowerName) {
			continue
		}
		i := strings.Index(strings.ToLower(line), "0x")
		if i < 0 {
			continue
		}
		hex := line[i+2:]
		end := 0
		for end < len(hex) && isHexByte(hex[end]) {
			end++
		}
		if end == 0 {
			continue
		}
		v, err := strconv.ParseUint(hex[:end], 16, 64)
		if err == nil {
			return v, true
		}
	}
	return 0, false
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

// signingOff 只在确实读到该注册值、且不是 0x1 时返回 true，避免命令失败误报。
func signingOff(section, name string) bool {
	lower := strings.ToLower(section)
	if !strings.Contains(lower, strings.ToLower(name)) {
		return false
	}
	return !strings.Contains(lower, "0x1")
}

func vulnWindows(ctx context.Context, run Runner) ([]VulnFinding, []string) {
	var findings []VulnFinding
	var warns []string

	out := clean(run(ctx, vulnProbeCommand))
	reg := vulnSection(out, vulnBuildMarker, vulnQFEMarker)
	build := 0
	if m := reBuild.FindStringSubmatch(reg); len(m) == 2 {
		build, _ = strconv.Atoi(m[1])
	}

	kbs := map[string]bool{}
	qfe := vulnSection(out, vulnQFEMarker, vulnSpoolerMarker)
	for _, kb := range reKB.FindAllString(qfe, -1) {
		kbs[strings.ToUpper(kb)] = true
	}
	ntds := vulnSectionStrict(out, vulnNTDSMarker, vulnLUAMarker)
	isDC := strings.Contains(strings.ToUpper(ntds), "SERVICE_NAME: NTDS")
	if isDC {
		findings = append(findings, VulnFinding{ID: "HOST-DC", Title: "当前主机是域控",
			Severity: "info", Detail: "NTDS 服务存在；DC 级补丁结论可直接参考本机", Advice: "ZeroLogon/NoPac/MS14-068 仅域控受影响"})
	} else {
		findings = append(findings, VulnFinding{ID: "HOST-MEMBER", Title: "当前主机不是域控",
			Severity: "info", Detail: "未发现 NTDS 服务；DC 级漏洞需在域控上确认", Advice: "不要用成员服务器的补丁结论替代 DC 结论"})
	}
	has := func(list ...string) bool {
		for _, k := range list {
			if kbs[k] {
				return true
			}
		}
		return false
	}

	if build > 0 && build < 17763 && !has("KB4013389", "KB4012598", "KB4012212", "KB4012215") {
		findings = append(findings, VulnFinding{ID: "MS17-010", Title: "未发现 MS17-010（永恒之蓝）补丁",
			Severity: "high", Detail: "build=" + strconv.Itoa(build) + "，补丁列表未见 KB4013389/KB4012598",
			Advice: "验证 SMB 445 暴露面；该漏洞可导致远程 SYSTEM 代码执行"})
	}
	dcSeverity := "medium"
	dcSuffix := ""
	if !isDC {
		dcSeverity = "info"
		dcSuffix = "（当前主机非 DC，需在域控上确认）"
	}
	if isMS14068RiskBuild(build) && !has("KB3011780") {
		findings = append(findings, VulnFinding{ID: "MS14-068", Title: "MS14-068 补丁风险" + dcSuffix,
			Severity: dcSeverity, Detail: "build=" + strconv.Itoa(build) + "，未发现 KB3011780",
			Advice: "域环境 Kerberos 提权；本工具只做判定"})
	}
	if isZeroLogonRiskBuild(build) && !has("KB4571756", "KB4577015", "KB4580325") {
		findings = append(findings, VulnFinding{ID: "ZEROLOGON", Title: "ZeroLogon（CVE-2020-1472）补丁风险" + dcSuffix,
			Severity: dcSeverity, Detail: "build=" + strconv.Itoa(build) + "，未发现 KB4571756/KB4577015",
			Advice: "仅域控受影响；本工具只做判定"})
	}
	if isServerVersionBuild(build) && !has("KB5008380", "KB5008602") {
		findings = append(findings, VulnFinding{ID: "CVE-2021-42287", Title: "NoPac（CVE-2021-42287/42278）补丁未确认" + dcSuffix,
			Severity: dcSeverity, Detail: "build=" + strconv.Itoa(build) + "，当前主机未见 KB5008380/KB5008602",
			Advice: "仅域控受影响；需检查 ms-DS-MachineAccountQuota"})
	}
	spooler := vulnSectionStrict(out, vulnSpoolerMarker, vulnSMB1Marker)
	spoolerRunning := strings.Contains(strings.ToUpper(spooler), "RUNNING") || strings.Contains(spooler, "4")
	pnp := vulnSectionStrict(out, vulnPnPMarker, vulnLDAPSignMarker)
	pnpRestrict, pnpRestrictOK := regDWORD(pnp, "RestrictDriverInstallationToAdministrators")
	pnpNoWarn, pnpNoWarnOK := regDWORD(pnp, "NoWarningNoElevationOnInstall")
	pnpVulnerable := spoolerRunning && pnpRestrictOK && pnpRestrict == 0 && pnpNoWarnOK && pnpNoWarn == 1
	if pnpVulnerable {
		findings = append(findings, VulnFinding{
			ID: "POINT-AND-PRINT", Title: "PointAndPrint 策略允许普通用户安装打印驱动",
			Severity: "high",
			Detail:   "RestrictDriverInstallationToAdministrators=0; NoWarningNoElevationOnInstall=1; Spooler 运行中",
			Advice:   "PrintNightmare 利用仍受补丁影响，但该策略会放大风险；建议恢复管理员安装限制并停用非必要 Spooler",
		})
	}
	if spoolerRunning && !has("KB5004945", "KB5005010", "KB5004950") {
		detail := "PrintNightmare（CVE-2021-34527）风险面"
		if pnpVulnerable {
			detail += "；PointAndPrint 策略同样不安全"
		}
		findings = append(findings, VulnFinding{
			ID: "PRINTNIGHTMARE", Title: "Print Spooler 运行中且未发现相关修复补丁",
			Severity: "medium", Detail: detail, Advice: "如非必要可停用 Spooler；安装 KB5004945+ 并收紧 PointAndPrint 策略",
		})
	}
	smb1 := vulnSectionStrict(out, vulnSMB1Marker, vulnSMBSigMarker)
	if strings.Contains(strings.ToLower(smb1), "0x1") {
		findings = append(findings, VulnFinding{
			ID: "SMB1", Title: "SMBv1 已启用",
			Severity: "medium", Detail: "SMB1=1", Advice: "关闭 SMBv1（Set-SmbServerConfiguration -EnableSMB1Protocol $false）",
		})
	}
	smbSig := vulnSectionStrict(out, vulnSMBSigMarker, vulnSMBClientSigMarker)
	if signingOff(smbSig, "RequireSecuritySignature") {
		findings = append(findings, VulnFinding{
			ID: "SMB-SIGNING-OFF", Title: "SMB 服务端未强制签名（NTLM Relay 落点风险）",
			Severity: "medium", Detail: "RequireSecuritySignature != 0x1",
			Advice: "强制 SMB 签名（Set-SmbServerConfiguration -RequireSecuritySignature $true）",
		})
	}
	smbClientSig := vulnSectionStrict(out, vulnSMBClientSigMarker, vulnPnPMarker)
	if signingOff(smbClientSig, "RequireSecuritySignature") {
		findings = append(findings, VulnFinding{
			ID: "SMB-CLIENT-SIGNING-OFF", Title: "SMB 客户端未强制签名",
			Severity: "low", Detail: "LanmanWorkstation RequireSecuritySignature != 0x1",
			Advice: "如无兼容性需求，启用客户端 SMB 签名",
		})
	}
	if isDC {
		ldapSign := vulnSectionStrict(out, vulnLDAPSignMarker, vulnLDAPCBMarker)
		if v, ok := regDWORD(ldapSign, "LDAPServerIntegrity"); ok && v == 1 {
			findings = append(findings, VulnFinding{
				ID: "LDAP-SIGNING-NONE", Title: "域控 LDAP 未强制签名（NTLM Relay 可打 LDAP）",
				Severity: "medium", Detail: "LDAPServerIntegrity=1（None）",
				Advice: "将 Domain controller: LDAP server signing requirements 设为 Require signing",
			})
		}
		ldapCB := vulnSectionStrict(out, vulnLDAPCBMarker, vulnNTDSMarker)
		if v, ok := regDWORD(ldapCB, "LdapEnforceChannelBinding"); ok && v == 0 {
			findings = append(findings, VulnFinding{
				ID: "LDAP-CHANNEL-BINDING-NEVER", Title: "域控 LDAP 未强制 Channel Binding",
				Severity: "medium", Detail: "LdapEnforceChannelBinding=0（Never）",
				Advice: "设为 When supported/Always，并启用 EPA；可降低 LDAPS 中继面",
			})
		}
	}
	if build == 0 {
		warns = append(warns, "未读到 Windows build 号，Windows 漏洞判断可能不完整")
	}
	// SMBGhost 只影响 1903/1909（18362/18363），按 build 判定非常明确。
	if build == 18362 || build == 18363 {
		findings = append(findings, VulnFinding{ID: "CVE-2020-0796", Title: "SMBGhost（CVE-2020-0796）风险面：SMBv3.1.1 压缩",
			Severity: "high", Detail: "build=" + strconv.Itoa(build) + "（1903/1909）",
			Advice: "远程内核 RCE，PoC 可能蓝屏；工具不内置利用，优先安装补丁并验证 445 暴露面"})
	}
	// CVE-2019-1388 依赖交互式桌面，只能提示风险，无法通过 WebShell 自动完成。
	if build > 0 && build <= 7601 {
		uac := vulnSectionStrict(out, vulnLUAMarker, vulnEndMarker)
		if strings.Contains(strings.ToLower(uac), "0x1") {
			findings = append(findings, VulnFinding{ID: "CVE-2019-1388", Title: "UAC 提权漏洞（CVE-2019-1388）风险面",
				Severity: "medium", Detail: "build=" + strconv.Itoa(build) + "，EnableLUA=1",
				Advice: "需要交互桌面（hh.exe/certutil 提权对话框）；WebShell 无法自动完成，建议人工验证"})
		}
	}
	sort.Slice(findings, func(i, j int) bool { return severityRank(findings[i].Severity) < severityRank(findings[j].Severity) })
	return findings, warns
}

// isMS14068RiskBuild 只覆盖 Server 2008 SP2 / 2008 R2 / 2012 / 2012 R2；
// Server 2016+ 已内置修复，不再提示 MS14-068。
func isMS14068RiskBuild(b int) bool {
	switch b {
	case 6002, 7600, 7601, 9200, 9600:
		return true
	}
	return false
}

func isZeroLogonRiskBuild(b int) bool {
	switch b {
	// Server 2008 R2 / 2012 / 2012 R2 / 2016 / 2019 与受影响客户端版本。
	// KB 列表不是穷举，命中后仍需在域控上确认补丁。
	case 7601, 9200, 9600, 14393, 17763, 18362, 18363, 19041, 19042, 19043, 20180, 20185, 20201, 20206:
		return true
	}
	return false
}

// isServerVersionBuild 只用于 NoPac 这类"域控组件"的风险提示，
// 避免在普通 Windows 客户端上反复报缺少 DC 补丁。
func isServerVersionBuild(b int) bool {
	switch b {
	case 6002, 7601, 9200, 9600, 14393, 17763, 20348:
		return true
	}
	return false
}

var reKernel = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)(?:-(\d+))?`)
var reSemver = regexp.MustCompile(`(\d+)\.(\d+)\.(\d+)`)

type kernelVer struct {
	major, minor, patch, abi int
}

func parseKernel(s string) (kernelVer, bool) {
	m := reKernel.FindStringSubmatch(strings.TrimSpace(s))
	if len(m) < 4 {
		return kernelVer{}, false
	}
	kv := kernelVer{}
	kv.major, _ = strconv.Atoi(m[1])
	kv.minor, _ = strconv.Atoi(m[2])
	kv.patch, _ = strconv.Atoi(m[3])
	if len(m) >= 5 && m[4] != "" {
		kv.abi, _ = strconv.Atoi(m[4])
	}
	return kv, true
}

func parseSemver(s string) ([3]int, bool) {
	m := reSemver.FindStringSubmatch(s)
	if len(m) != 4 {
		return [3]int{}, false
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	c, _ := strconv.Atoi(m[3])
	return [3]int{a, b, c}, true
}

func semverLess(a, b [3]int) bool {
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

func linuxDistroID(ctx context.Context, run Runner) string {
	out := clean(run(ctx, `grep -E '^(ID|VERSION_ID)=' /etc/os-release 2>/dev/null`))
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "ID=") {
			return strings.ToLower(strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "ID=")), `"`))
		}
	}
	return ""
}

func vulnLinux(ctx context.Context, run Runner) ([]VulnFinding, []string) {
	var findings []VulnFinding
	var warns []string

	kernel := clean(run(ctx, `uname -r 2>/dev/null`))
	osID := linuxDistroID(ctx, run)
	if kv, ok := parseKernel(kernel); ok {
		if kv.major == 5 && kv.minor >= 8 && kv.minor < 16 {
			findings = append(findings, VulnFinding{ID: "DIRTY-PIPE", Title: "内核可能受 Dirty Pipe（CVE-2022-0847）影响",
				Severity: "high", Detail: "kernel " + strings.TrimSpace(kernel) + "（5.8 ~ 5.16.10 区间）",
				Advice: "非特权用户可写只读文件提权；升级内核"})
		}
		if kv.major < 4 || (kv.major == 4 && kv.minor < 4) {
			findings = append(findings, VulnFinding{ID: "OLD-KERNEL", Title: "内核版本较老",
				Severity: "info", Detail: "kernel " + strings.TrimSpace(kernel), Advice: "关注目标发行版的历史本地提权 CVE"})
		}
		// CVE-2015-1328：Ubuntu 14.04/14.10/15.04 的 overlayfs 提权。
		// 修复 ABI：3.13.0-55 / 3.16.0-41 / 3.19.0-20（以发行版公告为准）。
		if osID == "ubuntu" && kv.major == 3 {
			fixedABI := map[int]int{13: 55, 16: 41, 19: 20}
			if fixed, ok := fixedABI[kv.minor]; ok && kv.abi > 0 && kv.abi < fixed {
				findings = append(findings, VulnFinding{ID: "CVE-2015-1328", Title: "疑似受 Ubuntu overlayfs 提权影响（CVE-2015-1328）",
					Severity: "high", Detail: "kernel " + strings.TrimSpace(kernel) + "（Ubuntu 3." + strconv.Itoa(kv.minor) + " 旧 ABI）",
					Advice: "升级内核；外部 overlayfs EXP 可按目标架构自行导入，工具不内置"})
			}
		}
		// CVE-2016-5195：Dirty COW，上游在 4.8.3 修复；发行版可能已回移补丁。
		if kv.major < 4 || (kv.major == 4 && (kv.minor < 8 || (kv.minor == 8 && kv.patch < 3))) {
			findings = append(findings, VulnFinding{ID: "CVE-2016-5195", Title: "疑似受 Dirty COW（CVE-2016-5195）影响",
				Severity: "high", Detail: "kernel " + strings.TrimSpace(kernel) + "（上游 <4.8.3；发行版可能已回移修复）",
				Advice: "升级内核；外部 EXP 可按目标架构导入，工具不内置"})
		}
		// CVE-2017-16995：Ubuntu 16.04 的 4.4.0 eBPF 提权；需未禁用非特权 BPF。
		if osID == "ubuntu" && kv.major == 4 && kv.minor == 4 && kv.abi > 0 && kv.abi < 119 {
			bpf := strings.TrimSpace(clean(run(ctx, `cat /proc/sys/kernel/unprivileged_bpf_disabled 2>/dev/null`)))
			if bpf != "1" {
				findings = append(findings, VulnFinding{ID: "CVE-2017-16995", Title: "疑似受 Ubuntu eBPF 提权影响（CVE-2017-16995）",
					Severity: "high", Detail: "kernel " + strings.TrimSpace(kernel) + "（Ubuntu 4.4.0 旧 ABI，unprivileged_bpf_disabled≠1）",
					Advice: "升级到已修复内核；外部 eBPF EXP 可按目标架构导入，工具不内置"})
			}
		}
	}

	if pk := clean(run(ctx, `pkexec --version 2>/dev/null | head -1`)); pk != "" {
		findings = append(findings, VulnFinding{ID: "PWNKIT", Title: "检测到 pkexec（PwnKit 攻击面）",
			Severity: "medium", Detail: pk, Advice: "CVE-2021-4034：polkit < 0.120 可本地提权"})
	}
	if sudo := clean(run(ctx, `sudo -V 2>/dev/null | head -1`)); sudo != "" {
		if v, ok := parseSemver(sudo); ok {
			if v[0] == 1 && v[1] == 8 {
				findings = append(findings, VulnFinding{ID: "SUDO-BARON", Title: "sudo 1.8.x（Baron Samedit 风险面）",
					Severity: "high", Detail: sudo, Advice: "CVE-2021-3156：升级 sudo 到 1.9.5p2+"})
			}
			// CVE-2019-14287：sudo <1.8.28 可用 -u#-1 绕过用户限制（前提：sudoers 允许任意用户执行某命令）。
			if semverLess(v, [3]int{1, 8, 28}) {
				findings = append(findings, VulnFinding{ID: "CVE-2019-14287", Title: "sudo 用户限制绕过（CVE-2019-14287）风险面",
					Severity: "high", Detail: sudo + "（< 1.8.28）",
					Advice: "需 sudoers 允许某命令以任意用户执行；可用 sudo -u#-1 <允许的命令> 验证（仅授权环境）"})
			}
		}
	}
	// CVE-2017-7494：SambaCry，影响 3.5.0 ~ 4.6.3（以发行版补丁为准）。
	if samba := clean(run(ctx, `(smbd --version 2>/dev/null || samba --version 2>/dev/null) | head -1`)); samba != "" {
		if v, ok := parseSemver(samba); ok &&
			!semverLess(v, [3]int{3, 5, 0}) && !semverLess([3]int{4, 6, 3}, v) {
			findings = append(findings, VulnFinding{ID: "CVE-2017-7494", Title: "SambaCry 风险面（CVE-2017-7494）",
				Severity: "high", Detail: samba + "（3.5.0 ~ 4.6.3 区间，需核对发行版补丁）",
				Advice: "利用需 445 可达且存在可写共享，还要上传 .so；远程利用风险高，工具不内置"})
		}
	}
	if sock := clean(run(ctx, `ls -l /var/run/docker.sock 2>/dev/null`)); strings.Contains(sock, "docker.sock") {
		if strings.Contains(sock, "rw") {
			findings = append(findings, VulnFinding{ID: "DOCKER-SOCK", Title: "Docker socket 可访问",
				Severity: "medium", Detail: sock, Advice: "可挂载宿主机根目录实现容器逃逸/提权"})
		}
	}
	if len(findings) == 0 {
		warns = append(warns, "未发现已知高危特征（启发式结果，仅供参考）")
	}
	return findings, warns
}

func severityRank(s string) int {
	switch s {
	case "high":
		return 0
	case "medium":
		return 1
	case "low":
		return 2
	default:
		return 3
	}
}
