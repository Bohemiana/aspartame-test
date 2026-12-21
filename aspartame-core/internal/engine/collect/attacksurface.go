package collect

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"aspartame/internal/engine/domain"
)

// AttackSurface* 与前端 lib/types/collect.ts 对齐；只读探测，不含利用。
type AttackSurfaceExchange struct {
	URL      string        `json:"url"`
	Status   int           `json:"status"`
	Server   string        `json:"server,omitempty"`
	Product  string        `json:"product,omitempty"`
	Version  string        `json:"version,omitempty"`
	Findings []VulnFinding `json:"findings,omitempty"`
	Evidence []string      `json:"evidence,omitempty"`
}

type AttackSurfaceADCS struct {
	URL           string        `json:"url"`
	Status        int           `json:"status"`
	Server        string        `json:"server,omitempty"`
	WebEnrollment bool          `json:"webEnrollment"`
	NTLM          bool          `json:"ntlm"`
	Detail        string        `json:"detail,omitempty"`
	Findings      []VulnFinding `json:"findings,omitempty"`
	Evidence      []string      `json:"evidence,omitempty"`
}

// AttackSurfaceCA 是自动发现到的企业 CA（名称 + dNSHostName + Web Enrollment URL）。
type AttackSurfaceCA struct {
	Name string `json:"name,omitempty"`
	Host string `json:"host,omitempty"`
	URL  string `json:"url"`
}

// AttackSurfaceDiscovery 是 LDAP 自动发现结果（Exchange SCP / 企业 CA）。
type AttackSurfaceDiscovery struct {
	ExchangeURL        string            `json:"exchangeUrl,omitempty"`
	ADCSURL            string            `json:"adcsUrl,omitempty"`
	ExchangeCandidates []string          `json:"exchangeCandidates,omitempty"`
	ADCSCandidates     []string          `json:"adcsCandidates,omitempty"`
	CAs                []AttackSurfaceCA `json:"cas,omitempty"`
}

// DiscoverAttackSurface 单条 LDAP 查询发现 Exchange Autodiscover SCP 与企业 CA。
// 兼容旧输出（ADCS|host、EXCHANGE|binding）与新输出（ADCS|name|host、
// EXCHANGE|binding|host|cn）。
func DiscoverAttackSurface(ctx context.Context, run Runner) (AttackSurfaceDiscovery, []string) {
	var res AttackSurfaceDiscovery
	if run == nil {
		return res, []string{"执行通道不可用"}
	}
	out := clean(run(ctx, domain.AttackSurfaceDiscoveryCommand()))
	seenEx := map[string]bool{}
	seenCA := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "ADCS|"):
			parts := strings.Split(strings.TrimPrefix(line, "ADCS|"), "|")
			name, host := "", ""
			switch len(parts) {
			case 1:
				host = strings.TrimSpace(parts[0])
			default:
				name = strings.TrimSpace(parts[0])
				host = strings.TrimSpace(parts[1])
			}
			host = strings.TrimRight(strings.TrimSuffix(host, "."), "/")
			if host == "" {
				continue
			}
			caHost := host
			httpsURL := "https://" + host + "/certsrv/"
			if strings.Contains(host, "://") {
				if u, err := url.Parse(host); err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https") {
					caHost = u.Host
					httpsURL = u.Scheme + "://" + u.Host + "/certsrv/"
				}
			}
			if !seenCA[httpsURL] {
				seenCA[httpsURL] = true
				res.ADCSCandidates = append(res.ADCSCandidates, httpsURL)
				res.CAs = append(res.CAs, AttackSurfaceCA{Name: name, Host: caHost, URL: httpsURL})
			}
		case strings.HasPrefix(line, "EXCHANGE|"):
			parts := strings.Split(strings.TrimPrefix(line, "EXCHANGE|"), "|")
			binding, host := "", ""
			if len(parts) > 0 {
				binding = strings.TrimSpace(parts[0])
			}
			if len(parts) > 1 {
				host = strings.TrimSpace(parts[1])
			}
			u := discoveryExchangeURL(binding, host)
			if u == "" || seenEx[u] {
				continue
			}
			seenEx[u] = true
			res.ExchangeCandidates = append(res.ExchangeCandidates, u)
		}
	}
	if len(res.ExchangeCandidates) > 0 {
		res.ExchangeURL = res.ExchangeCandidates[0]
	}
	if len(res.ADCSCandidates) > 0 {
		res.ADCSURL = res.ADCSCandidates[0]
	}
	var warns []string
	if res.ExchangeURL == "" && res.ADCSURL == "" {
		warns = append(warns, "未发现 Exchange Autodiscover SCP 或企业 CA：目标可能不在域内、未部署相关角色，或 ADSI 查询被限制")
	}
	return res, warns
}

func discoveryExchangeURL(binding, host string) string {
	for _, part := range strings.Split(binding, ",") {
		part = strings.TrimSpace(part)
		u, err := url.Parse(part)
		if err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https") {
			return u.Scheme + "://" + u.Host + "/owa/"
		}
	}
	host = strings.TrimRight(strings.TrimSuffix(strings.TrimSpace(host), "."), "/")
	if host == "" {
		return ""
	}
	if strings.Contains(host, "://") {
		u, err := sanitizeProbeURL(host)
		if err != nil {
			return ""
		}
		return strings.TrimRight(u, "/") + "/owa/"
	}
	return "https://" + host + "/owa/"
}

// ProbeExchange 只读探测 Exchange 端点指纹与 Windows 认证暴露面。
func ProbeExchange(ctx context.Context, run Runner, rawURL string) (AttackSurfaceExchange, []string) {
	res := AttackSurfaceExchange{URL: strings.TrimSpace(rawURL)}
	u, err := sanitizeProbeURL(rawURL)
	if err != nil {
		return res, []string{"Exchange URL 非法: " + err.Error()}
	}
	if run == nil {
		return res, []string{"执行通道不可用"}
	}
	status, headers := parseProbeOutput(clean(run(ctx, httpProbeCommand(u))))
	res.Status = status
	res.Server = headers["server"]
	if v := headers["x-owa-version"]; v != "" {
		res.Product = "Exchange"
		res.Version = v
	} else if headers["x-feserver"] != "" {
		res.Product = "Exchange"
	}
	for _, k := range []string{"server", "x-owa-version", "x-feserver", "x-aspnet-version", "x-powered-by", "location", "www-authenticate"} {
		if v := headers[k]; v != "" {
			res.Evidence = append(res.Evidence, k+": "+v)
		}
	}
	var warns []string
	if status == 0 {
		warns = append(warns, "Exchange 端点无法访问（网络不通、证书不受信或被拦截）: "+res.URL)
		return res, warns
	}
	if auth := headers["www-authenticate"]; acceptsNTLM(auth) {
		res.Findings = append(res.Findings, VulnFinding{
			ID: "EXCH-NTLM", Title: "Exchange 端点接受 NTLM/Negotiate 认证",
			Severity: "medium", Detail: auth,
			Advice: "评估 PrivExchange/EWS 中继面；建议启用 Extended Protection 并限制 NTLM",
		})
	}
	return res, warns
}

// ProbeADCS 只读探测 /certsrv/（Web Enrollment）与 NTLM 暴露面（ESC8 判定）。
// 优先 https；不可达时自动回退 http（每个 CA 最多 2 个 GET）。
func ProbeADCS(ctx context.Context, run Runner, rawURL string) (AttackSurfaceADCS, []string) {
	if run == nil {
		return AttackSurfaceADCS{URL: strings.TrimSpace(rawURL)}, []string{"执行通道不可用"}
	}
	u, err := sanitizeProbeURL(rawURL)
	if err != nil {
		return AttackSurfaceADCS{URL: strings.TrimSpace(rawURL)}, []string{"ADCS URL 非法: " + err.Error()}
	}
	res, warns := probeADCSOnce(ctx, run, u)
	if (res.Status != 0 && res.Status != 404) || !strings.HasPrefix(u, "https://") {
		return res, warns
	}
	fallback := "http://" + strings.TrimPrefix(u, "https://")
	res2, warns2 := probeADCSOnce(ctx, run, fallback)
	if res2.Status == 0 {
		return res, append(warns, warns2...)
	}
	res2.Evidence = append(res2.Evidence, "HTTPS 不可达，已回退 "+fallback)
	return res2, warns2
}

func probeADCSOnce(ctx context.Context, run Runner, rawURL string) (AttackSurfaceADCS, []string) {
	res := AttackSurfaceADCS{URL: strings.TrimSpace(rawURL)}
	u, err := sanitizeProbeURL(rawURL)
	if err != nil {
		return res, []string{"ADCS URL 非法: " + err.Error()}
	}
	status, headers := parseProbeOutput(clean(run(ctx, httpProbeCommand(u))))
	res.Status = status
	res.Server = headers["server"]
	auth := headers["www-authenticate"]
	// 404/0 视为 Web Enrollment 未开放；其余可达状态码（含 401 挑战）视为开放。
	res.WebEnrollment = status != 0 && status != 404
	res.NTLM = acceptsNTLM(auth)
	for _, k := range []string{"server", "www-authenticate", "location"} {
		if v := headers[k]; v != "" {
			res.Evidence = append(res.Evidence, k+": "+v)
		}
	}
	detail := "HTTP " + strconv.Itoa(status)
	if res.Server != "" {
		detail += "; Server=" + res.Server
	}
	if auth != "" {
		detail += "; WWW-Authenticate=" + auth
	}
	res.Detail = detail
	var warns []string
	if status == 0 {
		warns = append(warns, "ADCS 端点无法访问: "+res.URL)
		return res, warns
	}
	if res.WebEnrollment && res.NTLM {
		res.Findings = append(res.Findings, VulnFinding{
			ID: "ESC8", Title: "ADCS Web Enrollment 可达且接受 NTLM（ESC8 风险面）",
			Severity: "high", Detail: detail,
			Advice: "可用 PetitPotam/PrinterBug 触发域控认证并中继到 /certsrv/；建议启用 EPA 与 HTTPS-Only，或关闭 Web Enrollment",
		})
	} else if res.WebEnrollment {
		res.Findings = append(res.Findings, VulnFinding{
			ID: "ADCS-WEBENROLL", Title: "ADCS Web Enrollment 可达（未确认 NTLM）",
			Severity: "low", Detail: detail,
			Advice: "如目标允许 NTLM 回退，仍可能存在 ESC8 中继面；需外部工具验证",
		})
	}
	return res, warns
}

func acceptsNTLM(auth string) bool {
	upper := strings.ToUpper(auth)
	return strings.Contains(upper, "NTLM") || strings.Contains(upper, "NEGOTIATE")
}

// httpProbeCommand 在目标端用系统自带 PowerShell 发一条 GET，只回传状态码与少量响应头。
func httpProbeCommand(u string) string {
	const prefix = `powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "`
	return prefix +
		`$ErrorActionPreference='SilentlyContinue';` +
		`try{[System.Net.ServicePointManager]::SecurityProtocol=3072}catch{};` +
		`$u='` + u + `';` +
		`$q=[System.Net.WebRequest]::Create($u);` +
		`$q.Method='GET';$q.Timeout=6000;$q.AllowAutoRedirect=$false;$q.UserAgent='Mozilla/5.0';` +
		`$r=$null;try{$r=$q.GetResponse()}catch{$r=$_.Exception.Response};` +
		`if($r -eq $null){'STATUS=0'}else{` +
		`'STATUS='+[int]$r.StatusCode;` +
		`foreach($k in 'Server','WWW-Authenticate','X-OWA-Version','X-FEServer','X-AspNet-Version','X-Powered-By','Location'){` +
		`$v=[string]$r.Headers[$k];if($v){'H|'+$k+'|'+$v}};` +
		`$r.Close()}"`
}

func parseProbeOutput(out string) (int, map[string]string) {
	status := 0
	headers := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "STATUS="):
			status, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "STATUS=")))
		case strings.HasPrefix(line, "H|"):
			rest := strings.TrimPrefix(line, "H|")
			if i := strings.IndexByte(rest, '|'); i > 0 {
				headers[strings.ToLower(rest[:i])] = strings.TrimSpace(rest[i+1:])
			}
		}
	}
	return status, headers
}

// sanitizeProbeURL 只允许 http/https 且不含会破坏 cmd/PowerShell 引号或 cmd 变量展开的字符，
// 避免把用户输入直接拼进目标端命令行造成命令注入。
func sanitizeProbeURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("缺少 URL")
	}
	if len(raw) > 300 {
		return "", errors.New("URL 过长")
	}
	for _, r := range raw {
		switch r {
		case '\'', '"', '`', '%', '\n', '\r', '\t', ' ':
			return "", errors.New("URL 含非法字符")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("仅支持 http/https")
	}
	if u.Host == "" {
		return "", errors.New("URL 缺少主机")
	}
	return raw, nil
}
