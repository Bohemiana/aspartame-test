// Package adprobe 解析 AD / Exchange 的单请求指纹结果。
//
// 这里只做“从响应头/HTML 里能看到什么”的判定：不登录、不申请证书、不发送利用 payload。
package adprobe

import (
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Finding 与 collect.VulnFinding 保持相同形状，方便前端复用漏洞卡片。
type Finding struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
	Advice   string `json:"advice,omitempty"`
}

// ExchangeResult 是一次 OWA/ECP 指纹探测结果。
type ExchangeResult struct {
	URL      string    `json:"url"`
	Status   int       `json:"status"`
	Server   string    `json:"server,omitempty"`
	Product  string    `json:"product,omitempty"`
	Version  string    `json:"version,omitempty"`
	Findings []Finding `json:"findings"`
	Evidence []string  `json:"evidence,omitempty"`
}

// ADCSResult 是一次 ADCS Web Enrollment 指纹探测结果。
type ADCSResult struct {
	URL           string    `json:"url"`
	Status        int       `json:"status"`
	Server        string    `json:"server,omitempty"`
	WebEnrollment bool      `json:"webEnrollment"`
	NTLM          bool      `json:"ntlm"`
	Detail        string    `json:"detail,omitempty"`
	Findings      []Finding `json:"findings"`
	Evidence      []string  `json:"evidence,omitempty"`
}

// DiscoveryResult 是从域内 ADSI 发现命令解析出的候选 HTTP 地址。
type DiscoveryResult struct {
	ExchangeURLs []string `json:"exchangeUrls"`
	ADCSURLs     []string `json:"adcsUrls"`
}

// ParseDiscovery 解析 AttackSurfaceDiscoveryCommand 的输出：
//
//	ADCS|<CA name>|<dNSHostName>
//	EXCHANGE|<serviceBindingInformation>|<dNSHostName>|<cn>
func ParseDiscovery(out string) DiscoveryResult {
	res := DiscoveryResult{}
	seenEx := map[string]bool{}
	seenCA := map[string]bool{}
	add := func(list *[]string, seen map[string]bool, value string) {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			return
		}
		seen[value] = true
		*list = append(*list, value)
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "ADCS|"):
			parts := strings.Split(strings.TrimPrefix(line, "ADCS|"), "|")
			host := strings.TrimSpace(parts[len(parts)-1])
			add(&res.ADCSURLs, seenCA, adcsURL(host))
		case strings.HasPrefix(line, "EXCHANGE|"):
			parts := strings.Split(strings.TrimPrefix(line, "EXCHANGE|"), "|")
			binding := ""
			host := ""
			if len(parts) > 0 {
				binding = parts[0]
			}
			if len(parts) > 1 {
				host = parts[1]
			}
			add(&res.ExchangeURLs, seenEx, exchangeURL(binding, host))
		}
	}
	return res
}

func adcsURL(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if strings.Contains(host, "://") {
		u, err := url.Parse(host)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return ""
		}
		return strings.TrimRight(u.Scheme+"://"+u.Host, "/") + "/certsrv/"
	}
	return "http://" + strings.TrimRight(host, "/") + "/certsrv/"
}

func exchangeURL(binding, host string) string {
	for _, part := range strings.Split(binding, ",") {
		part = strings.TrimSpace(part)
		if !strings.Contains(part, "://") {
			continue
		}
		u, err := url.Parse(part)
		if err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https") {
			return strings.TrimRight(u.Scheme+"://"+u.Host, "/") + "/owa/"
		}
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if strings.Contains(host, "://") {
		u, err := url.Parse(host)
		if err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https") {
			return strings.TrimRight(u.Scheme+"://"+u.Host, "/") + "/owa/"
		}
		return ""
	}
	return "https://" + strings.TrimRight(host, "/") + "/owa/"
}

var reExchangeVersion = regexp.MustCompile(`\b(1[45]\.\d{1,2}\.\d{1,4}\.\d{1,4})\b`)

type exchangeVersion struct {
	raw                           string
	major, minor, build, revision int
}

func parseExchangeVersion(s string) (exchangeVersion, bool) {
	m := reExchangeVersion.FindStringSubmatch(s)
	if len(m) != 2 {
		return exchangeVersion{}, false
	}
	var v exchangeVersion
	v.raw = m[1]
	parts := strings.Split(v.raw, ".")
	if len(parts) != 4 {
		return exchangeVersion{}, false
	}
	for i, dst := range []*int{&v.major, &v.minor, &v.build, &v.revision} {
		n := 0
		for _, ch := range parts[i] {
			if ch < '0' || ch > '9' {
				return exchangeVersion{}, false
			}
			n = n*10 + int(ch-'0')
		}
		*dst = n
	}
	return v, true
}

func (v exchangeVersion) less(major, minor, build, revision int) bool {
	switch {
	case v.major != major:
		return v.major < major
	case v.minor != minor:
		return v.minor < minor
	case v.build != build:
		return v.build < build
	default:
		return v.revision < revision
	}
}

func exchangeProduct(v exchangeVersion) string {
	switch {
	case v.major == 14:
		return "Exchange 2010"
	case v.major == 15 && v.minor == 0:
		return "Exchange 2013"
	case v.major == 15 && v.minor == 1:
		return "Exchange 2016"
	case v.major == 15 && v.minor == 2:
		return "Exchange 2019"
	}
	return ""
}

// ParseExchange 从一次 GET 的响应头/页面中提取 Exchange 版本。
func ParseExchange(rawURL string, status int, headers http.Header, body string) *ExchangeResult {
	res := &ExchangeResult{URL: rawURL, Status: status, Findings: []Finding{}}
	res.Server = strings.TrimSpace(headers.Get("Server"))

	var version string
	for _, key := range []string{"X-OWA-Version", "X-Exchange-Version"} {
		if value := strings.TrimSpace(headers.Get(key)); value != "" {
			res.Evidence = append(res.Evidence, key+": "+value)
			if version == "" && reExchangeVersion.MatchString(value) {
				version = reExchangeVersion.FindString(value)
			}
		}
	}
	for _, key := range []string{"X-FEServer", "X-DiagInfo", "X-Powered-By"} {
		if value := strings.TrimSpace(headers.Get(key)); value != "" {
			res.Evidence = append(res.Evidence, key+": "+value)
		}
	}
	if res.Server != "" {
		res.Evidence = append(res.Evidence, "Server: "+res.Server)
	}
	if version == "" {
		version = reExchangeVersion.FindString(body)
	}
	if version == "" {
		if status > 0 {
			res.Findings = append(res.Findings, Finding{
				ID: "EXCHANGE-VERSION-UNKNOWN", Severity: "info",
				Title:  "Exchange 端点可达，但未暴露版本",
				Detail: "响应状态 " + strconv.Itoa(status) + "；版本可能藏在登录后的页面或需要认证",
				Advice: "仅做端点确认，不代表没有漏洞",
			})
		}
		return res
	}

	res.Version = version
	v, ok := parseExchangeVersion(version)
	if !ok {
		return res
	}
	res.Product = exchangeProduct(v)
	label := res.Product
	if label == "" {
		label = "Exchange"
	}
	res.Findings = append(res.Findings, Finding{
		ID: "EXCHANGE-VERSION", Severity: "info",
		Title:  "Exchange 版本指纹",
		Detail: label + " " + version,
		Advice: "版本不等于补丁；请按 CU/补丁确认",
	})

	// ProxyLogon 的公开修复阈值：低于阈值时只提示版本风险，不自动利用。
	switch {
	case v.major == 15 && v.minor == 0 && v.less(15, 0, 1497, 12):
		res.Findings = append(res.Findings, proxyLogonFinding(v.raw, "15.0.1497.12"))
	case v.major == 15 && v.minor == 1 && v.less(15, 1, 2106, 13):
		res.Findings = append(res.Findings, proxyLogonFinding(v.raw, "15.1.2106.13"))
	case v.major == 15 && v.minor == 2 && v.less(15, 2, 792, 10):
		res.Findings = append(res.Findings, proxyLogonFinding(v.raw, "15.2.792.10"))
	}

	if res.Product != "" {
		res.Findings = append(res.Findings, Finding{
			ID: "EXCHANGE-RCE-SURFACE", Severity: "low",
			Title:  "Exchange 版本属于多个历史 RCE 漏洞的受影响产品族",
			Detail: "可涉及 CVE-2020-0688/16875/17144/2018-8581 与 ProxyShell/ProxyNotShell；具体取决于 CU/补丁和认证条件",
			Advice: "本工具只做版本判定，不内置 Exchange RCE/中继利用",
		})
	}
	return res
}

func proxyLogonFinding(version, fixed string) Finding {
	return Finding{
		ID: "CVE-2021-26855", Severity: "high",
		Title:  "Exchange 版本低于 ProxyLogon 公开修复阈值",
		Detail: "版本 " + version + " < " + fixed + "；仅版本判定，不能替代补丁确认",
		Advice: "在隔离环境人工确认补丁；本工具不内置 SSRF/文件写入链",
	}
}

// ParseADCS 从一次 GET 的响应中判断 Web Enrollment 与 NTLM 暴露面。
func ParseADCS(rawURL string, status int, headers http.Header, body string) *ADCSResult {
	res := &ADCSResult{URL: rawURL, Status: status, Findings: []Finding{}}
	res.Server = strings.TrimSpace(headers.Get("Server"))
	auth := strings.Join(headers.Values("WWW-Authenticate"), ", ")
	if auth != "" {
		res.Evidence = append(res.Evidence, "WWW-Authenticate: "+auth)
	}
	if res.Server != "" {
		res.Evidence = append(res.Evidence, "Server: "+res.Server)
	}
	res.NTLM = strings.Contains(strings.ToUpper(auth), "NTLM")

	reachable := status == 200 || status == 301 || status == 302 || status == 401 || status == 403
	lowerURL := strings.ToLower(rawURL)
	lowerBody := strings.ToLower(body)
	res.WebEnrollment = reachable && (strings.Contains(lowerURL, "/certsrv") ||
		strings.Contains(lowerBody, "certsrv") ||
		strings.Contains(lowerBody, "certificate services") ||
		strings.Contains(lowerBody, "certification authority"))
	if res.WebEnrollment {
		res.Detail = "识别到证书服务 Web Enrollment 页面"
	}

	switch {
	case res.WebEnrollment && res.NTLM:
		res.Findings = append(res.Findings, Finding{
			ID: "ADCS-ESC8", Severity: "high",
			Title:  "ADCS Web Enrollment 可达且返回 NTLM 挑战",
			Detail: "状态 " + strconv.Itoa(status) + "；ESC8 的认证中继风险面，未执行中继",
			Advice: "确认 EPA/Channel Binding，限制 NTLM，关闭不需要的 Web Enrollment",
		})
	case res.WebEnrollment:
		res.Findings = append(res.Findings, Finding{
			ID: "ADCS-WEB", Severity: "info",
			Title:  "ADCS Web Enrollment 可达",
			Detail: "状态 " + strconv.Itoa(status) + "；未观察到 NTLM 挑战",
			Advice: "仍需按证书模板和认证配置人工确认",
		})
	case status > 0:
		res.Findings = append(res.Findings, Finding{
			ID: "ADCS-WEB-UNKNOWN", Severity: "info",
			Title:  "未识别为 ADCS Web Enrollment",
			Detail: "状态 " + strconv.Itoa(status) + "；路径可能是自定义或服务已关闭",
			Advice: "可把 URL 指到实际的 /certsrv/ 或 Web Enrollment 虚拟目录",
		})
	}
	return res
}
