package collect

import (
	"regexp"
	"strings"
)

// QuoteWin 按 Windows CommandLineToArgvW 规则给参数加引号（与Potato 模块一致）。
func QuoteWin(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\"") {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	backslashes := 0
	for _, r := range s {
		switch r {
		case '\\':
			backslashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, backslashes+1))
			b.WriteByte('"')
			backslashes = 0
		default:
			if backslashes > 0 {
				b.WriteString(strings.Repeat(`\`, backslashes))
				backslashes = 0
			}
			b.WriteRune(r)
		}
	}
	if backslashes > 0 {
		b.WriteString(strings.Repeat(`\`, backslashes))
	}
	b.WriteByte('"')
	return b.String()
}

var reNTLM = regexp.MustCompile(`(?i)^[0-9a-f]{32}$`)

// ParseMimikatz 解析 sekurlsa::logonpasswords 的文本输出。
//
// 每个凭据字段都带 "* " 前缀（"* Username :" / "* Password :"），
// 早期版本还写成 "User Name"；两种都要认，否则真实的 dump 会解析成 0 条。
// 同一个账号可能在 msv/wdigest/kerberos 多个块里重复出现，按
// 账号 + 类型 + 密文去重（忽略域后缀差异）。
func ParseMimikatz(out string) []Credential {
	var res []Credential
	seen := make(map[string]struct{})
	user, domain, ntlm, pass := "", "", "", ""
	isNull := func(s string) bool { return s == "" || strings.EqualFold(strings.TrimSpace(s), "(null)") }
	add := func(protocol, secretType, secret string) {
		if isNull(secret) {
			return
		}
		key := strings.ToLower(strings.TrimSpace(user)) + "\x00" + secretType + "\x00" + secret
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		res = append(res, Credential{Source: "mimikatz", Protocol: protocol,
			User: joinUser(domain, user), Secret: secret, SecretType: secretType, Detail: "sekurlsa::logonpasswords"})
	}
	flush := func() {
		if !isNull(user) {
			if reNTLM.MatchString(ntlm) && ntlm != "00000000000000000000000000000000" {
				add("ntlm", "hash", ntlm)
			}
			add("password", "password", pass)
		}
		user, domain, ntlm, pass = "", "", "", ""
	}
	for _, line := range strings.Split(clean(out), "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			flush()
			continue
		}
		i := strings.Index(t, ":")
		if i < 0 {
			continue
		}
		k := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(t[:i]), "*"))
		v := strings.TrimSpace(t[i+1:])
		switch strings.ToLower(k) {
		case "user name", "username":
			if user != "" {
				flush()
			}
			user = v
		case "domain":
			domain = v
		case "ntlm":
			ntlm = v
		case "password":
			pass = v
		}
	}
	flush()
	return res
}

func joinUser(domain, user string) string {
	if domain != "" && !strings.EqualFold(domain, "n/a") && !strings.EqualFold(domain, "(null)") {
		return domain + `\` + user
	}
	return user
}
