// Package collect 是"凭据收集 / 敏感文件扫描 / 主机态势 / 漏洞检测 / 域枚举 / 截屏"的引擎层。
//
// 设计原则（与Potato 提权一致）：能不用目标端 exe 就不用——
//   - Linux 凭据：一条 sh 脚本 cat 已知文件，Go 侧解析；
//   - Windows 凭据：netsh/cmdkey/reg/appcmd 等系统自带命令，Go 侧解析；
//   - 配置类凭据：目标端只 find/dir 列出候选文件，内容经 webshell 读回本地解析；
//   - mimikatz 需要时走"常用工具上传"，用完即删（API 层实现）。
package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"time"
)

// Runner 在目标端执行一条命令并返回输出（空串表示失败/无输出）。
type Runner func(ctx context.Context, cmd string) string

// Credential 是一条收集到的凭据（本地保存，不回传目标）。
type Credential struct {
	ID         string `json:"id"`
	Source     string `json:"source"`   // wifi / cmdkey / rdp / iis / linux-shadow / ssh-key / config / mimikatz ...
	Protocol   string `json:"protocol"` // password / ntlm / sha512crypt / ssh-key / token / wifi
	User       string `json:"user"`
	Secret     string `json:"secret"`
	SecretType string `json:"secretType"` // password|hash|key|token|note
	Host       string `json:"host,omitempty"`
	Detail     string `json:"detail,omitempty"`
	At         string `json:"at"`
}

// WithID 计算稳定 ID（source|protocol|user|secret），用于去重。
func (c Credential) WithID() Credential {
	sum := sha256.Sum256([]byte(c.Source + "|" + c.Protocol + "|" + c.User + "|" + c.Secret))
	c.ID = hex.EncodeToString(sum[:8])
	if c.At == "" {
		c.At = time.Now().Format("2006-01-02 15:04:05")
	}
	return c
}

// ScanHit 是敏感文件扫描命中。
type ScanHit struct {
	Path    string `json:"path"`
	Rule    string `json:"rule"`
	Line    int    `json:"line"`
	Snippet string `json:"snippet"`
}

// SitrepSection 是 Windows 态势的一段输出。
type SitrepSection struct {
	Name string `json:"name"`
	Out  string `json:"out"`
}

// VulnFinding 是一条漏洞/风险判断（启发式，不是利用）。
type VulnFinding struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"` // high|medium|low|info
	Detail   string `json:"detail"`
	Advice   string `json:"advice"`
}

// KRBResult 是域内 Kerberos 攻击面枚举结果。
type KRBResult struct {
	Domain     string   `json:"domain"`
	SPNUsers   []string `json:"spnUsers"`
	ASREPUsers []string `json:"asrepUsers"`
	Note       string   `json:"note,omitempty"`
}

// clean 去掉命令输出里的 ANSI/CR，便于解析。
var reANSI = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func clean(out string) string {
	out = reANSI.ReplaceAllString(out, "")
	return strings.ReplaceAll(out, "\r", "")
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// mask 把密钥中间打码，列表里默认不直接暴露完整值（前端可点击查看 title）。
func mask(secret string) string {
	if len(secret) <= 6 {
		return secret
	}
	keep := 3
	return secret[:keep] + strings.Repeat("*", 6) + secret[len(secret)-keep:]
}
