package collect

import (
	"context"
	"encoding/base64"
	"strings"
	"unicode/utf16"

	"aspartame/internal/engine/domain"
)

// encodePowerShell 把脚本转成 -EncodedCommand 参数（UTF-16LE base64）。
// 用编码方式下发可以完全绕开 cmd/sh 的引号问题。
func encodePowerShell(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		b[i*2] = byte(v)
		b[i*2+1] = byte(v >> 8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func powershellCmd(script string) string {
	return "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + encodePowerShell(script)
}

// KerberosEnum 枚举域内 Kerberos 攻击面：域 DN、SPN 账号（Kerberoasting 目标）、
// 不需要预认证的账号（AS-REP Roasting 目标）。
//
// 直接导出 hash 需要 Rubeus（约 2MB，走常用工具上传）或 impacket（本机执行），
// 这里先给出目标清单，hash 导出在文档中标注为待实现。
func KerberosEnum(ctx context.Context, run Runner) (KRBResult, []string) {
	res := KRBResult{Note: "hash 导出待接入 Rubeus/impacket（见 docs/collect-features.md）"}
	if run == nil {
		return res, []string{"执行通道不可用"}
	}
	out := clean(run(ctx, domain.KerberosEnumCommand()))
	var warns []string
	seenSPN := map[string]bool{}
	seenAS := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "DOMAIN|"):
			res.Domain = strings.TrimSpace(strings.TrimPrefix(line, "DOMAIN|"))
		case strings.HasPrefix(line, "SPN|"):
			v := strings.TrimSpace(strings.TrimPrefix(line, "SPN|"))
			if v != "" && !seenSPN[v] {
				seenSPN[v] = true
				res.SPNUsers = append(res.SPNUsers, v)
			}
		case strings.HasPrefix(line, "ASREP|"):
			v := strings.TrimSpace(strings.TrimPrefix(line, "ASREP|"))
			if v != "" && !seenAS[v] {
				seenAS[v] = true
				res.ASREPUsers = append(res.ASREPUsers, v)
			}
		}
	}
	if len(res.SPNUsers) == 0 && len(res.ASREPUsers) == 0 {
		warns = append(warns, "未枚举到域信息：目标可能不在域内，或 PowerShell/ADSI 被限制")
	}
	return res, warns
}
