package dbscript

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"aspartame/internal/engine/jpsexec"
	"aspartame/internal/model"
)

// payloadFor 按卡片语言生成一段“连接数据库 + 执行 SQL + 输出 JSON”的脚本。
func payloadFor(card *model.Card, req Request) (string, error) {
	if card == nil {
		return "", fmt.Errorf("卡片为空")
	}
	lang := strings.ToUpper(strings.TrimSpace(card.Type))
	switch lang {
	case "PHP":
		return phpPayload(req), nil
	case "JSP":
		if jpsexec.IsMode(card.Encryptor) {
			return jpsexec.Call(jpsexec.OpDb, req.Type, req.Host, itoa(req.Port), req.Database,
				req.Username, req.Password, boolInt(req.Sid), req.Action, req.SQL, itoa(req.MaxRows)), nil
		}
		return jspPayload(req), nil
	case "ASP":
		return aspPayload(req), nil
	case "ASPX", "ASHX", "ASMX":
		if jpsexec.IsDotNetMode(card.Encryptor) {
			return jpsexec.CallDotNet(jpsexec.OpDb, req.Type, req.Host, itoa(req.Port), req.Database,
				req.Username, req.Password, boolInt(req.Sid), req.Action, req.SQL, itoa(req.MaxRows)), nil
		}
		return csPayload(card, req), nil
	default:
		return "", fmt.Errorf("当前卡片语言不支持数据库脚本执行: %s", lang)
	}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func itoa(n int) string { return strconv.Itoa(n) }

func boolInt(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func boolWord(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// fill 做简单的 {{TOKEN}} 替换（避免模板里出现 % 时被 fmt 误解析）。
func fill(tpl string, kv ...string) string {
	return strings.NewReplacer(kv...).Replace(tpl)
}

// vbExpr 把任意字符串变成纯 ASCII 的 VBScript 字符串表达式。
// 非 ASCII 字符用 ChrW(&HXXXX) 拼接，避免 IIS 按系统 ANSI 代码页读取 .asp
// 时把中文/emoji 拆坏；每段保持在 VBScript 行宽限制内。
func vbExpr(s string) string {
	var lines []string
	var line strings.Builder
	line.WriteString(`"`)
	flush := func() {
		line.WriteString(`"`)
		lines = append(lines, line.String())
		line.Reset()
		line.WriteString(`"`)
	}
	appendLit := func(part string) {
		if line.Len()+len(part) > 480 {
			flush()
		}
		line.WriteString(part)
	}
	for _, r := range s {
		switch {
		case r == '"':
			appendLit(`""`)
		case r == '\r':
			appendLit(`" & Chr(13) & "`)
		case r == '\n':
			appendLit(`" & Chr(10) & "`)
		case r == '\t':
			appendLit(`" & Chr(9) & "`)
		case r >= 32 && r < 127:
			appendLit(string(r))
		case r <= 0xFFFF:
			appendLit(fmt.Sprintf(`" & ChrW(&H%04X) & "`, r))
		default:
			r -= 0x10000
			hi := 0xD800 + (r >> 10)
			lo := 0xDC00 + (r & 0x3FF)
			appendLit(fmt.Sprintf(`" & ChrW(&H%04X) & ChrW(&H%04X) & "`, hi, lo))
		}
	}
	flush()
	if len(lines) == 1 {
		return lines[0]
	}
	return strings.Join(lines, " & _\n")
}
