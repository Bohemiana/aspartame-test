package terminal

import "strings"

// CleanOutput 清洗命令输出（原样搬 Java TerminalWindow.cleanOutput）：
//   - CRLF / CR 归一为 \n；
//   - 逐行 trim；连续完全重复的行去重；
//   - 空行占位保留（非末行），末尾连续空行压成一个换行。
func CleanOutput(output string) string {
	if output == "" {
		return output
	}
	output = strings.ReplaceAll(output, "\r\n", "\n")
	output = strings.ReplaceAll(output, "\r", "\n")

	lines := strings.Split(output, "\n")
	var b strings.Builder
	last := ""
	hasLast := false
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			if i < len(lines)-1 {
				b.WriteByte('\n')
			}
			hasLast = false
			continue
		}
		if hasLast && line == last {
			continue
		}
		last = line
		hasLast = true
		b.WriteString(line)
		b.WriteByte('\n')
	}

	res := b.String()
	for strings.HasSuffix(res, "\n\n") {
		res = res[:len(res)-1]
	}
	return res
}
