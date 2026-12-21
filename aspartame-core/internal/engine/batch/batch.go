// Package batch 把多条目标端命令拼成一条隧道命令执行（单包往返），
// 用 marker 行切分每段输出。Unix 用 `;` 连接，Windows 用 `&` 连接。
package batch

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

const markerPrefix = "__ASP_BATCH_"

// Run 执行 cmds 并返回与之一一对应的输出（已 TrimSpace）。
// 单条命令失败/无输出时对应项为空串；整体执行失败时全部为空串。
func Run(ctx context.Context, run func(context.Context, string) string, isWindows bool, cmds []string) []string {
	res := make([]string, len(cmds))
	if len(cmds) == 0 {
		return res
	}
	var b strings.Builder
	for i, c := range cmds {
		if i > 0 {
			if isWindows {
				b.WriteString(" & echo. & ")
			} else {
				b.WriteString("; echo; ")
			}
		}
		fmt.Fprintf(&b, "echo %s%d", markerPrefix, i)
		if isWindows {
			b.WriteString(" & (")
			b.WriteString(c)
			b.WriteString(")")
		} else {
			b.WriteString("; (")
			b.WriteString(c)
			b.WriteString(")")
		}
	}
	out := run(ctx, b.String())
	if strings.TrimSpace(out) == "" {
		return res
	}
	parts := parse(out, len(cmds))
	for i := range parts {
		res[i] = strings.TrimSpace(parts[i])
	}
	return res
}

// parse 按 marker 行把输出切到各段；marker 之前的内容忽略。
func parse(out string, n int) []string {
	res := make([]string, n)
	cur := -1
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if idx, ok := markerIndex(t); ok {
			if idx < n {
				cur = idx
			}
			continue
		}
		if cur >= 0 {
			res[cur] += line + "\n"
		}
	}
	return res
}

func markerIndex(line string) (int, bool) {
	if !strings.HasPrefix(line, markerPrefix) {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimPrefix(line, markerPrefix))
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}
