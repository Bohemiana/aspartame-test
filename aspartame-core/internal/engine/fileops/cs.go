package fileops

import (
	"strings"

	"aspartame/internal/engine/connection"
	"aspartame/internal/engine/csgen"
	"aspartame/internal/model"
)

// csDialectOf 选择 C# 方言（关键）：
//   - ECDH/MAGIC 隧道目标的 shell 模板按 `public static void run(HttpResponse r)`
//     做字符串改写（见 internal/engine/generator/templates/v2|magic/*.tmpl 的 s.Replace），必须用 DialectResponse；
//   - 直连（None/编码器）的编译执行型 a.aspx/a.ashx/a.asmx 反射调 Run(HttpContext)，用 DialectContext。
func csDialectOf(card *model.Card) csgen.Dialect {
	if card == nil {
		return csgen.DialectContext
	}
	if connection.IsTunnel(connection.Resolve(langOf(card), card.Encryptor)) {
		return csgen.DialectResponse
	}
	return csgen.DialectContext
}

// csWrapBody 组装带自定义 using 的 C# 源码（fileops 内联操作用；与 csgen 的头/尾同形，
// 唯一差别是 extraUsings 插在 public class R 之前）。
func csWrapBody(d csgen.Dialect, extraUsings, body string) string {
	var b strings.Builder
	b.WriteString("using System;\n")
	b.WriteString("using System.IO;\n")
	b.WriteString("using System.Text;\n")
	b.WriteString("using System.Web;\n")
	b.WriteString("using System.Collections.Generic;\n")
	if extraUsings != "" {
		b.WriteString(extraUsings)
		if !strings.HasSuffix(extraUsings, "\n") {
			b.WriteString("\n")
		}
	}
	b.WriteString("public class R {\n")
	if d == csgen.DialectResponse {
		b.WriteString("  public static void run(HttpResponse r) {\n")
	} else {
		b.WriteString("  public static void Run(HttpContext ctx) {\n")
	}
	if d == csgen.DialectContext {
		b.WriteString("    var r = ctx.Response;\n")
	}
	b.WriteString(body)
	b.WriteString("\n  }\n}")
	return b.String()
}
