package generator

import "strings"

// 本文件实现 Generate 的隧道壳压缩步骤（调用点在 generator.go）：
// 隧道壳（ECDH / ECDH_XOR / MAGIC / MAGIC_XOR）在生成后统一压缩上线。
// 只动文本形态（删注释行、空行），不改逻辑，因此必须复用模板生成
// 阶段已经验证过的同一套压缩器，不能另写一套激进的逐行合并。

// shouldMinifyShell 判定这次生成是否走压缩：只有加密隧道壳需要
// （静态编码壳与 EVAL 壳保持原样，便于用户读源码、改路径后部署）。
func shouldMinifyShell(lang Lang, enc Encrypt) bool {
	switch enc {
	case EncECDH, EncECDHXOR, EncMagic, EncMagicXor:
	default:
		return false
	}
	switch lang {
	case LangPHP, LangJSP, LangJSPX, LangASP, LangASPX, LangASHX, LangASMX:
		return true
	default:
		return false
	}
}

// minifyShellCode 按语言压缩一份隧道壳源码：
//
//   - ASP：MAGIC/MAGIC_XOR 是 VBScript，用 minifyASPScript（处理 ' 注释
//     与语句折叠，与 templates.go 生成阶段对 MAGIC_XOR 做的处理一致）；
//     ECDH 的 ASP 壳是 JScript 桥，已在 ecdhASP 里用 minifyJScriptASP
//     压过，VBScript 压缩器会把 JS 的单引号字符串当注释截断，故原样返回。
//   - C#（ASPX/ASHX/ASMX）：compactShellSource 之外再删行首缩进
//     （逐字字符串内部保留，见 trimLeadingIndentCSharp）。
//   - 其余语言（PHP/JSP/JSPX）：compactShellSource 只删整行 //
//     注释与空行（与 MAGIC_XOR 模板生成阶段非 ASP 分支一致）。注意 JSPX
//     的 XML 元素、JSP 的模板文本不在 // 行内，不会受影响；删空行
//     只会减少壳外模板文本的输出噪声。
func minifyShellCode(lang Lang, code string) string {
	if lang == LangASP {
		if isJScriptASPShell(code) {
			return code
		}
		return minifyASPScript(code)
	}
	if lang == LangASPX || lang == LangASHX || lang == LangASMX {
		return compactCSharpShellSource(code)
	}
	if lang == LangPHP {
		return trimLeadingIndentPHP(compactShellSource(code))
	}
	if lang == LangJSP || lang == LangJSPX {
		return trimLeadingIndentJSP(compactShellSource(code))
	}
	return compactShellSource(code)
}

// minifyAgentSource 压缩 Agent 模板生成的源码（隧道壳走 minifyShellCode；
// Agent 不走统一管线，需在 GenerateAgent 末尾单独调用）。
// 只删注释、空行与代码行首缩进，不改字符串/字面量内容；ASP 模板内有
// PowerShell 字符串拼接，保持原样不压缩（模板侧仅注释改 ASCII）。
func minifyAgentSource(lang Lang, src string) string {
	switch lang {
	case LangPHP:
		return minifyShellCode(LangPHP, stripPHPComments(src))
	case LangJSP:
		return minifyShellCode(LangJSP, stripJavaCommentsJSP(src))
	case LangASPX, LangASHX, LangASMX:
		return minifyShellCode(lang, stripCSharpComments(src))
	default:
		return src
	}
}

// trimLeadingIndentPHP 删除 PHP 代码行的行首缩进。PHP 字符串字面量不能
// 跨行（heredoc 除外，这里用简单状态跳过），生成模板无 heredoc；仅处理
// PHP 标签内行，标签外 HTML 模板文本保持原样。
func trimLeadingIndentPHP(src string) string {
	lines := strings.Split(src, "\n")
	inPHP := false
	heredoc := ""
	for i, line := range lines {
		if heredoc != "" {
			if strings.TrimSpace(line) == heredoc || strings.TrimSpace(line) == heredoc+";" {
				heredoc = ""
			}
			continue
		}
		if !inPHP {
			if strings.Contains(line, "<?php") || strings.Contains(line, "<?=") || strings.Contains(line, "<?") {
				inPHP = true
			}
		}
		if inPHP {
			line = strings.TrimLeft(line, " \t")
			lines[i] = line
		}
		if idx := strings.Index(line, "<<<"); idx >= 0 {
			rest := strings.TrimSpace(line[idx+3:])
			if end := strings.IndexAny(rest, " \t\r\n;"); end >= 0 {
				rest = rest[:end]
			}
			rest = strings.Trim(rest, "'\"")
			if rest != "" {
				heredoc = rest
			}
		}
		if strings.Contains(line, "?>") {
			inPHP = false
		}
	}
	return strings.Join(lines, "\n")
}

// trimLeadingIndentJSP 删除 JSP 代码行首缩进：只处理 <%...%> 标签内、
// 以及 JSPX 的 <![CDATA[...]]> 代码块内（XML 模板文本保持原样）。
func trimLeadingIndentJSP(src string) string {
	lines := strings.Split(src, "\n")
	inCode, inCDATA := false, false
	for i, line := range lines {
		if inCode || inCDATA {
			line = strings.TrimLeft(line, " \t")
			lines[i] = line
		}
		rest := line
		for rest != "" {
			if inCDATA {
				idx := strings.Index(rest, "]]>")
				if idx < 0 {
					break
				}
				rest = rest[idx+3:]
				inCDATA = false
				continue
			}
			if inCode {
				idx := strings.Index(rest, "%>")
				if idx < 0 {
					break
				}
				rest = rest[idx+2:]
				inCode = false
				continue
			}
			codeIdx := strings.Index(rest, "<%")
			cdataIdx := strings.Index(rest, "<![CDATA[")
			if codeIdx < 0 && cdataIdx < 0 {
				break
			}
			if cdataIdx >= 0 && (codeIdx < 0 || cdataIdx < codeIdx) {
				rest = rest[cdataIdx+len("<![CDATA["):]
				inCDATA = true
				continue
			}
			rest = rest[codeIdx+2:]
			inCode = true
		}
	}
	return strings.Join(lines, "\n")
}

// stripPHPComments 删除 PHP 源码中的 //、#、/* */ 注释（字符串与 heredoc
// 内原样保留），块注释里的换行保留以维持行结构；后续 compact 去空行。
func stripPHPComments(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	inPHP := false
	var quote byte
	inBlock := false
	heredoc := ""
	lineComment := false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if !inPHP {
			if c == '<' && i+1 < len(src) && src[i+1] == '?' {
				// <?php / <?= / <? 都视为进入 PHP；短标签也兼容。
				inPHP = true
				b.WriteByte(c)
				b.WriteByte('?')
				i++
				continue
			}
			b.WriteByte(c)
			continue
		}
		if heredoc != "" {
			// heredoc 内容原样复制，直到单独一行的结束标识。
			// 简化处理：按行找结束标识。
			end := strings.IndexByte(src[i:], '\n')
			var seg string
			if end < 0 {
				seg = src[i:]
			} else {
				seg = src[i : i+end]
			}
			b.WriteString(seg)
			if end >= 0 {
				b.WriteByte('\n')
				i += end
			} else {
				i = len(src) - 1
			}
			if strings.TrimSpace(seg) == heredoc || strings.TrimSpace(seg) == heredoc+";" {
				heredoc = ""
			}
			continue
		}
		if inBlock {
			if c == '*' && i+1 < len(src) && src[i+1] == '/' {
				inBlock = false
				b.WriteString(" ")
				i++
				continue
			}
			if c == '\n' {
				b.WriteByte('\n')
			}
			continue
		}
		if lineComment {
			if c == '\n' {
				lineComment = false
				b.WriteByte('\n')
			}
			continue
		}
		if quote != 0 {
			b.WriteByte(c)
			if c == '\\' && i+1 < len(src) {
				b.WriteByte(src[i+1])
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			quote = c
			b.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(src) {
			if src[i+1] == '/' {
				lineComment = true
				i++
				continue
			}
			if src[i+1] == '*' {
				inBlock = true
				i++
				continue
			}
		}
		if c == '#' {
			lineComment = true
			continue
		}
		if c == '<' && i+2 < len(src) && src[i+1] == '<' && src[i+2] == '<' {
			// 解析 heredoc 标识符
			j := i + 3
			for j < len(src) && (src[j] == ' ' || src[j] == '\t') {
				j++
			}
			q := byte(0)
			if j < len(src) && (src[j] == '\'' || src[j] == '"') {
				q = src[j]
				j++
			}
			start := j
			for j < len(src) && ((src[j] >= 'a' && src[j] <= 'z') || (src[j] >= 'A' && src[j] <= 'Z') || (src[j] >= '0' && src[j] <= '9') || src[j] == '_') {
				j++
			}
			if j > start {
				heredoc = src[start:j]
				if q != 0 && j < len(src) && src[j] == q {
					j++
				}
				b.WriteString(src[i:j])
				i = j - 1
				continue
			}
		}
		if c == '?' && i+1 < len(src) && src[i+1] == '>' {
			inPHP = false
			b.WriteString("?>")
			i++
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// stripJavaCommentsJSP 删除 JSP 代码标签（<%! / <%= / <% / <%@）内的 Java
// // 与 /* */ 注释，保留字符串/字符字面量；<jsp:...> 标签内的指令原样保留。
// <%-- --%> JSP 注释整段删除。
func stripJavaCommentsJSP(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	inCode := false
	quote := byte(0)
	inBlock := false
	lineComment := false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if !inCode {
			if c == '<' && i+2 < len(src) && src[i+1] == '%' && src[i+2] == '-' {
				// JSP 注释：跳到 --%>
				if end := strings.Index(src[i:], "--%>"); end >= 0 {
					i += end + 3
					continue
				}
				break
			}
			if c == '<' && i+1 < len(src) && src[i+1] == '%' {
				if i+2 < len(src) && src[i+2] == '@' {
					// 指令标签无代码注释，原样复制到 %>
					end := strings.Index(src[i:], "%>")
					if end < 0 {
						b.WriteString(src[i:])
						i = len(src) - 1
						continue
					}
					b.WriteString(src[i : i+end+2])
					i += end + 1
					continue
				}
				inCode = true
				b.WriteString("<%")
				i++
				continue
			}
			b.WriteByte(c)
			continue
		}
		if inBlock {
			if c == '*' && i+1 < len(src) && src[i+1] == '/' {
				inBlock = false
				b.WriteString(" ")
				i++
				continue
			}
			if c == '\n' {
				b.WriteByte('\n')
			}
			continue
		}
		if lineComment {
			if c == '\n' {
				lineComment = false
				b.WriteByte('\n')
			}
			continue
		}
		if quote != 0 {
			b.WriteByte(c)
			if c == '\\' && i+1 < len(src) {
				b.WriteByte(src[i+1])
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '%' && i+1 < len(src) && src[i+1] == '>' {
			inCode = false
			b.WriteString("%>")
			i++
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			b.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(src) {
			if src[i+1] == '/' {
				lineComment = true
				i++
				continue
			}
			if src[i+1] == '*' {
				inBlock = true
				i++
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

// stripCSharpComments 删除 C# 源码中的 // 与 /* */ 注释，保留普通字符串、
// 逐字字符串 @"..."、字符字面量与插值字符串；块注释里的换行保留。
func stripCSharpComments(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	const (
		csNormal = iota
		csString
		csVerbatim
		csChar
		csLineComment
		csBlockComment
	)
	st := csNormal
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch st {
		case csNormal:
			if c == '/' && i+1 < len(src) && src[i+1] == '/' {
				st = csLineComment
				i++
				continue
			}
			if c == '/' && i+1 < len(src) && src[i+1] == '*' {
				st = csBlockComment
				b.WriteByte(' ')
				i++
				continue
			}
			if c == '@' && i+1 < len(src) && src[i+1] == '"' {
				b.WriteString("@\"")
				st = csVerbatim
				i++
				continue
			}
			if c == '@' && i+2 < len(src) && src[i+1] == '$' && src[i+2] == '"' {
				b.WriteString("@$\"")
				st = csVerbatim
				i += 2
				continue
			}
			if c == '$' && i+2 < len(src) && src[i+1] == '@' && src[i+2] == '"' {
				b.WriteString("$@\"")
				st = csVerbatim
				i += 2
				continue
			}
			if c == '"' {
				st = csString
				b.WriteByte(c)
				continue
			}
			if c == '\'' {
				st = csChar
				b.WriteByte(c)
				continue
			}
			b.WriteByte(c)
		case csString:
			b.WriteByte(c)
			if c == '\\' && i+1 < len(src) {
				b.WriteByte(src[i+1])
				i++
				continue
			}
			if c == '"' {
				st = csNormal
			}
		case csVerbatim:
			b.WriteByte(c)
			if c == '"' {
				if i+1 < len(src) && src[i+1] == '"' {
					b.WriteByte('"')
					i++
				} else {
					st = csNormal
				}
			}
		case csChar:
			b.WriteByte(c)
			if c == '\\' && i+1 < len(src) {
				b.WriteByte(src[i+1])
				i++
				continue
			}
			if c == '\'' {
				st = csNormal
			}
		case csLineComment:
			if c == '\n' {
				st = csNormal
				b.WriteByte('\n')
			}
		case csBlockComment:
			if c == '*' && i+1 < len(src) && src[i+1] == '/' {
				st = csNormal
				b.WriteString(" ")
				i++
				continue
			}
			if c == '\n' {
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

// compactCSharpShellSource 是 C# 壳专用压缩：compactShellSource（删空行/整行注释）
// 之外再删每行行首缩进。生成代码约 11~13% 是缩进字符；逐字字符串内部的行首空格
// 是字符串内容，必须保留——trimLeadingIndentCSharp 用跨行状态扫描跳过逐字字符串内部。
func compactCSharpShellSource(src string) string {
	return trimLeadingIndentCSharp(compactShellSource(src))
}

func trimLeadingIndentCSharp(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	lines := strings.Split(src, "\n")
	inVerbatim := false
	for i, line := range lines {
		if !inVerbatim {
			line = strings.TrimLeft(line, " \t")
		}
		b.WriteString(line)
		if i < len(lines)-1 {
			b.WriteByte('\n')
		}
		inVerbatim = scanCSharpVerbatimEnd(line, inVerbatim)
	}
	return b.String()
}

// scanCSharpVerbatimEnd 扫描一行后返回是否处于逐字字符串（@"..."）内部。
// 普通字符串/字符字面量不能跨行（C# 语法），行尾自动复位；块注释与逐字字符串跨行保留状态。
func scanCSharpVerbatimEnd(line string, inVerbatim bool) bool {
	const (
		stNormal = iota
		stLineComment
		stBlockComment
		stString
		stVerbatim
		stChar
	)
	st := stNormal
	if inVerbatim {
		st = stVerbatim
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch st {
		case stNormal:
			switch {
			case c == '/' && i+1 < len(line) && line[i+1] == '/':
				return false // 行注释吃掉行尾，不可能处于逐字字符串
			case c == '/' && i+1 < len(line) && line[i+1] == '*':
				st = stBlockComment
				i++
			case c == '@' && i+1 < len(line) && line[i+1] == '"':
				st = stVerbatim
				i++
			case c == '@' && i+2 < len(line) && line[i+1] == '$' && line[i+2] == '"':
				st = stVerbatim
				i += 2
			case c == '$' && i+2 < len(line) && line[i+1] == '@' && line[i+2] == '"':
				st = stVerbatim
				i += 2
			case c == '"':
				st = stString
			case c == '\'':
				st = stChar
			}
		case stBlockComment:
			if c == '*' && i+1 < len(line) && line[i+1] == '/' {
				st = stNormal
				i++
			}
		case stString:
			if c == '\\' {
				i++
			} else if c == '"' {
				st = stNormal
			}
		case stVerbatim:
			if c == '"' {
				if i+1 < len(line) && line[i+1] == '"' {
					i++ // "" 是转义引号
				} else {
					st = stNormal
				}
			}
		case stChar:
			if c == '\\' {
				i++
			} else if c == '\'' {
				st = stNormal
			}
		}
	}
	return st == stVerbatim
}

// isJScriptASPShell 只看文件头的 Language 指令判定 ASP 壳脚本语言：
// ECDH 壳头是 <%@ Language="JScript" %>，MAGIC 系是无指令的默认
// VBScript。只取开头一小段，避免正文注释/字符串里的 "JScript" 误判。
func isJScriptASPShell(code string) bool {
	head := code
	if len(head) > 1024 {
		head = head[:1024]
	}
	lower := strings.ToLower(head)
	return strings.Contains(lower, "language") && strings.Contains(lower, "jscript")
}
