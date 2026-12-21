package generator

import (
	"encoding/xml"
	"fmt"
	"regexp"
	"strings"
)

// jspToJSPX 把生成器使用的经典 JSP 模板转换成 JSP 文档（.jspx）的 XML 语法。
//
// 只覆盖模板实际用到的子集：page 指令、声明块、脚本块、JSP 注释。
// 标签外正文、JSP 表达式、非 page 指令、代码里的 "]]>" 都直接报错，
// 避免悄悄生成一个行为不同的壳。
func jspToJSPX(src string) (string, error) {
	var attrs jspxPageAttrs
	var decls, scripts []string

	rest := src
	for {
		i := strings.Index(rest, "<%")
		if i < 0 {
			if text := strings.TrimSpace(rest); text != "" {
				return "", fmt.Errorf("jspx: 标签外出现文本 %q", text)
			}
			break
		}
		if text := strings.TrimSpace(rest[:i]); text != "" {
			return "", fmt.Errorf("jspx: 标签外出现文本 %q", text)
		}
		body := rest[i+2:]
		switch {
		case strings.HasPrefix(body, "--"):
			end := strings.Index(body, "--%>")
			if end < 0 {
				return "", fmt.Errorf("jspx: JSP 注释未闭合")
			}
			rest = body[end+len("--%>"):]
		case strings.HasPrefix(body, "@"):
			end := strings.Index(body, "%>")
			if end < 0 {
				return "", fmt.Errorf("jspx: page 指令未闭合")
			}
			directive := strings.TrimSpace(body[1:end])
			if !strings.HasPrefix(directive, "page") {
				return "", fmt.Errorf("jspx: 不支持的 JSP 指令 %q", directive)
			}
			if err := attrs.parse(strings.TrimSpace(directive[len("page"):])); err != nil {
				return "", err
			}
			rest = body[end+2:]
		case strings.HasPrefix(body, "!"):
			end := strings.Index(body, "%>")
			if end < 0 {
				return "", fmt.Errorf("jspx: 声明块未闭合")
			}
			decls = append(decls, body[1:end])
			rest = body[end+2:]
		case strings.HasPrefix(body, "="):
			return "", fmt.Errorf("jspx: 不支持 JSP 表达式")
		default:
			end := strings.Index(body, "%>")
			if end < 0 {
				return "", fmt.Errorf("jspx: 脚本块未闭合")
			}
			scripts = append(scripts, body[:end])
			rest = body[end+2:]
		}
	}

	if attrs.contentType == "" {
		attrs.contentType = "text/html;charset=UTF-8"
	}
	if attrs.pageEncoding == "" {
		attrs.pageEncoding = "UTF-8"
	}
	imports := dedupeStrings(attrs.imports)

	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
	b.WriteByte('\n')
	b.WriteString(`<jsp:root xmlns:jsp="http://java.sun.com/JSP/Page" version="2.0">`)
	b.WriteString(`<jsp:directive.page contentType="`)
	writeJSPXAttr(&b, attrs.contentType)
	b.WriteString(`" pageEncoding="`)
	writeJSPXAttr(&b, attrs.pageEncoding)
	b.WriteString(`"`)
	if attrs.language != "" {
		b.WriteString(` language="`)
		writeJSPXAttr(&b, attrs.language)
		b.WriteString(`"`)
	}
	if len(imports) > 0 {
		b.WriteString(` import="`)
		writeJSPXAttr(&b, strings.Join(imports, ","))
		b.WriteString(`"`)
	}
	b.WriteString(`/>`)

	for _, decl := range decls {
		if strings.Contains(decl, "]]>") {
			return "", fmt.Errorf("jspx: 声明块包含 CDATA 结束标记 ]]>")
		}
		writeJSPXCDATA(&b, "declaration", decl)
	}
	for _, script := range scripts {
		if strings.Contains(script, "]]>") {
			return "", fmt.Errorf("jspx: 脚本块包含 CDATA 结束标记 ]]>")
		}
		writeJSPXCDATA(&b, "scriptlet", script)
	}
	b.WriteString(`</jsp:root>`)
	b.WriteByte('\n')
	return b.String(), nil
}

type jspxPageAttrs struct {
	contentType  string
	language     string
	pageEncoding string
	imports      []string
}

var jspxPageAttrRE = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*("([^"]*)"|'([^']*)')`)

func (a *jspxPageAttrs) parse(s string) error {
	for _, m := range jspxPageAttrRE.FindAllStringSubmatch(s, -1) {
		name, value := m[1], m[3]
		if value == "" {
			value = m[4]
		}
		switch strings.ToLower(name) {
		case "contenttype":
			a.contentType = value
		case "language":
			a.language = value
		case "pageencoding":
			a.pageEncoding = value
		case "import":
			for _, imp := range strings.Split(value, ",") {
				if imp = strings.TrimSpace(imp); imp != "" {
					a.imports = append(a.imports, imp)
				}
			}
		default:
			return fmt.Errorf("jspx: 不支持的 page 属性 %q", name)
		}
	}
	return nil
}

func writeJSPXAttr(b *strings.Builder, s string) {
	_ = xml.EscapeText(b, []byte(s))
}

func writeJSPXCDATA(b *strings.Builder, tag, code string) {
	b.WriteString("<jsp:")
	b.WriteString(tag)
	b.WriteString("><![CDATA[")
	b.WriteString(code)
	b.WriteString("]]></jsp:")
	b.WriteString(tag)
	b.WriteString(">")
}

func dedupeStrings(in []string) []string {
	if len(in) < 2 {
		return in
	}
	seen := make(map[string]bool, len(in))
	out := in[:0]
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
