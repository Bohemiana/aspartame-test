package shell

import (
	"encoding/base64"
	"strings"

	"aspartame/internal/httpx"
	"aspartame/internal/model"
)

// 本文件对等 Java ShellDispatcher 的 decode()/detectEncoding()/parseOpStatus() 三个工具。

// DecodeMode 是响应的解码方式（对等 Java ShellDecodeMode）。
type DecodeMode int

const (
	// RawText：body 按卡片 charset 解码后直接用。
	RawText DecodeMode = iota
	// Base64：body 是 base64（可为 MIME 换行），解出原始字节。
	Base64
	// OpResult：body 是 OK/EXISTS/FAIL:/ERR: 之类的操作结果，不解码。
	OpResult
)

// Decoded 是 Decode 的结果（文本或字节，二选一）。
type Decoded struct {
	Text  string
	Bytes []byte
}

// Decode 按 mode 解码响应（对等 Java ShellDispatcher.decode）。
func Decode(resp *Response, mode DecodeMode, card *model.Card) (Decoded, error) {
	if resp == nil {
		return Decoded{}, errOf(nil)
	}
	body := resp.RawBody
	switch mode {
	case Base64:
		// 与 Java 一致：只用 trim（不要 lastIndexOf('\n') 截断），MIME 解码容忍换行。
		// 有的 webshell 会先输出整页 HTML / 末尾 show_source，base64 前后会被污染，
		// 先按纯 base64 解，失败再剥离装饰后重试。
		candidates := []string{strings.TrimSpace(body)}
		if stripped := StripBanner(body); stripped != "" && stripped != candidates[0] {
			candidates = append([]string{stripped}, candidates...)
		}
		var firstErr error
		for _, clean := range candidates {
			raw, err := base64MIMEDecode(clean)
			if err == nil {
				return Decoded{Bytes: raw, Text: string(raw)}, nil
			}
			if firstErr == nil {
				firstErr = err
			}
		}
		return Decoded{}, firstErr

	case OpResult:
		return Decoded{Text: strings.TrimSpace(body)}, nil

	default: // RawText
		cs := "UTF-8"
		if card != nil && strings.TrimSpace(card.Charset) != "" {
			cs = card.Charset
		}
		// body 已经在 httpx 层按 charset 解过；这里保证字节级语义一致（GBK 卡片再确认一次）
		return Decoded{Text: httpx.DecodeBytes([]byte(body), cs, "")}, nil
	}
}

// DetectEncoding 探测字节串编码（BOM > ASCII > UTF-8 比例 > GBK），对等 Java detectEncoding。
func DetectEncoding(data []byte) string {
	if len(data) == 0 {
		return "UTF-8"
	}
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		return "UTF-8"
	}
	if len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE {
		return "UTF-16LE"
	}
	if len(data) >= 2 && data[0] == 0xFE && data[1] == 0xFF {
		return "UTF-16BE"
	}

	nonASCII := 0
	for _, b := range data {
		if b&0x80 != 0 {
			nonASCII++
		}
	}
	if nonASCII < 4 {
		return "ASCII"
	}

	valid, invalid := 0, 0
	for i := 0; i < len(data); {
		b := data[i]
		switch {
		case b < 0x80:
			i++
		case b&0xE0 == 0xC0:
			if i+1 >= len(data) || data[i+1]&0xC0 != 0x80 {
				invalid++
				i++
			} else {
				valid++
				i += 2
			}
		case b&0xF0 == 0xE0:
			if i+2 >= len(data) || data[i+1]&0xC0 != 0x80 || data[i+2]&0xC0 != 0x80 {
				invalid++
				i++
			} else {
				cp := int(b&0x0F)<<12 | int(data[i+1]&0x3F)<<6 | int(data[i+2]&0x3F)
				if cp >= 0x0800 && cp <= 0xFFFF && (cp < 0xD800 || cp > 0xDFFF) {
					valid++
				} else {
					invalid++
				}
				i += 3
			}
		case b&0xF8 == 0xF0:
			if i+3 >= len(data) || data[i+1]&0xC0 != 0x80 || data[i+2]&0xC0 != 0x80 || data[i+3]&0xC0 != 0x80 {
				invalid++
				i++
			} else {
				valid++
				i += 4
			}
		default:
			invalid++
			i++
		}
	}
	total := valid + invalid
	if total > 0 && float64(valid)/float64(total) > 0.8 {
		return "UTF-8"
	}
	if invalid > 0 {
		return "GBK"
	}
	return "UTF-8"
}

// StripBanner 剥离 webshell 自动输出的整页 HTML 与 show_source 源码高亮，
// 只保留中间的命令输出。仅用于输出格式已知的场景（base64 / 数字 / 状态标记）；
// 不要用它处理任意文件内容——内容本身可能合法包含 '<'。
func StripBanner(body string) string {
	s := body
	if i := strings.LastIndex(strings.ToLower(s), "</html>"); i >= 0 {
		s = s[i+len("</html>"):]
	}
	if i := strings.IndexByte(s, '<'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// OpKind 是文件操作结果的状态（对等 Java OpKind）。
type OpKind int

const (
	OpOK OpKind = iota
	OpExists
	OpFail
	OpEmpty
)

// OpStatus 是解析后的操作结果。
type OpStatus struct {
	Kind   OpKind
	Detail string
}

func (s OpStatus) OK() bool     { return s.Kind == OpOK }
func (s OpStatus) Exists() bool { return s.Kind == OpExists }
func (s OpStatus) Fail() bool   { return s.Kind == OpFail }

// ParseOpStatus 把 body 归一成 OK/EXISTS/FAIL/EMPTY（前缀匹配，避免路径里含 "OK" 误判）。
func ParseOpStatus(body string) OpStatus {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return OpStatus{Kind: OpEmpty}
	}
	if st, ok := prefixOpStatus(trimmed); ok {
		return st
	}
	// 不少 webshell 会先输出整页 HTML（如 CTFHub 的 index.php）再 eval，真正的
	// OK/FAIL 落在页面之后；按行再找一次，否则上传/写入会被误判为失败。
	if st, ok := embeddedOpStatus(body); ok {
		return st
	}
	if strings.Contains(trimmed, "Fatal error") || strings.Contains(trimmed, "Parse error") {
		return OpStatus{Kind: OpFail, Detail: trimmed}
	}
	return OpStatus{Kind: OpFail, Detail: trimmed}
}

// prefixOpStatus 只认行首的状态标记（原语义）。
func prefixOpStatus(s string) (OpStatus, bool) {
	if strings.HasPrefix(s, "EXISTS") {
		return OpStatus{Kind: OpExists, Detail: s}, true
	}
	if strings.HasPrefix(s, "OK") {
		return OpStatus{Kind: OpOK, Detail: s}, true
	}
	if strings.HasPrefix(s, "FAIL:") {
		return OpStatus{Kind: OpFail, Detail: strings.TrimSpace(strings.TrimPrefix(s, "FAIL:"))}, true
	}
	if strings.HasPrefix(s, "ERR:") {
		return OpStatus{Kind: OpFail, Detail: strings.TrimSpace(strings.TrimPrefix(s, "ERR:"))}, true
	}
	for _, p := range []string{"ERR_NO_FILE:", "ERR_NO_DIR:", "ERR_NO_EXIST:"} {
		if strings.HasPrefix(s, p) {
			return OpStatus{Kind: OpFail, Detail: s}, true
		}
	}
	return OpStatus{}, false
}

// embeddedOpStatus 在 HTML 输出之后按行查找状态标记；行首必须是标记本身。
func embeddedOpStatus(body string) (OpStatus, bool) {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		st, ok := prefixOpStatus(line)
		if !ok {
			continue
		}
		// show_source 等会把源码接在状态后面，截掉 "<" 起的 HTML。
		if i := strings.IndexByte(st.Detail, '<'); i >= 0 {
			st.Detail = strings.TrimSpace(st.Detail[:i])
		}
		return st, true
	}
	return OpStatus{}, false
}

// base64MIMEDecode 解码 base64（跳过换行/空白），与 Java Base64.getMimeDecoder 对齐。
func base64MIMEDecode(s string) ([]byte, error) {
	var sb strings.Builder
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '+', r == '/', r == '=':
			sb.WriteRune(r)
		}
	}
	clean := sb.String()
	clean = strings.TrimRight(clean, "=")
	if m := len(clean) % 4; m != 0 {
		clean += strings.Repeat("=", 4-m)
	}
	return base64.StdEncoding.DecodeString(clean)
}
