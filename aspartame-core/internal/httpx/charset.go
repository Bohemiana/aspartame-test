package httpx

import (
	"bytes"
	"encoding/binary"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/unicode"
)

// 本文件是"编码"的唯一出口（§8.1：不要在业务层散落 simplifiedchinese 引用）。
//
// 与 Java HttpUtil.decodeBytes 对齐的优先级：
//   1. 指定了 charset → 直接用它（Java 的 new String(raw, charset)，坏字节变 U+FFFD，不报错）
//   2. BOM（UTF-8/UTF-16）→ 按 BOM 解
//   3. Content-Type 里的 charset
//   4. 严格 UTF-8 校验通过 → UTF-8
//   5. GBK（中文 Windows 最常见）
//   6. UTF-8（允许替换字符）
//   7. Latin-1（永不失败）

// EncodeString 按 charset 把字符串编码成字节（未知 charset → UTF-8）。
func EncodeString(s, charset string) ([]byte, error) {
	enc := lookupEncoding(charset)
	if enc == nil {
		return []byte(s), nil
	}
	out, err := enc.NewEncoder().Bytes([]byte(s))
	if err != nil {
		return nil, err
	}
	return out, nil
}

// DecodeBytes 按 charset 解码字节（charset 为空 → 自动探测）。
func DecodeBytes(raw []byte, preferredCharset, contentType string) string {
	if len(raw) == 0 {
		return ""
	}

	// 1. 指定了 charset：一般直接用它（Java 的 new String(raw, charset)，坏字节 → U+FFFD）。
	// 例外：卡片默认声明 UTF-8/ASCII，但中文 Windows 的命令输出是 GBK（netstat / net user /
	// nltest 等）。此时如果按 UTF-8 硬解会把字节替换成 U+FFFD，后续无法恢复，
	// 所以先判断 UTF-8 是否合法；不合法就继续走下面的 BOM / Content-Type / GBK 探测。
	if cs := strings.TrimSpace(preferredCharset); cs != "" {
		name := normalizeCharsetName(cs)
		if name == "utf8" || name == "ascii" {
			if utf8.Valid(raw) {
				return string(raw)
			}
			// fall through：按实际编码探测（通常是 GBK）
		} else if dec := lookupDecoder(cs); dec != nil {
			if s, err := dec.Bytes(raw); err == nil {
				return string(s)
			}
		}
	}

	// 2. BOM
	if len(raw) >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
		return string(raw[3:])
	}
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		return decodeUTF16(raw[2:], binary.LittleEndian)
	}
	if len(raw) >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
		return decodeUTF16(raw[2:], binary.BigEndian)
	}

	// 3. Content-Type 里的 charset
	if cs := charsetFromContentType(contentType); cs != "" {
		if dec := lookupDecoder(cs); dec != nil {
			if s, err := dec.Bytes(raw); err == nil {
				return string(s)
			}
		}
	}

	// 4. 严格 UTF-8
	if utf8.Valid(raw) {
		return string(raw)
	}

	// 5. GBK / GB18030（中文 Windows 默认 codepage）
	for _, name := range []string{"GBK", "GB18030", "GB2312"} {
		if dec := lookupDecoder(name); dec != nil {
			if s, err := dec.Bytes(raw); err == nil && !containsMojibake(string(s)) {
				return string(s)
			}
		}
	}

	// 6. UTF-8（含替换字符）
	if s := strings.ToValidUTF8(string(raw), "\uFFFD"); s != "" && utf8.ValidString(s) {
		return s
	}

	// 7. Latin-1（永不失败）
	return string(raw)
}

// charsetFromContentType 从 "text/html; charset=GBK" 里取 charset。
func charsetFromContentType(ct string) string {
	if ct == "" {
		return ""
	}
	lower := strings.ToLower(ct)
	i := strings.Index(lower, "charset=")
	if i < 0 {
		return ""
	}
	rest := ct[i+len("charset="):]
	if j := strings.IndexAny(rest, ";, "); j >= 0 {
		rest = rest[:j]
	}
	return strings.Trim(rest, "\"")
}

// lookupEncoding 把 charset 名映射到 x/text 编码器（只覆盖实际会用到的）。
func lookupEncoding(name string) encoding.Encoding {
	switch normalizeCharsetName(name) {
	case "gbk", "gb2312":
		return simplifiedchinese.GBK
	case "gb18030":
		return simplifiedchinese.GB18030
	case "utf16le":
		return unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM)
	case "utf16be":
		return unicode.UTF16(unicode.BigEndian, unicode.IgnoreBOM)
	default:
		return nil // UTF-8 / latin1 / 未知 → 调用方按字节直通
	}
}

// lookupDecoder 返回"字节 → Go 字符串"的解码器；nil 表示按 UTF-8 处理。
func lookupDecoder(name string) interface{ Bytes([]byte) ([]byte, error) } {
	switch normalizeCharsetName(name) {
	case "", "utf8", "utf-8", "ascii", "usascii":
		return utf8Passthrough{}
	case "latin1", "iso88591", "iso-8859-1", "windows1252":
		return latin1Passthrough{}
	default:
		if enc := lookupEncoding(name); enc != nil {
			return enc.NewDecoder()
		}
		return utf8Passthrough{} // 未知 charset：不猜，按 UTF-8（与 Java 行为接近）
	}
}

// utf8Passthrough / latin1Passthrough 用同一套接口，避免调用点分叉。
type utf8Passthrough struct{}

func (utf8Passthrough) Bytes(b []byte) ([]byte, error) {
	return []byte(strings.ToValidUTF8(string(b), "\uFFFD")), nil
}

type latin1Passthrough struct{}

func (latin1Passthrough) Bytes(b []byte) ([]byte, error) {
	// Latin-1 是字节到码点的直接映射：把每个字节转成对应 rune
	var sb strings.Builder
	sb.Grow(len(b))
	for _, c := range b {
		sb.WriteRune(rune(c))
	}
	return []byte(sb.String()), nil
}

func normalizeCharsetName(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = strings.ReplaceAll(s, "_", "-")
	s = strings.ReplaceAll(s, "-", "")
	switch s {
	case "utf8":
		return "utf8"
	case "gbk":
		return "gbk"
	case "gb2312", "euc-cn", "euccn":
		return "gb2312"
	case "gb18030":
		return "gb18030"
	case "big5", "cp950":
		return "big5"
	case "utf16le", "unicode":
		return "utf16le"
	case "utf16be":
		return "utf16be"
	case "latin1", "iso88591", "cp1252", "windows1252":
		return "latin1"
	case "ascii", "usascii":
		return "ascii"
	default:
		return s
	}
}

// containsMojibake 判断解码结果是否像"解错了"（Java 的 containsMojibake 简化版）：
// 出现 U+FFFD 或大量拉丁扩展区（GBK 误解 UTF-8 时的典型症状）就算可疑。
func containsMojibake(s string) bool {
	if strings.ContainsRune(s, '\uFFFD') {
		return true
	}
	var latinExt, total int
	for _, r := range s {
		total++
		if r >= 0x00C0 && r <= 0x024F {
			latinExt++
		}
	}
	return total > 0 && latinExt*5 > total // 超过 20% 是拉丁扩展字符 → 可疑
}

// decodeUTF16 手工解 UTF-16（BOM 已剥离）。
func decodeUTF16(b []byte, order binary.ByteOrder) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	u16 := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u16 = append(u16, order.Uint16(b[i:i+2]))
	}
	return string(utf16.Decode(u16))
}

// TruncateHex 返回前 n 字节的十六进制预览（调试日志用）。
func TruncateHex(b []byte, n int) string {
	if n <= 0 || len(b) == 0 {
		return ""
	}
	if len(b) > n {
		b = b[:n]
	}
	const hexdigits = "0123456789abcdef"
	var sb bytes.Buffer
	for i, c := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteByte(hexdigits[c>>4])
		sb.WriteByte(hexdigits[c&0x0f])
	}
	if len(b) == n {
		sb.WriteString(" …")
	}
	return sb.String()
}
