package encryptor

import (
	"net/url"
	"strings"
)

// 本文件对等 Java service/generator/CsSourceEncoder.java：
// ASPX/ASHX/ASMX 是"编译执行型" shell —— 客户端把 C# 源码按算法编码，
// 服务端 a.aspx/a.ashx/a.asmx 用 decodeBodyFragment(enc) 解码后编译执行。
//
// 与 PHP 版编码器的区别（别混用）：
//   - XOR key 固定 "Aspartame"、先 XOR 再 Base64（PHP 版 ops 相同但带密码）；
//   - Base58 用**标准字符集**、无分块（PHP 版是打乱字符集 + 分块）；
//   - ASCII 按下标 **字节** 编码（PHP 版按 Java char，非 ASCII 会出错）。

// EncodeCSSource 按编码名编码 C# 源码（未识别 → 原样返回，与 Java CsSourceEncoder.encode 一致）。
func EncodeCSSource(csSource, encoding string) string {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "none", "none_eval", "eval":
		return csSource
	case "base64":
		return base64Encode(csSource)
	case "rot13":
		return rot13(csSource)
	case "xor":
		return xorBase64Encode(csSource, "Aspartame")
	case "base58":
		return csBase58Encode(csSource)
	case "ascii":
		return asciiEncode(csSource)
	default:
		return csSource
	}
}

// DecodeCSSource 是 EncodeCSSource 的逆（供自测/服务端模拟用；真实解码在目标端 C# 里）。
func DecodeCSSource(body, encoding string) string {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "none", "none_eval", "eval":
		return body
	case "base64":
		s, _ := base64Decode(body)
		return s
	case "rot13":
		return rot13(body)
	case "xor":
		s, _ := xorBase64Decode(body, "Aspartame")
		return s
	case "base58":
		s, _ := csBase58Decode(body)
		return s
	case "ascii":
		s, _ := asciiDecode(body)
		return s
	default:
		return body
	}
}

// ---- other 语言示例协议的小工具 ----

// urlEncode 对等 Java URLEncoder.encode(data,"UTF-8")（空格变 '+'，其余 %XX）。
func urlEncode(data string) string {
	return url.QueryEscape(data)
}

// urlDecode 对等 Java URLDecoder.decode。
func urlDecode(data string) string {
	if s, err := url.QueryUnescape(data); err == nil {
		return s
	}
	return data
}

// caesar 字母位移（shift 可为负；Java 的 %26 对负数行为与这里一致）。
func caesar(data string, shift int) string {
	b := []byte(data)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = 'a' + byte((int(c-'a')+shift+26*100)%26)
		case c >= 'A' && c <= 'Z':
			b[i] = 'A' + byte((int(c-'A')+shift+26*100)%26)
		}
	}
	return string(b)
}

func reverse(data string) string {
	r := []rune(data)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

func swapCase(data string) string {
	out := make([]rune, 0, len(data))
	for _, r := range data {
		switch {
		case r >= 'a' && r <= 'z':
			out = append(out, r-32)
		case r >= 'A' && r <= 'Z':
			out = append(out, r+32)
		default:
			out = append(out, r)
		}
	}
	return string(out)
}
