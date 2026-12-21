package encryptor

import (
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
)

// 本文件是各协议的"算法真源"。每个函数都标注 Java 出处与字节级语义差异。
//
// 统一约定：非 ASCII 一律按 UTF-8 字节处理（Java 用 char，非 ASCII 会丢高位）；
// 纯 ASCII（PHP/JSP/C# 源码）时两者字节一致。

// ---- ASCII（PHP AsciiEncryptor / EncryptorService.encodeAscii）----

// asciiEncode 每个字节编码成 3 位十进制（与 PHP 模板 ascii_encode 的 str_pad($a,3,'0') 对称）。
func asciiEncode(data string) string {
	b := []byte(data)
	var sb strings.Builder
	sb.Grow(len(b) * 3)
	for _, c := range b {
		fmt.Fprintf(&sb, "%03d", c)
	}
	return sb.String()
}

// asciiDecode 只取数字、按 3 位一组转字节；长度不合法时原样返回（Java decodeAscii 语义：
// 长度 <3 或不是 3 的倍数 → 返回原文；数值 0 跳过）。
func asciiDecode(data string) (string, bool) {
	if data == "" {
		return data, false
	}
	var digits strings.Builder
	for _, r := range data {
		if r >= '0' && r <= '9' {
			digits.WriteRune(r)
		}
	}
	num := digits.String()
	if len(num) < 3 || len(num)%3 != 0 {
		return data, false
	}
	out := make([]byte, 0, len(num)/3)
	for i := 0; i < len(num); i += 3 {
		v := 0
		for _, r := range num[i : i+3] {
			v = v*10 + int(r-'0')
		}
		if v > 0 && v < 256 { // 与 Java `ascii > 0 && ascii < 256` 一致（NUL 会被丢弃）
			out = append(out, byte(v))
		}
	}
	return string(out), true
}

// asciiDecodePreserveZero 与 asciiDecode 相同，但保留 0 字节（.NET 二进制响应/容器）。
func asciiDecodePreserveZero(data string) (string, bool) {
	if data == "" {
		return data, false
	}
	var digits strings.Builder
	for _, r := range data {
		if r >= '0' && r <= '9' {
			digits.WriteRune(r)
		}
	}
	num := digits.String()
	if len(num) < 3 || len(num)%3 != 0 {
		return data, false
	}
	out := make([]byte, 0, len(num)/3)
	for i := 0; i < len(num); i += 3 {
		v := 0
		for _, r := range num[i : i+3] {
			v = v*10 + int(r-'0')
		}
		if v >= 0 && v < 256 {
			out = append(out, byte(v))
		}
	}
	return string(out), true
}

// ---- HEX ----

// hexEncode 每字节 2 位小写十六进制（Java encodeHex 用 %02x；(int) c 对 ASCII 等于字节）。
func hexEncode(data string) string {
	b := []byte(data)
	var sb strings.Builder
	sb.Grow(len(b) * 2)
	for _, c := range b {
		fmt.Fprintf(&sb, "%02x", c)
	}
	return sb.String()
}

// hexDecode 两位一组解析；遇到非法字符原样返回不含该位的语义（Java decodeHex 会抛异常，
// 这里宽容：非法 hex 直接返回原文，避免把服务端报错页面当数据解码）。
func hexDecode(data string) (string, bool) {
	if data == "" {
		return data, false
	}
	if len(data)%2 != 0 {
		return data, false
	}
	out := make([]byte, 0, len(data)/2)
	for i := 0; i < len(data); i += 2 {
		hi, ok1 := hexVal(data[i])
		lo, ok2 := hexVal(data[i+1])
		if !ok1 || !ok2 {
			return data, false
		}
		out = append(out, hi<<4|lo)
	}
	return string(out), true
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// ---- Base64 ----

func base64Encode(data string) string {
	return base64.StdEncoding.EncodeToString([]byte(data))
}

// base64Decode 宽容解码（Java decodeBase64 失败返回原文）。
func base64Decode(data string) (string, bool) {
	trimmed := strings.TrimSpace(data)
	if b, err := base64.StdEncoding.DecodeString(trimmed); err == nil {
		return string(b), true
	}
	// 兼容 MIME 换行（PHP base64_encode 每 76 字符一换行）
	if v, ok := base64MIMEDecode(data); ok {
		return v, true
	}
	return data, false
}

// base64MIMEDecode 跳过所有非 base64 字符（容忍 \n \r 空格），对等 Java Base64.getMimeDecoder。
func base64MIMEDecode(data string) (string, bool) {
	var sb strings.Builder
	for _, r := range data {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '+' || r == '/' || r == '=' {
			sb.WriteRune(r)
		}
	}
	cleaned := sb.String()
	// 去掉多余的 '='（MIME 解码器容忍）
	cleaned = strings.TrimRight(cleaned, "=")
	if m := len(cleaned) % 4; m != 0 {
		cleaned += strings.Repeat("=", 4-m)
	}
	b, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return data, false
	}
	return string(b), true
}

// ---- ROT13 ----

// rot13 只动 a-z / A-Z（自反；Java encodeRot13Direct / CsSourceEncoder.encodeRot13 同款）。
func rot13(data string) string {
	b := []byte(data)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = 'a' + (c-'a'+13)%26
		case c >= 'A' && c <= 'Z':
			b[i] = 'A' + (c-'A'+13)%26
		}
	}
	return string(b)
}

// ---- XOR ----

// xorBytes 逐字节 XOR（key 为空时用默认密码）。
// Java 的 XorEncryptor 用 char ^ char + ISO-8859-1 转换；对 ASCII 与字节 XOR 等价。
func xorBytes(data []byte, key string) []byte {
	if key == "" {
		key = "Aspartame"
	}
	kb := []byte(key)
	out := make([]byte, len(data))
	for i, c := range data {
		out[i] = c ^ kb[i%len(kb)]
	}
	return out
}

// xorBase64Encode = Base64(XOR(data))（PHP XOR 协议）。
func xorBase64Encode(data, key string) string {
	return base64.StdEncoding.EncodeToString(xorBytes([]byte(data), key))
}

// xorBase64Decode = XOR(Base64Decode(data))。
func xorBase64Decode(data, key string) (string, bool) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(data))
	if err != nil {
		return data, false
	}
	return string(xorBytes(raw, key)), true
}

// ---- Base58 ----

// phpBase58Chars 是 PHP Base58Encryptor 的**打乱字符集**（与标准字符集不同；漏一个字符就会让服务端解错）。
const phpBase58Chars = "3eiE7KmRzY1Q5soUfA9vNpXGjW2wcL8haTbJ6rHPSuCxZyV4dFBnkDtqMg"

// csBase58Chars 是 CsSourceEncoder / 服务端 C# decodeBodyFragment 用的标准字符集。
const csBase58Chars = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// PHP Base58 分块参数（避免大整数 O(N²)：64 字节一块，'*' 分隔，'0' 标记前导零）。
const (
	phpBase58Block = 64
	phpBase58Sep   = "*"
	phpBase58Zero  = '0'
)

// phpBase58Encode 分块编码（与 PHP 模板 $b58($s,1) 对称）。
func phpBase58Encode(data string) string {
	if data == "" {
		return ""
	}
	b := []byte(data)
	var blocks []string
	for i := 0; i < len(b); i += phpBase58Block {
		end := i + phpBase58Block
		if end > len(b) {
			end = len(b)
		}
		blocks = append(blocks, base58EncodeChunk(b[i:end], phpBase58Chars, phpBase58Zero))
	}
	return strings.Join(blocks, phpBase58Sep)
}

// phpBase58Decode 分块解码（与 PHP 模板 $b58($s,0) 对称）。
func phpBase58Decode(data string) (string, bool) {
	if data == "" {
		return "", true
	}
	var out []byte
	for _, seg := range strings.Split(data, phpBase58Sep) {
		chunk, ok := base58DecodeChunk(seg, phpBase58Chars, phpBase58Zero)
		if !ok {
			return data, false
		}
		out = append(out, chunk...)
	}
	return string(out), true
}

// base58EncodeChunk 单块编码：字节 → 大整数 → 58 进制；前导零字节用 zeroMark 前缀。
func base58EncodeChunk(chunk []byte, charset string, zeroMark byte) string {
	lead := 0
	for lead < len(chunk) && chunk[lead] == 0 {
		lead++
	}
	intVal := new(big.Int)
	for _, c := range chunk {
		intVal.Mul(intVal, big.NewInt(256))
		intVal.Add(intVal, big.NewInt(int64(c)))
	}
	base := big.NewInt(58)
	mod := new(big.Int)
	var encoded []byte
	for intVal.Sign() > 0 {
		intVal.DivMod(intVal, base, mod)
		encoded = append([]byte{charset[mod.Int64()]}, encoded...)
	}
	for i := 0; i < lead; i++ {
		encoded = append([]byte{zeroMark}, encoded...)
	}
	return string(encoded)
}

// base58DecodeChunk 单块解码（zeroMark 前缀还原前导零字节）。
func base58DecodeChunk(seg string, charset string, zeroMark byte) ([]byte, bool) {
	lead := 0
	for lead < len(seg) && seg[lead] == zeroMark {
		lead++
	}
	intVal := new(big.Int)
	base := big.NewInt(58)
	for i := lead; i < len(seg); i++ {
		pos := strings.IndexByte(charset, seg[i])
		if pos < 0 {
			continue // 与 Java decodeChunk 一致：字符集外的字符跳过
		}
		intVal.Mul(intVal, base)
		intVal.Add(intVal, big.NewInt(int64(pos)))
	}
	out := intVal.Bytes() // Go 的 Bytes() 已是"无符号幅值"，等价 Java toByteArray 去掉符号字节
	res := make([]byte, 0, lead+len(out))
	for i := 0; i < lead; i++ {
		res = append(res, 0)
	}
	res = append(res, out...)
	return res, true
}

// csBase58Encode 标准字符集、单块（CsSourceEncoder.encodeBase58 / 服务端 decodeBodyFragment 对称）。
func csBase58Encode(data string) string {
	return base58EncodeChunk([]byte(data), csBase58Chars, '1')
}

// csBase58Decode 标准字符集解码。
func csBase58Decode(data string) (string, bool) {
	b, ok := base58DecodeChunk(data, csBase58Chars, '1')
	if !ok {
		return data, false
	}
	return string(b), true
}

// ---- 通用工具 ----

// trimAll 去掉首尾空白（响应处理里反复用到）。
func trimAll(s string) string { return strings.TrimSpace(s) }
