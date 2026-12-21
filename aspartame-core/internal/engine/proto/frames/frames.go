// Package frames 实现 ECDH v2 服务端回包的帧解封装（MAGIC v3 没有明文帧头，不使用本包）。
//
// 服务端模板的三种历史回包形态都要能解析（Java EcdhHttpClient.unwrapFrame 同款）：
//  1. 新模板：单个 base64 帧（可能有尾部换行/空白）；
//  2. 老模板：同一帧输出两份 + 尾部非 base64 填充（对抗代理/SAPI 截断改写）；
//  3. 更老 v2.0：手工 chunked（hex 长度行 + 数据行 + "0" 终止行）。
//
// 算法：先试 chunked 还原；再按 base64 字符游程扫描，找以期望 magic 的 base64 前缀
// 开头的游程，每个游程先试完整解码、再试截掉末尾 1~2 个字符（老哨兵 "2" 是合法
// base64 字符，会粘在帧尾），能解出预期 magic 且长度达标的第一个候选即命中。
package frames

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Unwrap 从服务端响应里提取一帧（magic 是期望的 2 字节帧头）。
func Unwrap(rawBody string, magic []byte, minBytes int) ([]byte, error) {
	if strings.TrimSpace(rawBody) == "" {
		return nil, errors.New("响应体为空（服务端没有输出任何内容）")
	}
	body := strings.TrimSpace(rawBody)
	if dechunked, ok := tryDechunk(body); ok {
		body = dechunked
	}

	prefix := B64PrefixOf(magic)
	n := len(body)
	for i := 0; i+len(prefix) <= n; i++ {
		if !strings.HasPrefix(body[i:], prefix) {
			continue
		}
		j := i
		for j < n && isB64Char(body[j]) {
			j++
		}
		for end := j; end >= j-2 && end > i+len(prefix); end-- {
			decoded, err := base64.StdEncoding.DecodeString(body[i:end])
			if err != nil || len(decoded) < minBytes {
				continue
			}
			if decoded[0] == magic[0] && decoded[1] == magic[1] {
				return decoded, nil
			}
		}
		i = j // 跳过本游程，继续找下一个候选
	}
	return nil, fmt.Errorf("响应里找不到合法帧（期望 magic %s，bodyLen=%d，head=%s）",
		string(magic), len(body), preview(body, 160))
}

// B64PrefixOf 返回 magic 两字节对应的 base64 前两字符（只由 magic 决定）。
func B64PrefixOf(magic []byte) string {
	if len(magic) < 2 {
		return ""
	}
	return base64.StdEncoding.EncodeToString([]byte{magic[0], magic[1], 0})[:2]
}

// tryDechunk 还原老 v2.0 服务端的手工 chunked（hex 长度行/数据行交替，以 "0" 行终止）。
func tryDechunk(body string) (string, bool) {
	lines := strings.FieldsFunc(body, func(r rune) bool { return r == '\n' || r == '\r' })
	if len(lines) < 2 || !isHexLine(lines[0]) {
		return "", false
	}
	hasTerm := false
	for _, l := range lines {
		if l == "0" {
			hasTerm = true
			break
		}
	}
	if !hasTerm {
		return "", false
	}
	var sb strings.Builder
	for i := 0; i < len(lines); {
		if !isHexLine(lines[i]) {
			return "", false
		}
		var size int
		if _, err := fmt.Sscanf(lines[i], "%x", &size); err != nil {
			return "", false
		}
		if size == 0 {
			if sb.Len() == 0 {
				return "", false
			}
			return sb.String(), true
		}
		if i+1 >= len(lines) {
			return "", false
		}
		data := lines[i+1]
		if len(data) < size {
			return "", false
		}
		sb.WriteString(data[:size])
		i += 2
	}
	return "", false
}

func isHexLine(s string) bool {
	if s == "" || len(s) > 8 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isB64Char(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
		c == '+' || c == '/' || c == '='
}

func preview(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
