package proto

import "strings"

// FrameTrim 缓存“脏壳”响应里加密帧前后的文件字节长度。
//
// ECDH 已有 magic 扫描；MAGIC/MAGIC_XOR/Agent 的帧是单个 base64 串（没有明文
// magic），这里用“最长 base64 游程”做一次定位：壳文件的前缀/后缀通常是
// 图片头、HTML 页脚，帧本身是响应里最长的一段 base64。定位一次后缓存
// 前后缀长度，后续请求只做切片，不再扫描，也不新增任何字节。
type FrameTrim struct {
	Prefix int
	Suffix int
	head   string
	tail   string
}

const frameTrimSample = 16

// NewFrameTrim 从完整响应（已去掉 SOAP 信封/首尾空白）里找最长 base64 游程。
// 返回的 frame 是游程本身，trim 可用于后续响应。
func NewFrameTrim(body string) (*FrameTrim, string, bool) {
	start, end, ok := longestBase64Run(body)
	if !ok {
		return nil, "", false
	}
	ft := &FrameTrim{Prefix: start, Suffix: len(body) - end}
	if start > 0 {
		h := body[:minFrame(start, frameTrimSample)]
		ft.head = h
	}
	if ft.Suffix > 0 {
		startS := end
		if len(body)-startS > frameTrimSample {
			startS = len(body) - frameTrimSample
		}
		ft.tail = body[startS:]
	}
	return ft, body[start:end], true
}

// Apply 裁掉缓存的前后缀；采样不匹配时返回 false（调用方重新定位）。
func (f *FrameTrim) Apply(body string) (string, bool) {
	if f == nil || f.Prefix < 0 || f.Suffix < 0 || f.Prefix+f.Suffix > len(body) {
		return "", false
	}
	if f.head != "" && !strings.HasPrefix(body, f.head) {
		return "", false
	}
	if f.tail != "" && !strings.HasSuffix(body, f.tail) {
		return "", false
	}
	return body[f.Prefix : len(body)-f.Suffix], true
}

func longestBase64Run(s string) (start, end int, ok bool) {
	bestS, bestE := -1, -1
	i := 0
	for i < len(s) {
		for i < len(s) && !isB64(s[i]) {
			i++
		}
		j := i
		for j < len(s) && isB64(s[j]) {
			j++
		}
		if j-i > bestE-bestS {
			bestS, bestE = i, j
		}
		i = j
	}
	if bestS < 0 || bestE-bestS < 8 {
		return 0, 0, false
	}
	return bestS, bestE, true
}

func isB64(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
		c == '+' || c == '/' || c == '='
}

func minFrame(a, b int) int {
	if a < b {
		return a
	}
	return b
}
