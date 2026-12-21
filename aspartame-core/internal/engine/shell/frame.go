package shell

// frame.go 负责“脏壳”响应的前后缀自适应：
//
//   - 有些 webshell 文件是图片马/多语言文件，PHP/JSP 代码之外还有任意字节；
//     PHP 会把 <?php ... ?> 之外的字节原样输出，于是响应变成：
//         [文件前缀][协议编码后的真实输出][文件后缀]
//   - 静态编码器（Base58/ASCII/XOR/Base64/EVAL）没有 magic 帧头，客户端
//     直接整段解码时，前缀会污染第一块、后缀会污染最后一块。
//   - ECDH 已有 frames.Unwrap 扫 OK/C1 magic；MAGIC/Agent 在各自协议里处理。
//
// 本文件只处理静态编码器的“探活校准”：
//   1. 第一次 /api/test 探活时，客户端从原始响应里找出前缀长度 P 和后缀长度 S；
//   2. 缓存 P/S 和前后缀采样；
//   3. 后续每条响应先裁掉 raw[P:len-S]，再交给原有解码器。
//
// 探活输出本身是固定结构（ASPARTAME_TEST_OK|os|host|...），不需要额外标签，
// 因此正常流量和探活流量都不会新增任何字节；CPU 只在第一次探活时扫描一次。

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"strings"

	"aspartame/internal/engine/encryptor"
	"aspartame/internal/model"
)

const (
	probeMarker = "ASPARTAME_TEST_OK|"

	// 前缀/后缀扫描上限。真实 webshell 的图片头/页脚通常只有几十字节；
	// 上限用于防止异常大文件把一次探活拖成 O(n²)。
	maxFramePrefixScan = 4096
	maxFrameSuffixScan = 4096
	maxFrameSample     = 16
)

// probeCtxKey 标记“这次 Execute 是探活”，只有探活响应才允许自动校准。
type probeCtxKey struct{}

// WithProbe 由 engine.Probe 调用，告诉 dispatcher 当前请求是探活。
func WithProbe(ctx context.Context) context.Context {
	return context.WithValue(ctx, probeCtxKey{}, true)
}

func isProbe(ctx context.Context) bool {
	v, _ := ctx.Value(probeCtxKey{}).(bool)
	return v
}

// frameState 是一张卡片的响应前后缀缓存。
type frameState struct {
	pidx int // 前缀长度
	sidx int // 后缀长度

	prefixHead []byte
	prefixTail []byte
	suffixHead []byte
	suffixTail []byte
}

func newFrameState(raw []byte, p, s int) *frameState {
	fs := &frameState{pidx: p, sidx: s}
	if p > 0 {
		if p <= 64 {
			fs.prefixHead = append([]byte(nil), raw[:p]...)
		} else {
			fs.prefixHead = append([]byte(nil), raw[:maxFrameSample]...)
			fs.prefixTail = append([]byte(nil), raw[p-maxFrameSample:p]...)
		}
	}
	if s > 0 {
		start := len(raw) - s
		if s <= 64 {
			fs.suffixHead = append([]byte(nil), raw[start:]...)
		} else {
			fs.suffixHead = append([]byte(nil), raw[start:start+maxFrameSample]...)
			fs.suffixTail = append([]byte(nil), raw[len(raw)-maxFrameSample:]...)
		}
	}
	return fs
}

func (f *frameState) matches(raw []byte) bool {
	if f == nil || f.pidx < 0 || f.sidx < 0 || f.pidx+f.sidx > len(raw) {
		return false
	}
	if len(f.prefixHead) > 0 && !bytes.Equal(raw[:len(f.prefixHead)], f.prefixHead) {
		return false
	}
	if len(f.prefixTail) > 0 && !bytes.Equal(raw[f.pidx-len(f.prefixTail):f.pidx], f.prefixTail) {
		return false
	}
	if len(f.suffixHead) > 0 {
		start := len(raw) - f.sidx
		if !bytes.Equal(raw[start:start+len(f.suffixHead)], f.suffixHead) {
			return false
		}
	}
	if len(f.suffixTail) > 0 && !bytes.Equal(raw[len(raw)-len(f.suffixTail):], f.suffixTail) {
		return false
	}
	return true
}

func (f *frameState) trim(raw []byte) ([]byte, bool) {
	if !f.matches(raw) {
		return nil, false
	}
	return raw[f.pidx : len(raw)-f.sidx], true
}

// frameKey 以 URL + 语言 + 加密器 + 代理区分缓存；同一 URL 换壳/换代理不会串。
func frameKey(url, lang, enc string, card *model.Card) string {
	var b strings.Builder
	b.WriteString(strings.TrimSpace(url))
	b.WriteByte('\x00')
	b.WriteString(strings.ToUpper(strings.TrimSpace(lang)))
	b.WriteByte('\x00')
	b.WriteString(strings.ToUpper(strings.TrimSpace(enc)))
	if card != nil {
		b.WriteByte('\x00')
		b.WriteString(card.ProxyHost)
		b.WriteByte(':')
		b.WriteString(card.ProxyPort)
	}
	return b.String()
}

// frameStatic 判断这个加密器是否走静态“整段解码”路径（隧道协议单独处理）。
func frameStatic(enc string) bool {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "none", "none_eval", "eval", "input_eval", "exec", "jsp_exec":
		return true
	case "base58", "base64", "ascii", "xor", "hex", "rot13", "rsa":
		return true
	default:
		return false
	}
}

// trimFrame 在解码前裁掉缓存的响应前后缀。只有探活响应在缓存缺失/失效时
// 才做一次校准；普通请求绝不额外扫描，也不会多发一个包。
func (d *Dispatcher) trimFrame(ctx context.Context, url, lang, enc string, raw []byte, st *encryptor.State, card *model.Card) []byte {
	if len(raw) == 0 || !frameStatic(enc) {
		return raw
	}
	key := frameKey(url, lang, enc, card)

	if v, ok := d.frames.Load(key); ok {
		if fs, _ := v.(*frameState); fs != nil {
			if len(raw) < fs.pidx+fs.sidx {
				// 空响应/错误页比前后缀还短：保留缓存，等下一次正常响应。
				return raw
			}
			if out, ok := fs.trim(raw); ok {
				return out
			}
			// 壳文件可能被更新，或站点追加了动态内容：旧缓存立即失效。
			slog.Debug("shell: 响应前后缀缓存失效", "url", url, "lang", lang, "enc", enc)
			d.frames.Delete(key)
		}
	}

	if !isProbe(ctx) {
		return raw
	}

	if fs, ok := d.calibrateFrame(lang, enc, raw, st); ok {
		d.frames.Store(key, fs)
		slog.Debug("shell: 响应前后缀已校准", "url", url, "lang", lang, "enc", enc,
			"prefix", fs.pidx, "suffix", fs.sidx)
		if out, ok := fs.trim(raw); ok {
			return out
		}
	}
	return raw
}

// calibrateFrame 用探活响应测出前后缀长度。
//
// 关键点：
//   - 先找前缀 P：逐个候选偏移解一小段，看是否出现 ASPARTAME_TEST_OK|；
//   - 再找后缀 S：按编码器选择方向尝试裁掉末尾 s 字节，完整解码后校验探活字段结构；
//   - 两次都只针对“探活输出”这一个已知结构，不依赖任何新增 magic/标签。
func (d *Dispatcher) calibrateFrame(lang, enc string, raw []byte, st *encryptor.State) (*frameState, bool) {
	p, ok := d.findFramePrefix(lang, enc, raw, st)
	if !ok {
		return nil, false
	}
	maxS := minInt(len(raw)-p, maxFrameSuffixScan)
	// 不同编码器的“边界歧义”方向不同：
	//   - Base58：后缀里的 * / 字母表外字符会被解码器忽略，从小往大会停在
	//     偏小的 S 上，必须从大往小取最大有效边界；
	//   - Base64/XOR：末尾的 = padding 属于编码流，取最大会把 padding 当后缀，
	//     必须从小往大取第一个有效边界；
	//   - ASCII/明文：后缀非数字字符会被忽略，取最大有效边界。
	smallFirst := isBase64Like(enc)
	for i := 0; i <= maxS; i++ {
		s := i
		if !smallFirst {
			s = maxS - i
		}
		candidate := raw[p : len(raw)-s]
		out, err := d.decodeStatic(lang, enc, candidate, st)
		if err != nil {
			continue
		}
		if validProbeOutput(lang, out) {
			return newFrameState(raw, p, s), true
		}
	}
	return nil, false
}

// findFramePrefix 找到编码流的起点。对 Base58 只解第一块，避免把后缀/大响应
// 也卷进来；其他编码只解开头一小段。
func (d *Dispatcher) findFramePrefix(lang, enc string, raw []byte, st *encryptor.State) (int, bool) {
	if !frameStatic(enc) {
		return 0, false
	}
	// EVAL/明文：直接搜 marker，O(n) 一次，不用枚举偏移。
	if isPlainFrame(enc) {
		i := bytes.Index(raw, []byte(probeMarker))
		return i, i >= 0
	}

	// 编码流是响应里最长的一段“本编码器合法字符”游程。只在这个游程
	// 开头附近试偏移，避免对 4KB 前缀做 O(prefix × decode)。
	start, end := longestAlphabetRun(enc, raw)
	if start < 0 || end-start < 8 {
		return 0, false
	}
	maxTry := minInt(end-start, 256)
	for off := 0; off <= maxTry; off++ {
		p := start + off
		cand := raw[p:]
		if len(cand) == 0 {
			break
		}
		for _, part := range probePrefixSlices(enc, cand) {
			out, err := d.decodeStatic(lang, enc, part, st)
			if err != nil {
				continue
			}
			if strings.HasPrefix(out, probeMarker) {
				// 起点已经命中：前缀尾部即使还有编码器会忽略的字符，也会在
				// 后续解码时被跳过，不需要再往后枚举。
				return p, true
			}
		}
	}

	// 极少数情况下文件前缀里有比编码流更长的“合法字符游程”（例如一段
	// base64 页面内容），最长游程定位会偏；退回一次有限的全前缀扫描。
	for p := 0; p <= minInt(len(raw), maxFramePrefixScan); p++ {
		cand := raw[p:]
		if len(cand) == 0 {
			break
		}
		for _, part := range probePrefixSlices(enc, cand) {
			out, err := d.decodeStatic(lang, enc, part, st)
			if err != nil {
				continue
			}
			if strings.HasPrefix(out, probeMarker) {
				return p, true
			}
		}
	}
	return 0, false
}

func isPlainFrame(enc string) bool {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "", "none", "none_eval", "eval", "input_eval", "exec", "jsp_exec":
		return true
	}
	return false
}

// longestAlphabetRun 返回响应里最长的“本编码器合法字符”游程，只扫一遍。
func longestAlphabetRun(enc string, raw []byte) (int, int) {
	valid := func(c byte) bool {
		switch strings.ToLower(strings.TrimSpace(enc)) {
		case "base58":
			return isBase58ish(c)
		case "ascii":
			return c >= '0' && c <= '9'
		case "base64", "xor", "rsa":
			return isBase64Char(c)
		case "hex":
			return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
		case "rot13":
			return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		default:
			return false
		}
	}
	bestS, bestE := -1, -1
	for i := 0; i < len(raw); {
		for i < len(raw) && !valid(raw[i]) {
			i++
		}
		j := i
		for j < len(raw) && valid(raw[j]) {
			j++
		}
		if j-i > bestE-bestS {
			bestS, bestE = i, j
		}
		i = j
		if bestE-bestS >= maxFramePrefixScan {
			break
		}
	}
	return bestS, bestE
}

// probePrefixSlices 返回足够判断 marker 的候选开头。
// 对 base64/XOR 会从游程末尾向前试不同的 4 字节对齐长度：后缀如果也是
// base64 字符（例如纯数字页脚），会粘在编码串后面，必须试到真正结尾。
func probePrefixSlices(enc string, raw []byte) [][]byte {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "base58":
		// 多块时第一段到 * 为止，天然干净；单块（没有 *）时后缀会直接
		// 粘在编码串后面，必须从游程末尾向前试不同长度。
		if i := bytes.IndexByte(raw, '*'); i >= 0 {
			return [][]byte{raw[:i]}
		}
		run := 0
		for run < len(raw) && run < 4*120 && isBase58ish(raw[run]) {
			run++
		}
		var out [][]byte
		for n := run; n >= 1 && len(out) < 128; n-- {
			out = append(out, raw[:n])
		}
		return out
	case "ascii":
		n := minInt(len(raw), 3*80)
		n -= n % 3
		return [][]byte{raw[:n]}
	case "hex":
		n := minInt(len(raw), 2*80)
		n -= n % 2
		return [][]byte{raw[:n]}
	case "rot13":
		return [][]byte{raw[:minInt(len(raw), 128)]}
	case "base64", "xor", "rsa":
		run := 0
		for run < len(raw) && run < 4*120 && isBase64Char(raw[run]) {
			run++
		}
		n := run - run%4
		var out [][]byte
		for tries := 0; n >= 4 && tries < 96; tries++ {
			out = append(out, raw[:n])
			n -= 4
		}
		return out
	default:
		return [][]byte{raw[:minInt(len(raw), 128)]}
	}
}

func (d *Dispatcher) decodeStatic(lang, enc string, raw []byte, st *encryptor.State) (string, error) {
	if len(raw) == 0 {
		return "", nil
	}
	return d.registry.DecodeResponse(lang, enc, string(raw), st)
}

// validProbeOutput 校验解码结果是否是完整探活输出。
// 这里要求“刚好结束”而不是“包含 marker”，否则后缀被多解出来的字节也会被误判。
func validProbeOutput(lang, out string) bool {
	if !strings.HasPrefix(out, probeMarker) {
		return false
	}
	body := strings.TrimPrefix(out, probeMarker)
	switch strings.ToUpper(strings.TrimSpace(lang)) {
	case "PHP":
		// ASPARTAME_TEST_OK|os|host|user|ver|addr|exec
		if strings.ContainsAny(body, "\r\n") {
			return false
		}
		parts := strings.Split(body, "|")
		if len(parts) != 6 {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(parts[5])) {
		case "shell_exec", "system", "exec", "passthru", "popen", "proc_open", "none":
			return true
		}
		return false
	case "ASP":
		// ASPARTAME_TEST_OK|Windows|host|user|major.minor
		if strings.ContainsAny(body, "\r\n") {
			return false
		}
		parts := strings.Split(body, "|")
		if len(parts) != 4 {
			return false
		}
		return validVersion(parts[3])
	case "JSP", "JSPX", "ASPX", "ASHX", "ASMX":
		// ASPARTAME_TEST_OK|os|host|user|ver|addr\n
		if !strings.HasSuffix(body, "\n") {
			return false
		}
		body = strings.TrimSuffix(body, "\n")
		if strings.ContainsAny(body, "\r\n") {
			return false
		}
		parts := strings.Split(body, "|")
		if len(parts) != 5 {
			return false
		}
		addr := strings.TrimSpace(parts[4])
		if ip := net.ParseIP(addr); ip != nil {
			return true
		}
		// 少数 JVM/.NET 返回带 zone 的 IPv6 或主机名；至少要求有地址分隔符。
		return strings.Contains(addr, ":") || (strings.Count(addr, ".") == 3 && containsDigit(addr))
	default:
		return true
	}
}

func isBase64Like(enc string) bool {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "base64", "xor", "rsa":
		return true
	}
	return false
}

func isBase64Char(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '='
}

// isBase58ish 是宽松的 Base58 字符判断：自定义字母表只少几个字符，
// 多收几个字符不会错（解码器会跳过字符集外的字符）。
func isBase58ish(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '*'
}

func validVersion(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func containsDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
