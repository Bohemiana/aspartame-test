package api

import (
	"aspartame/internal/engine"
	"aspartame/internal/engine/fileops"
	"aspartame/internal/engine/privesc"
	"aspartame/internal/engine/shell"
	"aspartame/internal/httpx"
	"aspartame/internal/model"
	"context"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"time"
)

// watchPrivescJob 在软超时后停止任务；任务提前结束时直接退出。
func (s *Server) watchPrivescJob(job *privescJob, limit time.Duration) {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	<-timer.C
	job.mu.Lock()
	stage := job.Stage
	job.mu.Unlock()
	if stage == privescStageRunning {
		s.stopPrivescJob(job, "运行超过 "+shortDuration(limit)+"，已自动停止并保留部分结果")
	}
}

// stopPrivescJob 结束远端 linpeas/winPEAS（Linux 用 pkill，按任务 ID 匹配），
// 然后尽力读取已经写出的部分结果并标记完成。重复调用只会执行一次。
func (s *Server) stopPrivescJob(job *privescJob, reason string) {
	job.mu.Lock()
	stage, cardName := job.Stage, job.Card
	windows := job.Windows
	if stage != privescStageRunning {
		job.mu.Unlock()
		return
	}
	if job.Stopping {
		// 另一个调用（比如软超时）已经在停了：等它结束，避免调用方拿到 running。
		done := job.stopDone
		job.mu.Unlock()
		if done == nil {
			return
		}
		select {
		case <-done:
		case <-time.After(60 * time.Second):
		}
		return
	}
	job.Stopping = true
	stopDone := make(chan struct{})
	job.stopDone = stopDone
	job.Message = "正在停止远端脚本…"
	job.mu.Unlock()
	// 不管是跳哪条返回路径，都要唤醒等待者（多次 close 会 panic，所以只在这里关）。
	defer close(stopDone)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	card, err := s.engine.Card(ctx, cardName)
	if err != nil {
		job.fail("停止任务失败：读取卡片失败: " + err.Error())
		return
	}

	if !windows {
		// 目标端杀掉 linpeas 与 runner；pkill 命令自身不会匹配到 pattern。
		resp := s.engine.Exec(ctx, card, privesc.LinuxStopCommand(job.ID), engine.ExecOptions{Timeout: 30 * time.Second})
		if resp == nil || !resp.OK {
			job.mu.Lock()
			job.Warning = joinWarnings(job.Warning, "停止命令执行失败，远端脚本可能仍在运行")
			job.mu.Unlock()
		}
	}

	job.mu.Lock()
	outputPath := job.Output
	job.mu.Unlock()
	if exists, _ := s.engine.Files().Exists(ctx, card, outputPath); !exists {
		job.mu.Lock()
		job.Stage = privescStageDone
		job.Message = reason
		job.Result = "（已停止：脚本还没有写出输出）"
		job.EndedAt = time.Now()
		job.Live = false
		job.mu.Unlock()
		return
	}

	s.collectPrivescOutput(ctx, job, card)
	job.mu.Lock()
	job.Message = reason
	job.Warning = joinWarnings(job.Warning, reason)
	job.EndedAt = time.Now()
	job.Live = false
	job.mu.Unlock()
}

// readPrivescPartial 维护运行中的实时输出：首次读取远端文件尾部播种，
// 之后按已消费的字节偏移增量读取并追加。
//
// 早期实现每轮都把最近 256KB 窗口整体替换会带来两个问题：
//  1. 每 3 秒重传 & 重绘几千行，窗口滑动时整块内容“刷新”，看起来像重复输出；
//  2. 前端拿不到连续的追加流，滚动位置和阅读节奏都会被打断。
//
// 现在的做法：Windows 走文件 API（各语言都能读尾部）播种；Linux 用 tail -c 播种；
// 后续用 ReadChunk 按 offset 只读新增字节（不支持分块的语言自动回退旧行为）。
func (s *Server) readPrivescPartial(ctx context.Context, job *privescJob, card *model.Card) {
	job.mu.Lock()
	if job.Stopping || job.PartialBusy || time.Since(job.LastPartial) < privescPartialEvery {
		job.mu.Unlock()
		return
	}
	job.PartialBusy = true
	job.LastPartial = time.Now()
	outputPath := job.Output
	windows := job.Windows
	seeded, noOffset, liveEnd := job.LiveSeeded, job.LiveNoOffset, job.LiveEnd
	job.mu.Unlock()
	defer func() {
		job.mu.Lock()
		job.PartialBusy = false
		job.mu.Unlock()
	}()
	if strings.TrimSpace(outputPath) == "" {
		return
	}

	if !seeded || noOffset {
		s.seedPrivescLive(ctx, job, card, outputPath, windows)
		return
	}

	raw, err := s.engine.Files().ReadChunk(ctx, card, outputPath, liveEnd, privescDeltaBytes)
	if err != nil {
		if errors.Is(err, fileops.ErrNoOffset) {
			job.mu.Lock()
			job.LiveNoOffset = true
			job.mu.Unlock()
		} else {
			slog.Debug("privesc: 增量输出读取失败", "job", job.ID, "offset", liveEnd, "err", err)
		}
		return
	}
	if len(raw) == 0 {
		// 可能是暂时没有新内容，也可能是远端结果文件被重写（比已读偏移还短）。
		// 后者会让偏移永远越过文件末尾，这里探一次大小并触发重新播种。
		if size, err := s.engine.Files().FileSize(ctx, card, outputPath); err == nil && size < liveEnd {
			job.mu.Lock()
			if job.Stage == privescStageRunning {
				job.LiveSeeded = false
			}
			job.mu.Unlock()
		}
		return
	}
	enc := shell.DetectEncoding(raw)
	// 无 BOM 的 UTF-16LE 尾部按 ASCII 探不出来，用零字节分布兜底（与 ReadTail 一致）。
	if enc == "ASCII" && len(raw) >= 8 && raw[1] == 0 && raw[3] == 0 {
		enc = "UTF-16LE"
	}
	cut := privescLineCut(raw, enc == "UTF-16LE")
	if cut <= 0 {
		// 还没有完整的一行：等下一轮，避免把半个多字节字符/半行拼进来。
		return
	}
	text := privesc.NormalizeANSI(httpx.DecodeBytes(raw[:cut], enc, ""))
	job.mu.Lock()
	defer job.mu.Unlock()
	if job.Stage != privescStageRunning {
		return
	}
	// 完整行已经消费掉就推进偏移；即使 text 全是空白也不再重复读。
	job.LiveEnd = liveEnd + int64(cut)
	if strings.TrimSpace(text) == "" {
		return
	}
	if len(job.Result) >= maxPrivescOutput {
		if !job.LiveCapped {
			job.LiveCapped = true
			job.Warning = joinWarnings(job.Warning, "实时输出已达 8 MB 显示上限，暂停实时追加（任务结束后可查看完整结果）")
		}
		return
	}
	job.Result += text
	job.Live = true
	job.LastGrowth = time.Now()
}

// seedPrivescLive 读取远端输出文件尾部作为实时缓冲的起点，并记录文件大小，
// 供后续 ReadChunk 从这里开始取增量。
func (s *Server) seedPrivescLive(ctx context.Context, job *privescJob, card *model.Card, outputPath string, windows bool) {
	var text string
	if windows {
		// Windows 没有 tail；用 webshell 文件 API 在目标机内部 seek 到文件尾部，
		// 每次只回传最后 256KB，不依赖 PowerShell，也不整文件传输。
		part, err := s.engine.Files().ReadTail(ctx, card, outputPath, privescPartialBytes)
		if err != nil {
			slog.Debug("privesc: Windows 实时输出读取失败", "job", job.ID, "err", err)
			return
		}
		text = privesc.NormalizeANSI(part)
	} else {
		cmd := "tail -c " + strconv.Itoa(privescPartialBytes) + " " + privesc.ShellQuote(outputPath)
		resp := s.engine.Exec(ctx, card, cmd, engine.ExecOptions{Timeout: 25 * time.Second})
		if resp == nil || !resp.OK {
			status, body := 0, ""
			if resp != nil {
				status, body = resp.Status, clipText(strings.TrimSpace(resp.Body), 300)
			}
			slog.Debug("privesc: 实时输出命令失败", "job", job.ID, "status", status, "body", body)
			return
		}
		text = privesc.NormalizeANSI(resp.Body)
	}
	if strings.TrimSpace(text) == "" {
		return
	}
	// 先读尾部再取大小：两次调用之间新写出的字节会被跳过（最终全量结果会补齐）；
	// 反过来先取大小再读尾部则会把同一段内容重复追加。
	size, sizeErr := s.engine.Files().FileSize(ctx, card, outputPath)
	job.mu.Lock()
	defer job.mu.Unlock()
	if job.Stage != privescStageRunning {
		return
	}
	job.Result = text
	job.Live = true
	job.LiveEpoch++
	job.LastGrowth = time.Now()
	if sizeErr == nil && size > 0 {
		job.LiveSeeded = true
		job.LiveEnd = size
	}
}

// privescLineCut 返回 raw 中最后一条完整输出行之后的字节数（0 表示还没有完整行）。
// GBK / UTF-8 的多字节序列不会包含 0x0A；UTF-16LE 需要按 0x0A 0x00 对齐切割。
func privescLineCut(raw []byte, utf16le bool) int {
	if utf16le {
		start := (len(raw) - 2) &^ 1
		for i := start; i >= 0; i -= 2 {
			if raw[i] == '\n' && raw[i+1] == 0 {
				return i + 2
			}
		}
		return 0
	}
	for i := len(raw) - 1; i >= 0; i-- {
		if raw[i] == '\n' {
			return i + 1
		}
	}
	return 0
}

// privescProcessGone 节流检测远端脚本进程是否还在；Windows 不做该检测。
func (s *Server) privescProcessGone(ctx context.Context, job *privescJob, card *model.Card) bool {
	job.mu.Lock()
	if job.Windows || job.Stopping || time.Since(job.LastAlive) < privescAliveEvery {
		job.mu.Unlock()
		return false
	}
	job.LastAlive = time.Now()
	job.mu.Unlock()

	resp := s.engine.Exec(ctx, card, privesc.LinuxAliveCommand(job.ID), engine.ExecOptions{Timeout: 20 * time.Second})
	return resp != nil && resp.OK && strings.Contains(resp.Body, "GONE")
}

// finishPrivescWithoutDone 在脚本已退出但 done 标记缺失时收尾：
// 有输出就读完整输出，没有输出也标记完成，避免界面无限显示“后台运行”。
func (s *Server) finishPrivescWithoutDone(ctx context.Context, job *privescJob, card *model.Card, reason string) {
	job.mu.Lock()
	outputPath := job.Output
	job.mu.Unlock()
	if exists, _ := s.engine.Files().Exists(ctx, card, outputPath); exists {
		if s.collectPrivescOutput(ctx, job, card) {
			job.mu.Lock()
			job.Message = reason
			job.Warning = joinWarnings(job.Warning, reason)
			job.mu.Unlock()
			return
		}
	}
	job.mu.Lock()
	job.Stage = privescStageDone
	job.Message = reason
	if strings.TrimSpace(job.Result) == "" {
		job.Result = "（脚本没有写出输出）"
	}
	job.EndedAt = time.Now()
	job.Live = false
	job.mu.Unlock()
}

func shortDuration(d time.Duration) string {
	if d%time.Minute == 0 {
		return strconv.Itoa(int(d/time.Minute)) + " 分钟"
	}
	return d.Round(time.Second).String()
}

// collectPrivescOutput 读取完成标记与结果文件，写回 job。
func (s *Server) collectPrivescOutput(ctx context.Context, job *privescJob, card *model.Card) bool {
	job.mu.Lock()
	donePath, outputPath := job.Done, job.Output
	asset := job.Asset
	job.mu.Unlock()

	exitCode := ""
	if text, _, _, err := s.engine.Files().ReadText(ctx, card, donePath); err == nil {
		exitCode = strings.TrimSpace(text)
	}
	text, size, _, err := s.engine.Files().ReadText(ctx, card, outputPath)
	if err != nil {
		job.fail("脚本已结束，但读取结果文件失败: " + err.Error())
		return false
	}
	text = privesc.NormalizeANSI(text)
	trunc := false
	if len(text) > maxPrivescOutput {
		text = text[:maxPrivescOutput] + "\n\n…（输出超过 8 MB，已截断）"
		trunc = true
	}
	if strings.TrimSpace(text) == "" {
		text = "（脚本没有产生输出；退出码：" + exitCode + "）"
	}
	exitWarn := ""
	if code := strings.TrimSpace(exitCode); code != "" && code != "0" {
		// cmd 的 BATCH RECURSION 爆栈、脚本语法错误等都会以非 0 退出，
		// 结果往往缺后半段，明确提示比只显示 exit=255 更直观。
		exitWarn = "脚本退出码 " + code + "（非 0），结果可能不完整"
		if strings.HasSuffix(strings.ToLower(asset), ".bat") {
			exitWarn += "；winPEAS.bat 可能因批处理递归栈溢出中止，建议改用 winPEASx64.exe"
		}
	}
	// 官方 winPEAS.exe 目标框架是 .NET 4.8；目标只有 4.0 时会在 Costura 初始化阶段
	// 直接抛 MissingMethodException，输出只剩几行堆栈。命中时给出明确处置建议。
	lowHead := strings.ToLower(clipText(text, 4000))
	if strings.Contains(lowHead, "costura.assemblyloader") ||
		(strings.Contains(lowHead, "system.typeinitializationexception") && strings.Contains(lowHead, "system.missingmethodexception")) {
		exitWarn = joinWarnings(exitWarn, "目标 .NET Framework 版本过低（官方 winPEAS.exe 需要 4.5+）：请改用 net40 兼容版 winPEASx64.exe，或在目标升级 .NET Framework 4.8")
	}
	job.mu.Lock()
	job.Stage = privescStageDone
	job.Message = "扫描完成"
	job.ExitCode = exitCode
	job.Result = text
	job.Trunc = trunc
	job.Size = size
	job.EndedAt = time.Now()
	job.Live = false
	job.LiveEpoch++
	if exitWarn != "" {
		job.Warning = joinWarnings(job.Warning, exitWarn)
	}
	job.mu.Unlock()
	return true
}
