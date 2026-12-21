package main

import (
	"context"
	"crypto/rand"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"aspartame/internal/engine"
	"aspartame/internal/engine/connection"
	"aspartame/internal/engine/privesc"
	"aspartame/internal/model"
)

// speed：用真实 webshell 逐档实测分块上传的吞吐与上限（诊断通道能力用）。
// 每档随机数据、单请求计时，输出 块大小/请求数/平均耗时/吞吐/失败点。

func runSpeed(args []string) int {
	fs := flag.NewFlagSet("speed", flag.ExitOnError)
	var tf targetFlags
	tf.bind(fs)
	sizes := fs.String("sizes", "1,4,16,32,64,96,128,192,256", "块大小档位（KB，逗号分隔，升序逐档测试）")
	repeat := fs.Int("repeat", 2, "每档发送的块数（合并请求另计）")
	remoteDir := fs.String("dir", "", "远端测试目录（默认自动：WebShell 目录 → 系统临时目录）")
	keep := fs.Bool("keep", false, "测完保留远端测试文件（默认删除）")
	_ = fs.Parse(args)

	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	ctx := context.Background()

	card, eng, closer, err := tf.resolveCard(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aspartame speed: %v\n", err)
		return 2
	}
	defer closer()

	kbList, err := parseSizes(*sizes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aspartame speed: %v\n", err)
		return 2
	}
	if *repeat < 1 {
		*repeat = 1
	}

	dir, err := resolveRemoteDir(ctx, eng, card, *remoteDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aspartame speed: 找不到可用远端目录: %v\n", err)
		return 2
	}
	fmt.Printf("目标：%s (%s)  测试目录：%s  每档块数：%d\n\n", card.URL, card.Type, dir, *repeat)
	fmt.Printf("%-8s %-6s %-12s %-12s %-10s %-10s %s\n", "块大小", "请求数", "平均/块", "最大/块", "合并耗时", "吞吐", "结果")

	for _, kb := range kbList {
		chunk := kb * 1024
		data := make([]byte, chunk*(*repeat))
		if _, err := rand.Read(data); err != nil {
			fmt.Fprintf(os.Stderr, "aspartame speed: 生成随机数据失败: %v\n", err)
			return 2
		}
		path := privesc.RemoteJoin(dir, fmt.Sprintf("aspartame_speed_%d.bin", time.Now().UnixNano()))
		stats, res := eng.Files().BenchUpload(ctx, card, path, data, chunk)

		var sum, maxv, merge time.Duration
		nChunk := 0
		failMsg := ""
		for _, st := range stats {
			if st.Err != "" {
				failMsg = fmt.Sprintf("块 %d: %s", st.Index, st.Err)
			}
			if st.Index < 0 {
				merge = st.Elapsed
				continue
			}
			nChunk++
			sum += st.Elapsed
			if st.Elapsed > maxv {
				maxv = st.Elapsed
			}
		}
		avg := time.Duration(0)
		throughput := 0.0
		if nChunk > 0 {
			avg = sum / time.Duration(nChunk)
			transferSecs := float64(sum+merge) / float64(time.Second)
			if transferSecs > 0 {
				throughput = float64(len(data)) / 1024 / transferSecs
			}
		}
		status := "OK"
		if !res.Success {
			status = "FAIL: " + res.Message
			if failMsg != "" {
				status = "FAIL: " + failMsg
			}
		}
		fmt.Printf("%-8s %-6d %-12s %-12s %-10s %-10s %s\n",
			fmt.Sprintf("%dKB", kb), len(stats),
			avg.Round(10*time.Millisecond), maxv.Round(10*time.Millisecond),
			merge.Round(10*time.Millisecond),
			fmt.Sprintf("%.1fKB/s", throughput), status)

		if !res.Success {
			fmt.Printf("\n档位 %dKB 失败，判定通道上限≈上一档；停止继续探测。\n", kb)
			break
		}
		if !*keep {
			delCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			res2 := eng.Files().Delete(delCtx, card, path, false)
			if !res2.Success {
				slog.Warn("speed: 测试文件删除失败，请手工清理", "path", path, "msg", res2.Message)
			}
			cancel()
		}
	}

	if *keep {
		fmt.Printf("\n注意：--keep 已保留远端测试文件（%s/aspartame_speed_*.bin），用完请手工删除。\n", dir)
	}
	return 0
}

func parseSizes(s string) ([]int, error) {
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n <= 0 || n > 4096 {
			return nil, fmt.Errorf("非法块大小 %q（1-4096 KB）", part)
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--sizes 为空")
	}
	sort.Ints(out)
	return out, nil
}

func resolveRemoteDir(ctx context.Context, eng *engine.Engine, card *model.Card, flagDir string) (string, error) {
	if d := strings.TrimSpace(flagDir); d != "" {
		return d, nil
	}
	// 1) WebShell 所在目录（通常可写）。
	if ws, err := eng.Files().Workspace(ctx, card); err == nil && strings.TrimSpace(ws) != "" {
		return strings.TrimSpace(ws), nil
	}
	// 2) 系统临时目录兜底。
	return privesc.DefaultDir(connection.DetectOS(card) == connection.Windows), nil
}
