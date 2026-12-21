package engine

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"aspartame/internal/engine/connection"
	"aspartame/internal/engine/ptyassets"
	"aspartame/internal/model"
)

// 真 PTY：目标端跑 PtyHost.exe（winpty 桥），JVM 常驻管理器只做 stdin/stdout 转发。
// 与管道半交互共用 streamStart/streamRead/streamIn/streamClose，额外支持 streamSize。
const (
	ptyRemoteDir  = `C:\Windows\Temp\asppty`
	ptyHostPath   = ptyRemoteDir + `\` + ptyassets.HostName
	ptyMinTimeout = 20 * time.Second
)

func (e *Engine) ptyEligible(card *model.Card) error {
	if e == nil || e.jspShell == nil || card == nil {
		return errors.New("引擎未初始化")
	}
	if !strings.EqualFold(strings.TrimSpace(card.Type), "JSP") ||
		!connection.DetectOS(card).IsWindows() {
		return errors.New("真 PTY 目前仅支持 Windows JSP 卡片")
	}
	return nil
}

// EnsurePtyAssets 检查并一次性上传 PtyHost.exe / winpty DLL / agent。
// 同一个客户端进程内每张卡片只检查一次；目标文件持久化后重启客户端也只做 3 次 stat。
func (e *Engine) EnsurePtyAssets(ctx context.Context, card *model.Card) (string, error) {
	if err := e.ptyEligible(card); err != nil {
		return "", err
	}
	key := jspCardKey(card)
	e.ptyMu.Lock()
	if e.ptyReady[key] {
		e.ptyMu.Unlock()
		return ptyHostPath, nil
	}
	e.ptyMu.Unlock()

	// 上传只发生在首次启用 PTY；串行化避免同一卡片并发上传。
	e.ptyMu.Lock()
	defer e.ptyMu.Unlock()
	if e.ptyReady[key] {
		return ptyHostPath, nil
	}

	ready := true
	for _, name := range ptyassets.Names {
		data, err := ptyassets.Read(name)
		if err != nil {
			return "", fmt.Errorf("读取内嵌 PTY 组件 %s 失败: %w", name, err)
		}
		res, err := e.files.Stat(ctx, card, ptyRemoteDir+`\`+name, false)
		if err != nil || strings.TrimSpace(res.Fields["SIZE"]) != strconv.Itoa(len(data)) {
			ready = false
			break
		}
	}
	if !ready {
		_ = e.files.Mkdir(ctx, card, ptyRemoteDir)
		for _, name := range ptyassets.Names {
			data, err := ptyassets.Read(name)
			if err != nil {
				return "", fmt.Errorf("读取内嵌 PTY 组件 %s 失败: %w", name, err)
			}
			res := e.files.Upload(ctx, card, ptyRemoteDir+`\`+name, data, true, nil)
			if !res.Success {
				return "", fmt.Errorf("上传 PTY 组件 %s 失败: %s", name, res.Message)
			}
		}
	}
	e.ptyReady[key] = true
	return ptyHostPath, nil
}

// PtyStart 启动真 PTY 会话（列/行为目标控制台初始尺寸）。
func (e *Engine) PtyStart(ctx context.Context, card *model.Card, key string, cols, rows int) ([]byte, error) {
	if err := e.ptyEligible(card); err != nil {
		return nil, err
	}
	if key == "" {
		return nil, errors.New("缺少 PTY 会话 key")
	}
	host, err := e.EnsurePtyAssets(ctx, card)
	if err != nil {
		return nil, err
	}
	if cols < 20 {
		cols = 80
	}
	if cols > 500 {
		cols = 500
	}
	if rows < 5 {
		rows = 24
	}
	if rows > 200 {
		rows = 200
	}
	return e.jspShell.pipeCall(ctx, card, key, "streamStart",
		[]string{"pty", host, strconv.Itoa(cols), strconv.Itoa(rows)}, true, ptyMinTimeout)
}

// PtyResize 调整目标控制台窗口尺寸（全屏程序重绘用）。
func (e *Engine) PtyResize(ctx context.Context, card *model.Card, key string, cols, rows int) error {
	if err := e.ptyEligible(card); err != nil {
		return err
	}
	if cols < 20 || cols > 500 || rows < 5 || rows > 200 {
		return fmt.Errorf("非法的 PTY 尺寸: %dx%d", cols, rows)
	}
	_, err := e.jspShell.pipeCall(ctx, card, key, "streamSize",
		[]string{strconv.Itoa(cols), strconv.Itoa(rows)}, false, 10*time.Second)
	return err
}
