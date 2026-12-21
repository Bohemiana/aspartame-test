//go:build windows

package api

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// prepareReplacement 把新二进制复制到程序同目录并替换（旧版保留为 <exe>.old）。
func prepareReplacement(exe, newPath string) error {
	staged := exe + ".new"
	_ = os.Remove(staged)
	if err := copyFile(newPath, staged); err != nil {
		_ = os.Remove(staged)
		return fmt.Errorf("复制新版本失败: %w", err)
	}
	old := exe + ".old"
	_ = os.Remove(old)
	if err := os.Rename(exe, old); err != nil {
		_ = os.Remove(staged)
		return fmt.Errorf("备份当前程序失败: %w", err)
	}
	if err := os.Rename(staged, exe); err != nil {
		_ = os.Rename(old, exe)
		_ = os.Remove(staged)
		return fmt.Errorf("替换程序失败: %w", err)
	}
	return nil
}

// restartSelf 退出后由批处理拉起新版本（避免旧进程仍占用端口）。
func restartSelf(exe string) error {
	bat := filepath.Join(os.TempDir(), "aspartame-update.bat")
	var b strings.Builder
	b.WriteString("@echo off\r\n")
	b.WriteString("timeout /t 2 /nobreak >nul\r\n")
	b.WriteString(`start "" "` + exe + `"`)
	for _, a := range os.Args[1:] {
		b.WriteString(` "` + strings.ReplaceAll(a, `"`, `\"`) + `"`)
	}
	b.WriteString("\r\n")
	b.WriteString(`del "%~f0" >/dev/null 2>nul` + "\r\n")
	if err := os.WriteFile(bat, []byte(b.String()), 0o600); err != nil {
		return fmt.Errorf("写入更新脚本失败: %w", err)
	}
	cmd := exec.Command("cmd", "/c", "start", "", bat)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("启动更新脚本失败: %w", err)
	}
	os.Exit(0)
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close() //nolint:errcheck // 只读文件
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
