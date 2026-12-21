//go:build !windows

package api

import (
	"fmt"
	"io"
	"os"
	"syscall"
)

// prepareReplacement 把新二进制复制到程序同目录并原子替换（旧版保留为 <exe>.prev）。
// 先复制到同目录是为了兼容数据目录与程序目录不在同一文件系统（rename 跨设备会失败）。
func prepareReplacement(exe, newPath string) error {
	staged := exe + ".new"
	_ = os.Remove(staged)
	if err := copyFile(newPath, staged); err != nil {
		_ = os.Remove(staged)
		return fmt.Errorf("复制新版本失败: %w", err)
	}
	if err := os.Chmod(staged, 0o755); err != nil {
		_ = os.Remove(staged)
		return fmt.Errorf("设置可执行权限失败: %w", err)
	}
	prev := exe + ".prev"
	_ = os.Remove(prev)
	if err := os.Rename(exe, prev); err != nil {
		_ = os.Remove(staged)
		return fmt.Errorf("备份当前程序失败: %w", err)
	}
	if err := os.Rename(staged, exe); err != nil {
		_ = os.Rename(prev, exe)
		_ = os.Remove(staged)
		return fmt.Errorf("替换程序失败: %w", err)
	}
	return nil
}

// restartSelf 用新镜像重启当前进程。
func restartSelf(exe string) error {
	args := append([]string{exe}, os.Args[1:]...)
	return syscall.Exec(exe, args, os.Environ())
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
