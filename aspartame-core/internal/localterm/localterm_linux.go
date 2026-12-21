//go:build linux

// Package localterm 提供「运行 aspartame 的主机」上的本机 PTY 终端。
// 仅在 serve --enable-local-terminal 时由 API 层启用；默认关闭。
package localterm

import (
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// Session 是一个本机 shell 会话（PTY master + 子进程）。
type Session struct {
	ShellName string
	User      string
	Cwd       string

	pty  *os.File
	cmd  *exec.Cmd
	once sync.Once
}

// Start 启动一个交互式 shell（$SHELL，回落 /bin/bash、/bin/sh）。
func Start(cols, rows uint16) (*Session, error) {
	shell := os.Getenv("SHELL")
	if shell == "" {
		for _, c := range []string{"/bin/bash", "/bin/sh"} {
			if st, err := os.Stat(c); err == nil && !st.IsDir() {
				shell = c
				break
			}
		}
	}
	if shell == "" {
		return nil, fmt.Errorf("未找到可用的 shell")
	}
	master, slave, err := openPTY()
	if err != nil {
		return nil, err
	}
	home, _ := os.UserHomeDir()
	cmd := exec.Command(shell)
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	if home != "" {
		cmd.Dir = home
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		_ = master.Close()
		_ = slave.Close()
		return nil, err
	}
	_ = slave.Close()

	s := &Session{ShellName: shell, pty: master, cmd: cmd}
	if cols == 0 {
		cols = 120
	}
	if rows == 0 {
		rows = 30
	}
	if err := s.Resize(cols, rows); err != nil {
		s.Close()
		return nil, err
	}
	s.User = os.Getenv("USER")
	if s.User == "" {
		s.User = os.Getenv("LOGNAME")
	}
	s.Cwd = home
	if s.Cwd == "" {
		s.Cwd, _ = os.Getwd()
	}
	go func() { _ = cmd.Wait() }() // 回收子进程，避免僵尸
	return s, nil
}

// openPTY 打开一对伪终端（手动实现，避免引入额外依赖）。
func openPTY() (*os.File, *os.File, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	// TIOCSPTLCK=0 解锁从端
	if err := unix.IoctlSetInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		_ = master.Close()
		return nil, nil, err
	}
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		_ = master.Close()
		return nil, nil, err
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		_ = master.Close()
		return nil, nil, err
	}
	return master, slave, nil
}

// Read 读取 PTY 输出。
func (s *Session) Read(p []byte) (int, error) { return s.pty.Read(p) }

// Write 把用户输入写进 PTY。
func (s *Session) Write(p []byte) (int, error) { return s.pty.Write(p) }

// Resize 调整终端窗口大小。
func (s *Session) Resize(cols, rows uint16) error {
	if cols == 0 || rows == 0 {
		return nil
	}
	return unix.IoctlSetWinsize(int(s.pty.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: rows, Col: cols})
}

// Close 杀掉子进程组并关闭 PTY。
func (s *Session) Close() {
	s.once.Do(func() {
		if s.cmd != nil && s.cmd.Process != nil {
			_ = syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL)
		}
		_ = s.pty.Close()
	})
}
