//go:build windows

package encryptor

import (
	"os/exec"
	"syscall"
)

// hideWindow 防止 GUI 进程调用 javac 时弹出控制台窗口。
// CREATE_NO_WINDOW = 0x08000000；HideWindow 兼容旧版 Windows。
func hideWindow(cmd *exec.Cmd) {
	if cmd == nil || cmd.SysProcAttr != nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000,
	}
}
