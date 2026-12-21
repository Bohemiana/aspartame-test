//go:build windows

package api

import (
	"errors"
	"os/exec"
	"strings"
	"syscall"
)

// revealLocalWithOS 打开资源管理器并选中文件。
//
// explorer 对 /select 的解析很挑剔：开关与路径必须在同一段里，路径带空格时
// 只给路径本身加引号。Go 默认的 argv 转义会把整个参数包成 "/select,C:\..."，
// explorer 会忽略开关、退回“文档”目录——所以这里直接给原始命令行。
func revealLocalWithOS(target string) error {
	if strings.ContainsRune(target, '"') {
		return errors.New("路径包含非法字符")
	}
	cmd := exec.Command("explorer.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `explorer.exe /select,"` + target + `"`}
	// explorer 成功时也可能返回非零码：只回收进程，不校验退出码。
	return startAndReap(cmd)
}
