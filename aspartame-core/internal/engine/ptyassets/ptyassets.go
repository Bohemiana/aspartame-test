// Package ptyassets 内嵌真 PTY 所需的 Windows 组件：
// PtyHost.exe（winpty 桥）+ winpty_x64.dll + winpty-agent.exe。
// 由终端首次启用 PTY 时一次性上传到目标临时目录。
package ptyassets

import "embed"

//go:embed assets/PtyHost.exe assets/winpty_x64.dll assets/winpty-agent.exe
var assets embed.FS

const (
	HostName  = "PtyHost.exe"
	DLLName   = "winpty_x64.dll"
	AgentName = "winpty-agent.exe"
)

// Names 是上传顺序：宿主与两个依赖。
var Names = []string{HostName, DLLName, AgentName}

func Read(name string) ([]byte, error) {
	return assets.ReadFile("assets/" + name)
}
