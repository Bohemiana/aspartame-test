package avkill

import _ "embed"

//go:embed assets/avkill.exe
var toolExe []byte

// ToolBytes 返回内置注入器（Windows x64 PE，子系统 6.01，兼容 Win7/Server 2008 R2+）。
func ToolBytes() []byte { return toolExe }

// ToolSize 返回注入器字节数（供探测接口展示）。
func ToolSize() int { return len(toolExe) }
