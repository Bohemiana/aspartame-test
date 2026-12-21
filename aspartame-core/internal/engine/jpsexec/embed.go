// Package jpsexec 是 JSP/.NET 预编译执行器池：引擎与 op 类在构建期编译（gen.sh）并
// go:embed 打包进 exe；运行时按 ASEX v1 协议下发，目标端零编译、零落盘。
package jpsexec

import (
	"embed"
	"fmt"
)

//go:embed classes
var classFS embed.FS

// EngineClass 返回 JSP 引擎类字节（请求参数 e 使用）。
func EngineClass() []byte { return mustClass("Ae.class") }

// DLLClass 返回 .NET 执行器程序集字节（ASHX/ASPX/ASMX 的 e 参数使用）。
func DLLClass() []byte { return mustClass("DotnetExec.dll") }

func mustClass(name string) []byte {
	b, err := classFS.ReadFile("classes/" + name)
	if err != nil {
		panic(fmt.Sprintf("jpsexec: 缺少预编译产物 %s（先执行 internal/engine/jpsexec/gen.sh）: %v", name, err))
	}
	return b
}
