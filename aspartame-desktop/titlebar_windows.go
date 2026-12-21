//go:build windows

package main

import (
	"syscall"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// DWMWA_USE_IMMERSIVE_DARK_MODE：Windows 10 20H1+ 的暗色标题栏属性。
// 更老的 1809/1903 用 19（Wails 内部也做了同样的兼容）。
const (
	dwmwaUseImmersiveDarkMode       = 20
	dwmwaUseImmersiveDarkModeLegacy = 19
)

var procDwmSetWindowAttribute = syscall.NewLazyDLL("dwmapi.dll").NewProc("DwmSetWindowAttribute")

// applyTitleBarTheme 让 Windows 原生标题栏跟随网页主题（浅色/深色）。
func applyTitleBarTheme(win *application.WebviewWindow, dark bool) {
	if win == nil {
		return
	}
	hwnd := win.NativeWindow()
	if hwnd == nil {
		return
	}
	var value int32
	if dark {
		value = 1
	}
	attr := uintptr(dwmwaUseImmersiveDarkMode)
	r, _, _ := procDwmSetWindowAttribute.Call(
		uintptr(hwnd),
		attr,
		uintptr(unsafe.Pointer(&value)),
		unsafe.Sizeof(value),
	)
	if r != 0 {
		_, _, _ = procDwmSetWindowAttribute.Call(
			uintptr(hwnd),
			uintptr(dwmwaUseImmersiveDarkModeLegacy),
			uintptr(unsafe.Pointer(&value)),
			unsafe.Sizeof(value),
		)
	}
}
