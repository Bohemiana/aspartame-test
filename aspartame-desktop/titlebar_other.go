//go:build !windows

package main

import "github.com/wailsapp/wails/v3/pkg/application"

// applyTitleBarTheme 在非 Windows 平台是空实现：macOS 的顶部由网页 TopBar
// 呈现（hidden-inset），颜色本来就跟着网页主题走。
func applyTitleBarTheme(*application.WebviewWindow, bool) {}
