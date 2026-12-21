package command

import "strings"

// IsWindowsGUICommand 判断命令是否会启动 GUI/交互进程。这类进程不会退出，
// 如果用 WScript.Shell.Exec + StdOut.ReadAll 或等待子进程，会把 WebShell
// 请求一直挂住；统一用 cmd 的 start "" 启动，立即返回空输出。
func IsWindowsGUICommand(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "start ") {
		return false
	}
	first := trimmed
	if i := strings.IndexAny(first, " \t"); i >= 0 {
		first = first[:i]
	}
	first = strings.Trim(first, `"`)
	if i := strings.LastIndexAny(first, `\/`); i >= 0 {
		first = first[i+1:]
	}
	first = strings.TrimSuffix(strings.ToLower(first), ".exe")
	switch first {
	case "calc", "notepad", "mspaint", "explorer", "taskmgr", "regedit", "control",
		"mmc", "charmap", "magnify", "osk", "snippingtool", "msconfig", "dxdiag",
		"write", "wordpad", "mstsc", "iexplore", "chrome", "msedge", "firefox",
		"winword", "excel", "powerpnt", "outlook", "devenv":
		return true
	}
	return false
}

// IsWindowsDetached 判断命令是否已经用 start 启动（包括 cd ... && start ...）。
// 这类命令不能再等 StdOut/进程退出，否则 GUI 子进程会继承管道把请求挂住。
func IsWindowsDetached(cmd string) bool {
	for _, part := range strings.Split(cmd, "&&") {
		trimmed := strings.TrimSpace(part)
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "start ") || strings.HasPrefix(lower, "start\t") ||
			IsWindowsGUICommand(trimmed) {
			return true
		}
	}
	return false
}

// DetachWindowsGUI 把命令里的 GUI 程序改成 cmd 的 start "" 形式。
// 支持终端包装后的 "cd /d ... && calc"：按 && 分段判断。
func DetachWindowsGUI(cmd string) string {
	if !strings.Contains(cmd, "&&") {
		if IsWindowsGUICommand(cmd) {
			return `start "" ` + strings.TrimSpace(cmd)
		}
		return cmd
	}
	parts := strings.Split(cmd, "&&")
	for i, part := range parts {
		trimmed := strings.TrimSpace(part)
		if IsWindowsGUICommand(trimmed) {
			parts[i] = ` start "" ` + trimmed
		}
	}
	return strings.Join(parts, "&&")
}
