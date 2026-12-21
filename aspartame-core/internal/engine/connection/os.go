package connection

import (
	"path/filepath"
	"strings"

	"aspartame/internal/model"
)

// 目标 OS 判定（master-plan §8.2：把 Java 的三套启发式收敛成一套）。
//
// 顺序（先证据强、后启发式）：
//  1. 卡片 os 字段（测试连接写回的权威值）；
//  2. 类型（ASP/ASPX/ASHX/ASMX 一定是 Windows）；
//  3. URL 后缀（.aspx/.asp/.asmx/.ashx）；
//  4. remark 形如 "C:\"（Windows 路径）；
//  5. 都没命中 → Linux（PHP/JSP 的绝大多数场景）。
type OS int

const (
	// Linux 非 Windows 目标（Unix 也归入这一类）。
	Linux OS = iota
	// Windows 目标。
	Windows
	// Unknown 表示没有足够证据判断 OS；调用方应先探测并落库，不要再猜 Linux。
	Unknown OS = -1
)

// Windows 目标布尔别名（调用点更易读）。
func (o OS) IsWindows() bool { return o == Windows }

// ParseOSName 把原始的 OS 名称（探活返回/卡片字段）归类；未知返回 false。
func ParseOSName(s string) (OS, bool) {
	name := strings.ToLower(strings.TrimSpace(s))
	if name == "" {
		return Unknown, false
	}
	// 先判 darwin/mac：字符串里含 "win" 不能当成 Windows。
	switch {
	case strings.Contains(name, "darwin") || strings.Contains(name, "mac os") || strings.Contains(name, "os x"):
		return Linux, true
	case strings.Contains(name, "win"):
		return Windows, true
	case strings.Contains(name, "linux") || strings.Contains(name, "unix") || strings.Contains(name, "bsd"):
		return Linux, true
	}
	return Unknown, false
}

// ExplicitOS 只返回卡片上有明确证据的 OS；没有证据时返回 false，不做 Linux 默认。
func ExplicitOS(card *model.Card) (OS, bool) {
	if card == nil {
		return Unknown, false
	}

	// 1. os 字段（测试连接写回的权威值，可能写作 "Windows Server 2008 R2" / "Linux web01"）
	if os, ok := ParseOSName(card.OS); ok {
		return os, true
	}

	// 1b. webshell_dir 是探测回写的目标真实路径；"C:/..." 比类型/URL 更可靠。
	// 尤其是 PHP/JSP 卡片 os 字段为空时，文件管理必须先据此把 "/" 解释成"列盘符"。
	dir := strings.TrimSpace(card.WebshellDir)
	if len(dir) >= 3 && isDriveLetter(dir[0]) && dir[1] == ':' && (dir[2] == '/' || dir[2] == '\\') {
		return Windows, true
	}

	// 2. 类型（ASP 系只能是 Windows）
	switch strings.ToUpper(strings.TrimSpace(card.Type)) {
	case "ASP", "ASPX", "ASHX", "ASMX":
		return Windows, true
	}

	// 3. URL 后缀
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(card.URL)))
	switch ext {
	case ".aspx", ".asp", ".asmx", ".ashx":
		return Windows, true
	}

	// 4. remark 里的 Windows 路径（如 "C:\inetpub\wwwroot" 或 "C:/Windows"）
	remark := strings.TrimSpace(card.Remark)
	if len(remark) >= 3 && isDriveLetter(remark[0]) && (remark[1] == ':' && (remark[2] == '\\' || remark[2] == '/')) {
		return Windows, true
	}

	return Unknown, false
}

// DetectOS 判定目标 OS；没有明确证据时维持历史行为（Linux），
// 新代码应优先用 ExplicitOS，未知时先探测并写回卡片 OS。
func DetectOS(card *model.Card) OS {
	if os, ok := ExplicitOS(card); ok {
		return os
	}
	return Linux
}

func isDriveLetter(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}
