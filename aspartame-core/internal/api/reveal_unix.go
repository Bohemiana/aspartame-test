//go:build !windows

package api

import (
	"os/exec"
	"path/filepath"
	"runtime"
)

// revealLocalWithOS 在访达/文件管理器中定位文件。
func revealLocalWithOS(target string) error {
	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" {
		cmd = exec.Command("open", "-R", target)
	} else {
		cmd = exec.Command("xdg-open", filepath.Dir(target))
	}
	return startAndReap(cmd)
}
