//go:build !windows

package encryptor

import "os/exec"

func hideWindow(cmd *exec.Cmd) {}
