//go:build !linux

package localterm

import "errors"

// ErrUnsupported 表示当前平台不支持本机终端（仅 Linux 服务版提供）。
var ErrUnsupported = errors.New("本机终端仅支持 Linux")

// Session 是占位类型，保证非 Linux 平台可编译。
type Session struct {
	ShellName string
	User      string
	Cwd       string
}

// Start 在非 Linux 平台始终返回 ErrUnsupported。
func Start(cols, rows uint16) (*Session, error) { return nil, ErrUnsupported }

// Read 占位实现。
func (s *Session) Read(p []byte) (int, error) { return 0, ErrUnsupported }

// Write 占位实现。
func (s *Session) Write(p []byte) (int, error) { return 0, ErrUnsupported }

// Resize 占位实现。
func (s *Session) Resize(cols, rows uint16) error { return ErrUnsupported }

// Close 占位实现。
func (s *Session) Close() {}
