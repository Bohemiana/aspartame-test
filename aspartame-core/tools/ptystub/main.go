//go:build windows

// PtyHost 把 winpty 控制台桥接到进程的 stdin/stdout：
//
//	PtyHost.exe <cols> <rows>
//
// 使用同目录的 winpty_x64.dll + winpty-agent.exe，启动 cmd.exe 真控制台。
// 构建：必须用 Go 1.20（Go 1.21+ 的 PE 子系统版本是 Windows 10，2008 R2 会报
// CreateProcess error=193），命令：
//
//	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o PtyHost.exe .
//
// stdin 接收 UTF-8 输入（支持 \x00ASPRESIZE:<cols>:<rows>\n 控制帧做窗口缩放），
// stdout 输出 UTF-8 + ANSI 转义序列。
package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

const (
	winptyFlagColorEscapes  = 4
	winptySpawnAutoShutdown = 1
	resizePrefix            = "\x00ASPRESIZE:"
)

type winptyAPI struct {
	dll          *syscall.DLL
	configNew    *syscall.Proc
	configFree   *syscall.Proc
	configSize   *syscall.Proc
	open         *syscall.Proc
	free         *syscall.Proc
	coninName    *syscall.Proc
	conoutName   *syscall.Proc
	spawnCfgNew  *syscall.Proc
	spawnCfgFree *syscall.Proc
	spawn        *syscall.Proc
	setSize      *syscall.Proc
	errMsg       *syscall.Proc
	errFree      *syscall.Proc
}

type ptySession struct {
	api    *winptyAPI
	wp     uintptr
	conin  *os.File
	conout *os.File
}

func loadWinpty() (*winptyAPI, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(filepath.Dir(exe), "winpty_x64.dll")
	dll, err := syscall.LoadDLL(path)
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", path, err)
	}
	a := &winptyAPI{dll: dll}
	need := map[string]**syscall.Proc{
		"winpty_config_new":              &a.configNew,
		"winpty_config_free":             &a.configFree,
		"winpty_config_set_initial_size": &a.configSize,
		"winpty_open":                    &a.open,
		"winpty_free":                    &a.free,
		"winpty_conin_name":              &a.coninName,
		"winpty_conout_name":             &a.conoutName,
		"winpty_spawn_config_new":        &a.spawnCfgNew,
		"winpty_spawn_config_free":       &a.spawnCfgFree,
		"winpty_spawn":                   &a.spawn,
		"winpty_set_size":                &a.setSize,
		"winpty_error_msg":               &a.errMsg,
		"winpty_error_free":              &a.errFree,
	}
	for name, dst := range need {
		p, err := dll.FindProc(name)
		if err != nil {
			return nil, fmt.Errorf("winpty 缺少导出 %s: %w", name, err)
		}
		*dst = p
	}
	return a, nil
}

func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	n := 0
	for n < 1<<20 {
		if *(*uint16)(unsafe.Pointer(uintptr(unsafe.Pointer(p)) + uintptr(n)*2)) == 0 {
			break
		}
		n++
	}
	if n == 0 {
		return ""
	}
	return string(utf16.Decode(unsafe.Slice(p, n)))
}

func (a *winptyAPI) lastError(errp uintptr) string {
	if errp == 0 {
		return "winpty: unknown error"
	}
	msg, _, _ := a.errMsg.Call(errp)
	text := ""
	if msg != 0 {
		text = utf16PtrToString((*uint16)(unsafe.Pointer(msg)))
	}
	a.errFree.Call(errp)
	if text == "" {
		text = "winpty: unknown error"
	}
	return text
}

func openPipe(name uintptr, access uint32) (*os.File, error) {
	path := utf16PtrToString((*uint16)(unsafe.Pointer(name)))
	if path == "" {
		return nil, fmt.Errorf("winpty 返回空管道名")
	}
	deadline := time.Now().Add(5 * time.Second)
	p, _ := syscall.UTF16PtrFromString(path)
	for {
		h, err := syscall.CreateFile(p, access, 0, nil,
			syscall.OPEN_EXISTING, 0, 0)
		if err == nil {
			return os.NewFile(uintptr(h), path), nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("打开管道 %s: %w", path, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func startPTY(cols, rows int) (*ptySession, error) {
	a, err := loadWinpty()
	if err != nil {
		return nil, err
	}
	logf("start cols=%d rows=%d", cols, rows)
	var ep uintptr
	cfg, _, _ := a.configNew.Call(winptyFlagColorEscapes, uintptr(unsafe.Pointer(&ep)))
	if cfg == 0 {
		return nil, fmt.Errorf("%s", a.lastError(ep))
	}
	a.configSize.Call(cfg, uintptr(int32(cols)), uintptr(int32(rows)))
	wp, _, _ := a.open.Call(cfg, uintptr(unsafe.Pointer(&ep)))
	a.configFree.Call(cfg)
	if wp == 0 {
		return nil, fmt.Errorf("%s", a.lastError(ep))
	}
	s := &ptySession{api: a, wp: wp}
	logf("winpty open wp=%x", wp)
	fail := func(format string, args ...any) (*ptySession, error) {
		s.close()
		return nil, fmt.Errorf(format, args...)
	}

	outName, _, _ := a.conoutName.Call(wp)
	s.conout, err = openPipe(outName, syscall.GENERIC_READ)
	if err != nil {
		return fail("%v", err)
	}
	inName, _, _ := a.coninName.Call(wp)
	s.conin, err = openPipe(inName, syscall.GENERIC_WRITE)
	if err != nil {
		return fail("%v", err)
	}
	logf("pipes connected")

	comspec := os.Getenv("ComSpec")
	if comspec == "" {
		comspec = `C:\Windows\System32\cmd.exe`
	}
	app, _ := syscall.UTF16PtrFromString(comspec)
	cmdline, _ := syscall.UTF16PtrFromString(`"` + comspec + `" /D /Q`)
	scfg, _, _ := a.spawnCfgNew.Call(winptySpawnAutoShutdown,
		uintptr(unsafe.Pointer(app)), uintptr(unsafe.Pointer(cmdline)), 0, 0,
		uintptr(unsafe.Pointer(&ep)))
	if scfg == 0 {
		return fail("%s", a.lastError(ep))
	}
	ok, _, _ := a.spawn.Call(wp, scfg, 0, 0, 0, uintptr(unsafe.Pointer(&ep)))
	a.spawnCfgFree.Call(scfg)
	if ok == 0 {
		return fail("%s", a.lastError(ep))
	}
	logf("spawned %s", comspec)
	return s, nil
}

func (s *ptySession) resize(cols, rows int) {
	var ep uintptr
	ok, _, _ := s.api.setSize.Call(s.wp, uintptr(int32(cols)), uintptr(int32(rows)),
		uintptr(unsafe.Pointer(&ep)))
	if ok == 0 {
		logf("resize %dx%d: %s", cols, rows, s.api.lastError(ep))
	}
}

func (s *ptySession) close() {
	if s.conin != nil {
		s.conin.Close()
	}
	if s.conout != nil {
		s.conout.Close()
	}
	if s.wp != 0 {
		s.api.free.Call(s.wp)
		s.wp = 0
	}
}

// pumpInput 转发输入，并拦截 resize 控制帧；返回未处理完的半帧。
func pumpInput(dst io.Writer, data []byte, resize func(cols, rows int)) []byte {
	for {
		i := bytes.Index(data, []byte(resizePrefix))
		if i < 0 {
			keep := partialPrefixLen(data)
			if len(data) > keep {
				if _, err := dst.Write(data[:len(data)-keep]); err != nil {
					return nil
				}
			}
			if keep == 0 {
				return nil
			}
			return append([]byte(nil), data[len(data)-keep:]...)
		}
		if i > 0 {
			if _, err := dst.Write(data[:i]); err != nil {
				return nil
			}
		}
		rest := data[i+len(resizePrefix):]
		j := bytes.IndexByte(rest, '\n')
		if j < 0 {
			return append([]byte(nil), data[i:]...)
		}
		parts := bytes.Split(rest[:j], []byte(":"))
		if len(parts) == 2 {
			c, e1 := strconv.Atoi(string(parts[0]))
			r, e2 := strconv.Atoi(string(parts[1]))
			if e1 == nil && e2 == nil && c >= 20 && c <= 500 && r >= 5 && r <= 200 {
				resize(c, r)
			}
		}
		data = rest[j+1:]
	}
}

func partialPrefixLen(data []byte) int {
	for k := len(resizePrefix) - 1; k > 0; k-- {
		if len(data) >= k && bytes.HasSuffix(data, []byte(resizePrefix[:k])) {
			return k
		}
	}
	return 0
}

func logf(format string, args ...any) {
	exe, _ := os.Executable()
	f, err := os.OpenFile(filepath.Join(filepath.Dir(exe), "PtyHost.log"),
		os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"),
		fmt.Sprintf(format, args...))
}

func main() {
	cols, rows := 120, 30
	if len(os.Args) > 2 {
		if v, err := strconv.Atoi(os.Args[1]); err == nil && v >= 20 && v <= 500 {
			cols = v
		}
		if v, err := strconv.Atoi(os.Args[2]); err == nil && v >= 5 && v <= 200 {
			rows = v
		}
	}
	s, err := startPTY(cols, rows)
	if err != nil {
		logf("start: %v", err)
		fmt.Printf("ASP_PTY_ERROR: %v\r\n", err)
		os.Exit(1)
	}
	defer s.close()

	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(os.Stdout, s.conout)
		close(done)
	}()

	go func() {
		buf := make([]byte, 4096)
		var pending []byte
		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 {
				pending = append(pending, buf[:n]...)
				pending = pumpInput(s.conin, pending, s.resize)
			}
			if err != nil {
				break
			}
		}
		s.conin.Close()
	}()

	<-done
}
