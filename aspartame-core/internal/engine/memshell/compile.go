package memshell

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// locateJavac 查找本机 JDK 编译器（与 encryptor 的查找顺序一致）：
// ASPARTAME_JAVAC → JAVA_HOME/bin/javac → PATH。
func locateJavac() (string, error) {
	if v := strings.Trim(strings.TrimSpace(os.Getenv("ASPARTAME_JAVAC")), `"'`); v != "" {
		if fi, err := os.Stat(v); err != nil || fi.IsDir() {
			return "", fmt.Errorf("ASPARTAME_JAVAC 指向的 javac 不存在: %s", v)
		}
		return v, nil
	}
	if home := strings.Trim(strings.TrimSpace(os.Getenv("JAVA_HOME")), `"'`); home != "" {
		p := filepath.Join(home, "bin", javacExeName())
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
	}
	if p, err := exec.LookPath(javacExeName()); err == nil {
		return p, nil
	}
	if p, err := exec.LookPath("javac"); err == nil {
		return p, nil
	}
	return "", errors.New("未找到本机 javac（可设置 JAVA_HOME / ASPARTAME_JAVAC）")
}

func javacExeName() string {
	if runtime.GOOS == "windows" {
		return "javac.exe"
	}
	return "javac"
}

// compileHost 用桩源码把内存马宿主类编译成字节码；本机没有 javac 时返回 ok=false，
// 由调用方改走“目标端 ToolProvider 编译”的注入器。
func compileHost(sourcePath string, className, source string) (classBytes []byte, ok bool, err error) {
	javac, lerr := locateJavac()
	if lerr != nil {
		return nil, false, nil
	}
	work, werr := os.MkdirTemp("", "aspartame-memshell-*")
	if werr != nil {
		return nil, true, werr
	}
	defer os.RemoveAll(work)

	srcDir := filepath.Join(work, "src")
	classDir := filepath.Join(work, "classes")
	if err := os.MkdirAll(classDir, 0o755); err != nil {
		return nil, true, err
	}
	files := make([]string, 0, len(compileStubs)+1)
	mainPath := filepath.Join(srcDir, sourcePath)
	if err := os.MkdirAll(filepath.Dir(mainPath), 0o755); err != nil {
		return nil, true, err
	}
	if err := os.WriteFile(mainPath, []byte(source), 0o644); err != nil {
		return nil, true, err
	}
	files = append(files, mainPath)
	for p, body := range compileStubs {
		full := filepath.Join(srcDir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return nil, true, err
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			return nil, true, err
		}
		files = append(files, full)
	}

	flagSets := [][]string{
		{"-J-Duser.language=en", "-encoding", "UTF-8", "-source", "8", "-target", "8", "-proc:none"},
		{"-J-Duser.language=en", "-encoding", "UTF-8", "--release", "8", "-proc:none"},
		{"-J-Duser.language=en", "-encoding", "UTF-8", "-proc:none"},
	}
	var lastOut string
	rel := func(p string) string {
		if r, err := filepath.Rel(work, p); err == nil {
			return r
		}
		return p
	}
	for _, flags := range flagSets {
		args := append([]string{}, flags...)
		args = append(args, "-d", rel(classDir))
		for _, f := range files {
			args = append(args, rel(f))
		}
		out, cerr := runJavac(javac, work, args...)
		lastOut = out
		if cerr != nil {
			continue
		}
		b, rerr := os.ReadFile(filepath.Join(classDir, className+".class"))
		if rerr != nil {
			return nil, true, fmt.Errorf("javac 成功但未生成 %s.class: %w", className, rerr)
		}
		if len(b) < 4 || b[0] != 0xca || b[1] != 0xfe || b[2] != 0xba || b[3] != 0xbe {
			return nil, true, errors.New("javac 输出不是有效的 class 文件")
		}
		return b, true, nil
	}
	return nil, true, fmt.Errorf("内存马宿主类编译失败: %s", compactOutput(lastOut))
}

func runJavac(javac, dir string, args ...string) (string, error) {
	cmd := exec.Command(javac, args...)
	cmd.Dir = dir
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

func compactOutput(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "编译器无输出"
	}
	lines := strings.Split(s, "\n")
	if len(lines) > 8 {
		lines = lines[:8]
	}
	out := strings.Join(lines, " | ")
	if len(out) > 600 {
		out = out[:600] + "..."
	}
	return out
}
