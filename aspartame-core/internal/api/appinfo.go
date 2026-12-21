package api

import (
	"net"
	"net/http"
	"os"
	"runtime"
	"time"
)

// appInfoResponse 是 GET /api/info 的响应：Aspartame 进程与宿主机器的真实信息。
//
// 注意：这是「本机 / 运行信息」，不是远端 webshell 的系统信息——后者走 /api/sysinfo。
// 之前前端用离线假数据渲染这个页面，看起来像远端主机，实际全是演示值；现在改成真实数据。
type appInfoResponse struct {
	Version       string   `json:"version"`
	Commit        string   `json:"commit"`
	Date          string   `json:"date"`
	Go            string   `json:"go"`
	OS            string   `json:"os"`
	Arch          string   `json:"arch"`
	PID           int      `json:"pid"`
	UptimeSec     int64    `json:"uptimeSec"`
	StartedAt     string   `json:"startedAt"`
	DataDir       string   `json:"dataDir"`
	DBPath        string   `json:"dbPath"`
	DBBytes       int64    `json:"dbBytes"`
	Goroutines    int      `json:"goroutines"`
	MemAllocBytes uint64   `json:"memAllocBytes"`
	MemSysBytes   uint64   `json:"memSysBytes"`
	NumCPU        int      `json:"numCpu"`
	Hostname      string   `json:"hostname"`
	User          string   `json:"user"`
	IPs           []string `json:"ips"`
	// LocalTerminal 表示本机终端是否已通过启动参数开启（只读能力位）。
	LocalTerminal bool `json:"localTerminal"`
	// DesktopWindow 表示桌面壳可驱动原生窗口（前端据此显示最小化/最大化/关闭按钮）。
	DesktopWindow bool `json:"desktopWindow"`
}

// handleAppInfo 处理 GET /api/info（本机与运行信息）。
func (s *Server) handleAppInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	host, _ := os.Hostname()
	info := appInfoResponse{
		Version:       s.opts.Version,
		Commit:        s.opts.Commit,
		Date:          s.opts.Date,
		Go:            runtime.Version(),
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		PID:           os.Getpid(),
		UptimeSec:     int64(time.Since(s.started).Seconds()),
		StartedAt:     s.started.Format(time.RFC3339),
		DataDir:       s.opts.DataDir,
		Goroutines:    runtime.NumGoroutine(),
		MemAllocBytes: ms.Alloc,
		MemSysBytes:   ms.Sys,
		NumCPU:        runtime.NumCPU(),
		Hostname:      host,
		User:          firstEnv("USERNAME", "USER", "LOGNAME"),
		IPs:           localIPv4s(),
		LocalTerminal: s.opts.EnableLocalTerminal,
		DesktopWindow: s.windowAvailable(),
	}
	if s.store != nil {
		info.DBPath = s.store.Path()
		info.DBBytes = dbFileSize(info.DBPath)
	}
	writeJSON(w, http.StatusOK, info)
}

// firstEnv 返回第一个非空环境变量（跨 Windows/Unix 取当前用户）。
func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}

// dbFileSize 统计 SQLite 主库 + WAL + SHM 的总大小（WAL 模式下主库文件不一定是全部数据）。
func dbFileSize(path string) int64 {
	var total int64
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if st, err := os.Stat(p); err == nil {
			total += st.Size()
		}
	}
	return total
}

// localIPv4s 列出本机启用中、非回环网卡的 IPv4 地址（去重、跳过 169.254 链路本地）。
func localIPv4s() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, 4)
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipNet.IP.To4()
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || seen[ip.String()] {
				continue
			}
			seen[ip.String()] = true
			out = append(out, ip.String())
		}
	}
	return out
}
