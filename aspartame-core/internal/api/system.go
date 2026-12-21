// system.go 是 Stage 7 的"系统信息 / 内网 / 安全信息"接口（对等 Java web 的
// SystemInfoController / IntranetController / SystemToolController）。
//
// 全部走目标端命令（经 engine.Exec → dispatcher → webshell）。
package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"aspartame/internal/engine"
	"aspartame/internal/engine/intranet"
	"aspartame/internal/engine/sysinfo"
	"aspartame/internal/engine/systool"
	"aspartame/internal/model"
)

type sysRequest struct {
	Name        string `json:"name"`
	Targets     string `json:"targets"`
	PingTargets string `json:"pingTargets"`
	DNSTargets  string `json:"dnsTargets"`
	Segment     string `json:"segment"`
	IP          string `json:"ip"`
}

func (s *Server) toolReady(w http.ResponseWriter) bool {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return false
	}
	if s.engine == nil {
		writeError(w, http.StatusServiceUnavailable, "no_engine", "引擎未初始化")
		return false
	}
	return true
}

func decodeSysRequest(w http.ResponseWriter, r *http.Request) (*sysRequest, bool) {
	var req sysRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return nil, false
	}
	return &req, true
}

// sysRun 把 engine.Exec 收窄成 sysinfo.RunFn（raw 非空时原文直发）。
func (s *Server) sysRun(card *model.Card, timeout time.Duration) sysinfo.RunFn {
	return func(ctx context.Context, cmd, raw string) (string, bool) {
		resp := s.engine.Exec(ctx, card, cmd, engine.ExecOptions{Timeout: timeout, RawPayload: raw})
		if resp == nil || !resp.OK {
			return "", false
		}
		return resp.Body, true
	}
}

// toolRunner 收窄成 intranet.Runner / systool 的 run 函数。
func (s *Server) toolRunner(card *model.Card, timeout time.Duration) func(ctx context.Context, cmd string) string {
	run := s.sysRun(card, timeout)
	return func(ctx context.Context, cmd string) string {
		out, ok := run(ctx, cmd, "")
		if !ok {
			return ""
		}
		return out
	}
}

func splitTargets(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// ---- 系统信息 / 出网探测 ----

// handleSysinfo 处理 POST /api/sysinfo。
func (s *Server) handleSysinfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	req, ok := decodeSysRequest(w, r)
	if !ok {
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	// Windows 目标要跑 systeminfo，慢机器可能十几秒；给足超时。
	ctx, cancel := context.WithTimeout(r.Context(), 55*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, sysinfo.Fetch(ctx, card, s.sysRun(card, 50*time.Second)))
}

// handlePingTest 处理 POST /api/ping-test（目标端出网连通性；一次请求打完所有目标）。
func (s *Server) handlePingTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	req, ok := decodeSysRequest(w, r)
	if !ok {
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	targets := splitTargets(req.Targets)
	if len(targets) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "reachable": false, "message": "目标不能为空"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, sysinfo.Ping(ctx, card, s.sysRun(card, 45*time.Second), targets))
}

// handleDNSTest 处理 POST /api/dns-test（目标端域名解析；一次请求打完所有目标）。
func (s *Server) handleDNSTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	req, ok := decodeSysRequest(w, r)
	if !ok {
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	targets := splitTargets(req.Targets)
	if len(targets) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "reachable": false, "message": "目标不能为空"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, sysinfo.DNS(ctx, card, s.sysRun(card, 45*time.Second), targets))
}

// handleEgressTest 处理 POST /api/egress-test：
// 连通性 + DNS 打包进同一个目标端请求（最少 HTTP 包），一次返回两侧结果。
func (s *Server) handleEgressTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	req, ok := decodeSysRequest(w, r)
	if !ok {
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	pingTargets := splitTargets(req.PingTargets)
	dnsTargets := splitTargets(req.DNSTargets)
	if len(pingTargets) == 0 && len(dnsTargets) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "目标不能为空"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	ping, dns := sysinfo.EgressProbe(ctx, card, s.sysRun(card, 45*time.Second), pingTargets, dnsTargets)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "ping": ping, "dns": dns})
}

// ---- 内网扫描 ----

// handleIntranetScan 处理 POST /api/intranet/scan。
func (s *Server) handleIntranetScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	req, ok := decodeSysRequest(w, r)
	if !ok {
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	if strings.TrimSpace(req.Segment) == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "网段不能为空"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	hosts, err := intranet.Scan(ctx, s.toolRunner(card, 6*time.Second), s.ensureCardOS(ctx, card).IsWindows(), req.Segment)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error(), "hosts": []any{}})
		return
	}
	if hosts == nil {
		hosts = []intranet.Host{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"hosts":   hosts,
		"message": "扫描完成，发现 " + strconv.Itoa(len(hosts)) + " 台存活主机",
	})
}

// handleIntranetPorts 处理 POST /api/intranet/ports。
func (s *Server) handleIntranetPorts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	req, ok := decodeSysRequest(w, r)
	if !ok {
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	if strings.TrimSpace(req.IP) == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "IP不能为空"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	ports := intranet.Ports(ctx, s.toolRunner(card, 6*time.Second), s.ensureCardOS(ctx, card).IsWindows(), req.IP)
	if ports == nil {
		ports = []int{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success":   true,
		"ip":        req.IP,
		"openPorts": ports,
		"message":   "端口扫描完成，开放 " + strconv.Itoa(len(ports)) + " 个端口",
	})
}

// handleDiscoverSegments 处理 POST /api/intranet/discover-segments。
func (s *Server) handleDiscoverSegments(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	req, ok := decodeSysRequest(w, r)
	if !ok {
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	segments, msg := intranet.DiscoverSegments(ctx, s.toolRunner(card, 10*time.Second), s.ensureCardOS(ctx, card).IsWindows())
	if segments == nil {
		segments = []intranet.Segment{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "segments": segments, "message": msg})
}

// ---- 安全信息 ----

// procCacheEntry 是进程列表的短缓存（杀软/进程面板共享）。
type procCacheEntry struct {
	procs []systool.ProcessInfo
	raw   string
	at    time.Time
}

const procCacheTTL = 20 * time.Second

// cachedProcessList 取进程列表；同一卡片 20s 内复用，避免杀软识别与进程面板各跑一次。
func (s *Server) cachedProcessList(ctx context.Context, card *model.Card, run func(context.Context, string) string, isWindows bool) ([]systool.ProcessInfo, string) {
	s.procMu.Lock()
	if e, ok := s.procCache[card.Name]; ok && time.Since(e.at) < procCacheTTL {
		s.procMu.Unlock()
		return e.procs, e.raw
	}
	s.procMu.Unlock()
	procs, raw := systool.ProcessList(ctx, run, isWindows)
	if len(procs) > 0 {
		s.procMu.Lock()
		if s.procCache == nil {
			s.procCache = map[string]procCacheEntry{}
		}
		s.procCache[card.Name] = procCacheEntry{procs: procs, raw: raw, at: time.Now()}
		s.procMu.Unlock()
	}
	return procs, raw
}

// handleAVDetect 处理 POST /api/av-detect。
func (s *Server) handleAVDetect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	req, ok := decodeSysRequest(w, r)
	if !ok {
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	procs, raw := s.cachedProcessList(ctx, card, s.toolRunner(card, 20*time.Second), s.ensureCardOS(ctx, card).IsWindows())
	detected, raw := systool.DetectAVFrom(procs, raw)
	if strings.TrimSpace(raw) == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "无法获取进程列表"})
		return
	}
	if detected == nil {
		detected = []systool.AVInfo{}
	}
	msg := "未检测到杀软"
	if len(detected) > 0 {
		msg = "检测到 " + strconv.Itoa(len(detected)) + " 个杀软"
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "detected": detected, "message": msg})
}

// handleProcessList 处理 POST /api/process-list。
func (s *Server) handleProcessList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	req, ok := decodeSysRequest(w, r)
	if !ok {
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	procs, raw := s.cachedProcessList(ctx, card, s.toolRunner(card, 20*time.Second), s.ensureCardOS(ctx, card).IsWindows())
	if strings.TrimSpace(raw) == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "无法获取进程列表"})
		return
	}
	if procs == nil {
		procs = []systool.ProcessInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "processes": procs, "raw": raw})
}

// handleNetstat 处理 POST /api/netstat。
func (s *Server) handleNetstat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	req, ok := decodeSysRequest(w, r)
	if !ok {
		return
	}
	card := s.cardByNameOS(w, r, req.Name)
	if card == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	run := s.toolRunner(card, 20*time.Second)
	isWindows := s.ensureCardOS(ctx, card).IsWindows()
	sections := systool.NetstatSections(ctx, run, isWindows)
	writeJSON(w, http.StatusOK, map[string]any{
		"success":  true,
		"output":   systool.NetstatText(sections),
		"sections": sections,
	})
}
