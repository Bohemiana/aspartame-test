// Package systool 是安全信息业务（对等 web SystemToolController + GUI AVPanel/ProcessPanel/NetConnPanel）：
// 杀软识别（auto.json 特征库）、进程列表（跨平台进程库 + 杀软标记）、网络连接（按 OS 分段）。
//
// 与 Java 的差异（有意，见 stage7 计划 §3）：ps aux 解析修正（Java web 把 USER 当 pid）。
package systool

import (
	"context"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"sort"
	"strings"

	"aspartame/internal/assets"
	"aspartame/internal/engine/batch"
)

//go:embed auto.json
var autoJSON []byte

// AVSignature 是 auto.json 里的一条杀软特征。
type AVSignature struct {
	Processes []string `json:"processes"`
	URL       string   `json:"url"`
}

// Signatures 是完整特征库（键 = 杀软名）。
var Signatures = loadSignatures()

func loadSignatures() map[string]AVSignature {
	out := map[string]AVSignature{}
	if err := json.Unmarshal(autoJSON, &out); err != nil {
		return map[string]AVSignature{}
	}
	return out
}

// ProcessInfo 是一个进程（含杀软标记与跨平台进程库的显示名/颜色；对等 Java ProcessInfo）。
type ProcessInfo struct {
	Name          string `json:"name"`
	DisplayName   string `json:"displayName"`
	DisplayNameEn string `json:"displayNameEn"`
	PID           string `json:"pid"`
	Category      string `json:"category,omitempty"`
	Tag           string `json:"tag"`
	IsAV          bool   `json:"isAV"`
	AntivirusName string `json:"antivirusName"`

	// Unknown 仅用于过滤：跨平台进程库未命中且不是杀软（对齐 Java 的"未知进程不展示"）。
	Unknown bool `json:"-"`
}

// AVInfo 是检测到的一个杀软（对等 Java AntivirusInfo）。
type AVInfo struct {
	Name      string   `json:"name"`
	Processes []string `json:"processes"`
	URL       string   `json:"url"`
}

// processEntry 是 cross_platform_software_processes.json 的一条（按进程名索引）。
type processEntry struct {
	NameCN   string
	NameEN   string
	Category string
	Color    string
}

// processDB 按目标 OS（windows/linux）索引跨平台进程库。读不到时为空，不影响其它功能。
var processDB = loadProcessDB()

func loadProcessDB() map[string]map[string]processEntry {
	out := map[string]map[string]processEntry{"windows": {}, "linux": {}}
	data, err := assets.ReadAV("cross_platform_software_processes.json")
	if err != nil {
		return out
	}
	var root map[string]map[string]struct {
		EN        string   `json:"en"`
		Cat       string   `json:"cat"`
		Color     string   `json:"color"`
		Processes []string `json:"processes"`
	}
	if err := json.Unmarshal(data, &root); err != nil {
		return out
	}
	for osKey, entries := range root {
		key := strings.ToLower(osKey)
		if key == "mac" || key == "macos" || key == "darwin" {
			key = "linux" // Go 版当前只区分 Windows/Linux；macOS 目标按 Unix 处理
		}
		target, ok := out[key]
		if !ok {
			continue
		}
		for nameCN, e := range entries {
			entry := processEntry{NameCN: nameCN, NameEN: e.EN, Category: e.Cat, Color: e.Color}
			if entry.NameEN == "" {
				entry.NameEN = nameCN
			}
			if entry.Color == "" {
				entry.Color = "none"
			}
			for _, proc := range e.Processes {
				if proc == "" {
					continue
				}
				target[strings.ToLower(proc)] = entry
			}
		}
	}
	// 共享 JSON 的 Linux 段很小；补充内置 Linux 常用进程库（不覆盖 JSON 已有项）。
	mergeLinuxProcessCatalog(out)
	return out
}

// matchProcess 按目标 OS 在跨平台进程库里查（对等 Java ProcessMatcher.match：
// 大小写不敏感、.exe 容错、路径 basename 容错）。
func matchProcess(raw string, isWindows bool) (processEntry, bool) {
	normalized := strings.ToLower(cleanProcessName(raw))
	if normalized == "" {
		return processEntry{}, false
	}
	osKey := "linux"
	if isWindows {
		osKey = "windows"
	}
	db := processDB[osKey]
	if len(db) == 0 {
		return processEntry{}, false
	}
	candidates := []string{normalized}
	if strings.HasSuffix(normalized, ".exe") {
		candidates = append(candidates, strings.TrimSuffix(normalized, ".exe"))
	} else {
		candidates = append(candidates, normalized+".exe")
	}
	if i := strings.LastIndexAny(normalized, `/\`); i >= 0 && i+1 < len(normalized) {
		base := normalized[i+1:]
		candidates = append(candidates, base)
		if strings.HasSuffix(base, ".exe") {
			candidates = append(candidates, strings.TrimSuffix(base, ".exe"))
		} else {
			candidates = append(candidates, base+".exe")
		}
	}
	for _, cand := range candidates {
		if e, ok := db[cand]; ok {
			return e, true
		}
	}
	// Linux 的 comm 字段最多 15 字节，会把 systemd-journald / networkd-dispatcher
	// 截成 systemd-journal / networkd-dispat。对 Linux 做一次“前缀唯一匹配”兜底。
	if !isWindows {
		for _, cand := range candidates {
			if len(cand) < 8 {
				continue
			}
			var bestKey string
			var best processEntry
			found := false
			for key, e := range db {
				if len(key) > len(cand) && len(key)-len(cand) <= 3 && strings.HasPrefix(key, cand) {
					if !found || key < bestKey {
						bestKey, best, found = key, e, true
					}
				}
			}
			if found {
				return best, true
			}
		}
	}
	return processEntry{}, false
}

// ProcessList 取目标进程列表（返回解析结果与原始输出）。
//
// 对齐 Java AntivirusDetector.getAllProcessesWithDetection：
// 只保留跨平台进程库命中的进程 + 杀软进程；未知进程过滤掉。
func ProcessList(ctx context.Context, run func(ctx context.Context, cmd string) string, isWindows bool) ([]ProcessInfo, string) {
	for _, cmd := range processCommands(isWindows) {
		out := run(ctx, cmd)
		if strings.TrimSpace(out) == "" {
			continue
		}
		procs := enrichProcesses(ParseProcessList(out), isWindows)
		if len(procs) > 0 {
			return procs, out
		}
	}
	return nil, ""
}

func processCommands(isWindows bool) []string {
	if isWindows {
		return []string{"tasklist /fo CSV /nh", "wmic process get name,pid"}
	}
	return []string{
		// 优先拿 comm（进程名）而不是 ps aux 的整段 COMMAND，避免 `nginx:`、
		// `/usr/bin/php-fpm: master process` 这类带参数/冒号的名称影响识别。
		"ps -eo pid=,comm=,args=",
		"ps -eo pid=,comm=",
		"ps aux --no-headers",
		"ps -e -o comm,pid",
	}
}

// ParseProcessList 解析 tasklist CSV / ps -eo pid=,comm=,args= / ps aux / ps -e -o comm,pid 输出。
//
// 只解析，不做跨平台库过滤。Linux 的 ps aux 行里如果命令参数带双引号（例如
// `php -r "..."`），不能按 Windows CSV 处理；这里只把“以引号开头”的行当 CSV。
func ParseProcessList(raw string) []ProcessInfo {
	avMap := avProcessIndex()
	var out []ProcessInfo
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var name, pid string
		if strings.HasPrefix(line, `"`) {
			// Windows tasklist /fo CSV /nh；wmic 输出不带引号，走下面的空格分支。
			rec, err := csv.NewReader(strings.NewReader(line)).Read()
			if err != nil || len(rec) < 2 {
				continue
			}
			name, pid = strings.TrimSpace(rec[0]), strings.TrimSpace(rec[1])
		} else {
			fields := strings.Fields(line)
			switch {
			case len(fields) >= 2 && isNumeric(fields[0]) && !isNumeric(fields[1]):
				// ps -eo pid=,comm=,args= / ps -eo pid=,comm=
				pid, name = fields[0], fields[1]
			case len(fields) >= 11 && isNumeric(fields[1]):
				// ps aux：USER PID ... COMMAND（第 11 列起）
				pid, name = fields[1], fields[10]
			case len(fields) == 2:
				// ps -e -o comm,pid；也兼容 pid,comm 顺序
				if isNumeric(fields[0]) {
					pid, name = fields[0], fields[1]
				} else {
					name, pid = fields[0], fields[1]
				}
			case len(fields) > 2 && isNumeric(fields[1]):
				// 兜底：PID 在第 2 列，命令取最后一列
				pid, name = fields[1], fields[len(fields)-1]
			default:
				continue
			}
		}
		if name == "" || pid == "" || !isNumeric(pid) {
			continue
		}
		key := strings.ToLower(name) + "_" + pid
		if seen[key] {
			continue
		}
		seen[key] = true
		isAV, avName := matchAV(name, avMap)
		out = append(out, ProcessInfo{Name: name, PID: pid, IsAV: isAV, AntivirusName: avName})
	}
	return out
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// enrichProcesses 补显示名/分类/颜色，最后按颜色优先级排序。
//
// 显示名一律使用原始进程名（不翻译成中文名）；分类/颜色/杀软标记仍按共享进程库匹配。
// 所有进程都保留：共享进程库没收录的进程同样显示原始进程名（分类 other）。
// 早先按 Java 语义在 Windows 上过滤未知进程，结果 tasklist 里大部分进程
// 被丢掉，用户看到的进程列表不完整。
func enrichProcesses(procs []ProcessInfo, isWindows bool) []ProcessInfo {
	out := make([]ProcessInfo, 0, len(procs))
	for _, p := range procs {
		raw := displayProcessName(p.Name)
		matched, ok := matchProcess(p.Name, isWindows)
		if ok {
			p.DisplayName = raw
			p.DisplayNameEn = raw
			p.Category = matched.Category
			if !p.IsAV {
				p.Tag = normalizeColor(matched.Color)
			}
		} else if p.IsAV {
			p.DisplayName = raw
			p.DisplayNameEn = raw
		} else {
			p.DisplayName = raw
			p.DisplayNameEn = raw
			p.Category = "other"
		}
		if p.IsAV {
			p.Tag = "red"
		}
		if p.Tag == "" {
			p.Tag = "none"
		}
		p.Unknown = !ok && !p.IsAV
		out = append(out, p)
	}
	sortProcesses(out)
	return out
}

// cleanProcessName 去掉 ps 输出里常见的尾部冒号（如 `nginx:`），
// 便于跨平台进程库按 `nginx` 匹配；不改变原始 Name，仅用于匹配。
func cleanProcessName(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), ":")
}

// displayProcessName 把 `/usr/sbin/nginx` 之类的路径压成 `nginx`；
// 内核线程 `[kworker/0:1]` 保持原样，避免把斜杠当路径分隔符。
func displayProcessName(raw string) string {
	name := cleanProcessName(raw)
	if name == "" || strings.HasPrefix(name, "[") {
		return name
	}
	if i := strings.LastIndexAny(name, `/\`); i >= 0 && i+1 < len(name) {
		return name[i+1:]
	}
	return name
}

func normalizeColor(color string) string {
	switch strings.ToLower(strings.TrimSpace(color)) {
	case "red", "yellow", "blue":
		return strings.ToLower(strings.TrimSpace(color))
	default:
		return "none"
	}
}

// processPriority 对齐 Java ProcessPanel：杀软/红 > 黄 > 蓝 > 普通。
func processPriority(p ProcessInfo) int {
	if p.IsAV || p.Tag == "red" {
		return 0
	}
	switch p.Tag {
	case "yellow":
		return 1
	case "blue":
		return 2
	default:
		return 3
	}
}

func sortProcesses(procs []ProcessInfo) {
	sort.SliceStable(procs, func(i, j int) bool {
		pi, pj := processPriority(procs[i]), processPriority(procs[j])
		if pi != pj {
			return pi < pj
		}
		return false // 同优先级保持目标端原始顺序（对齐 Java 的稳定排序）
	})
}

// linuxAVProcessAliases 是 Linux 上常见杀软/EDR 的进程名补充。
// auto.json 主要收录 Windows 的 .exe，Linux 原生进程名（clamd、falcon-sensor…）
// 需要单独映射；键必须与 Signatures 中的杀软名一致，缺失的键会被忽略。
var linuxAVProcessAliases = map[string][]string{
	"ClamAV":                 {"clamd", "clamav-daemon", "clamav-freshclam", "freshclam"},
	"Sophos AV":              {"savd", "sav-protect", "sophos-savd"},
	"DrWeb":                  {"drwebd"},
	"Kaspersky(卡巴斯基)":        {"kav", "kavd", "kesl"},
	"ESET-NOD32":             {"esets_daemon", "esets", "ecls"},
	"Avast":                  {"avast", "avastd"},
	"AVG":                    {"avgd"},
	"Trend Micro（趋势科技）":      {"ds_agent", "tmccsf", "tmlisten"},
	"SentinelOne(哨兵一号)":      {"sentinelone", "sentinel-agent", "sentinelagent"},
	"CrowdStrike Falcon(猎鹰)": {"falcon-sensor", "falconctl"},
	"阿里云盾":                   {"aliyundun", "aliyundunupdate", "aegis_client", "aegis_update"},
	"腾讯系监控":                  {"yunjing", "barad_agent", "secu-tcs-agent", "stargate"},
	"深信服EDR":                 {"sangfor_edr", "sfagent"},
	"zabbix agen端":           {"zabbix_agentd"},
}

// avProcessIndex 特征库反查：进程小写 → 杀软名（按杀软名字典序，先到先得——确定性）。
func avProcessIndex() map[string]string {
	m := map[string]string{}
	for _, name := range sortedSigNames() {
		for _, p := range Signatures[name].Processes {
			key := strings.ToLower(cleanProcessName(p))
			if key == "" {
				continue
			}
			if _, exists := m[key]; !exists {
				m[key] = name
			}
		}
	}
	// 补充 Linux 原生进程名；已有精确特征优先，避免覆盖 auto.json 的结果。
	for _, name := range sortedSigNames() {
		for _, p := range linuxAVProcessAliases[name] {
			key := strings.ToLower(cleanProcessName(p))
			if key == "" {
				continue
			}
			if _, exists := m[key]; !exists {
				m[key] = name
			}
		}
	}
	return m
}

// sortedSigNames 返回按字典序排序的杀软名（确定性输出）。
func sortedSigNames() []string {
	names := make([]string, 0, len(Signatures))
	for n := range Signatures {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// matchAV 判定单个进程名是否杀软（对等 Java：精确 / +.exe / -.exe / Linux 路径包含；
// Go 版额外支持"取 basename 再匹配"，覆盖 ps aux 输出全路径的情形）。
func matchAV(processName string, avMap map[string]string) (bool, string) {
	lower := strings.ToLower(cleanProcessName(processName))
	base := lower
	if i := strings.LastIndexAny(lower, `/\`); i >= 0 {
		base = lower[i+1:]
	}
	for _, cand := range []string{lower, base, base + ".exe", strings.TrimSuffix(base, ".exe")} {
		if n, ok := avMap[cand]; ok {
			return true, n
		}
	}
	for sig, name := range avMap {
		if strings.HasPrefix(sig, "/") && strings.Contains(lower, sig) {
			return true, name
		}
	}
	return false, ""
}

// DetectAV 检测目标上的杀软（基于进程级精确匹配，按杀软名分组）。
//
// 与 Java 的差异（有意）：Java 用"整段进程文本 contains 特征"匹配，会把 /sbin/init 命中
// "init.exe" 之类的噪声；Go 版复用进程级匹配（精确 / basename / .exe 变体），结果更准。
func DetectAV(ctx context.Context, run func(ctx context.Context, cmd string) string, isWindows bool) ([]AVInfo, string) {
	procs, raw := ProcessList(ctx, run, isWindows)
	return DetectAVFrom(procs, raw)
}

// DetectAVFrom 从已有进程列表推导杀软（与进程面板共享同一次进程枚举结果）。
func DetectAVFrom(procs []ProcessInfo, raw string) ([]AVInfo, string) {
	if len(procs) == 0 {
		return nil, raw
	}
	group := map[string][]string{}
	var order []string
	for _, p := range procs {
		if !p.IsAV {
			continue
		}
		if _, ok := group[p.AntivirusName]; !ok {
			order = append(order, p.AntivirusName)
		}
		group[p.AntivirusName] = append(group[p.AntivirusName], p.Name)
	}
	sort.Strings(order)
	var out []AVInfo
	for _, name := range order {
		out = append(out, AVInfo{Name: name, Processes: group[name], URL: Signatures[name].URL})
	}
	return out, raw
}

// NetstatSection 是一段网络信息（标题 + 目标端输出）。
type NetstatSection struct {
	Title  string `json:"title"`
	Output string `json:"output"`
}

// NetstatSections 按目标 OS 分段取网络信息（对等 Java NetConnPanel：Windows 7 段 / Linux 6 段）。
// 所有分段命令拼成一条隧道命令一次执行（单包），按 marker 切分输出。
func NetstatSections(ctx context.Context, run func(ctx context.Context, cmd string) string, isWindows bool) []NetstatSection {
	type def struct{ title, cmd, empty string }
	var defs []def
	if isWindows {
		defs = []def{
			{"网络接口信息", "ipconfig /all", "无法获取网络接口信息"},
			{"监听端口", `netstat -an | findstr LISTENING || powershell -Command "Get-NetTCPConnection -State Listen | Format-Table -AutoSize"`, "无法获取端口信息"},
			{"活动连接", `netstat -an | findstr ESTABLISHED || powershell -Command "Get-NetTCPConnection -State Established | Format-Table -AutoSize"`, "无活动连接或无法获取"},
			{"路由表", "route print", ""},
			{"DNS配置", `ipconfig /all | findstr /i dns || powershell -Command "Get-DnsClientServerAddress | Format-Table -AutoSize"`, ""},
			{"ARP表", "arp -a", ""},
			{"网络适配器", `wmic nic where "NetEnabled=true" get Name,MACAddress,Speed /format:list || powershell -Command "Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | Format-Table -AutoSize"`, ""},
		}
	} else {
		defs = []def{
			{"网络接口信息", "ip addr show 2>/dev/null || ifconfig -a 2>/dev/null || hostname -I 2>/dev/null", "无法获取网络接口信息"},
			{"监听端口", "netstat -tulpn 2>/dev/null || ss -tulpn 2>/dev/null || (netstat -an 2>/dev/null | grep LISTEN)", "无法获取端口信息"},
			{"活动连接", "(netstat -an 2>/dev/null | grep ESTABLISHED) || (ss -tn 2>/dev/null | grep ESTABLISHED)", "无活动连接或无法获取"},
			{"路由表", "ip route 2>/dev/null || route -n 2>/dev/null || netstat -rn 2>/dev/null", ""},
			{"DNS配置", "cat /etc/resolv.conf 2>/dev/null", ""},
			{"ARP表", "arp -a 2>/dev/null || ip neigh show 2>/dev/null", ""},
		}
	}
	cmds := make([]string, len(defs))
	for i, d := range defs {
		cmds[i] = d.cmd
	}
	// 极简容器可能没有 netstat/ss/ip/arp；追加只读 /proc/net 兜底。
	// 只读取固定文件，不遍历目录，也不会触发全盘扫描。
	if !isWindows {
		cmds = append(cmds,
			"cat /proc/net/tcp /proc/net/tcp6 2>/dev/null",
			"cat /proc/net/dev 2>/dev/null",
			"cat /proc/net/route 2>/dev/null",
			"cat /proc/net/arp 2>/dev/null",
		)
	}
	outs := batch.Run(ctx, run, isWindows, cmds)
	sections := make([]NetstatSection, len(defs))
	for i, d := range defs {
		out := outs[i]
		if !isWindows && strings.TrimSpace(out) == "" && len(outs) > len(defs) {
			procTCP, procDev := outs[len(defs)], outs[len(defs)+1]
			procRoute, procARP := outs[len(defs)+2], outs[len(defs)+3]
			switch i {
			case 0:
				out = withProcSource(formatProcNetDev(procDev), "/proc/net/dev")
			case 1:
				out = withProcSource(formatProcNetTCP(procTCP, true), "/proc/net/tcp")
			case 2:
				out = withProcSource(formatProcNetTCP(procTCP, false), "/proc/net/tcp")
			case 3:
				out = withProcSource(formatProcNetRoute(procRoute), "/proc/net/route")
			case 5:
				arp := strings.TrimSpace(procARP)
				if arp != "" {
					out = arp + "\n（来源：/proc/net/arp）"
				}
			}
		}
		if out == "" {
			out = d.empty
			if out == "" {
				out = "（无输出）"
			}
		}
		sections[i] = NetstatSection{Title: d.title, Output: out}
	}
	return sections
}

// withProcSource 给 /proc/net 兜底输出加来源说明；没有可用内容时返回空串。
func withProcSource(out, source string) string {
	if strings.TrimSpace(out) == "" {
		return ""
	}
	return out + "\n（来源：" + source + "；目标未安装 netstat/ss 等命令）"
}

// Netstat 返回 Java 同款的单段文本（兼容旧调用方/剪贴板复制）。
func Netstat(ctx context.Context, run func(ctx context.Context, cmd string) string, isWindows bool) string {
	return NetstatText(NetstatSections(ctx, run, isWindows))
}

// NetstatText 把分段结果拼成 Java 同款文本（标题行 ========== 标题 ==========）。
func NetstatText(sections []NetstatSection) string {
	parts := make([]string, 0, len(sections))
	for _, s := range sections {
		parts = append(parts, "========== "+s.Title+" ==========\n"+s.Output)
	}
	return strings.Join(parts, "\n\n") + "\n"
}
