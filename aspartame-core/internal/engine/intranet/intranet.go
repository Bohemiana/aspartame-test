// Package intranet 是内网扫描业务（对等 web IntranetController + IntranetScanUtils +
// IntranetDiscoveryService；移植自 GUI IntranetIpScanner / IntranetSegmentDiscovery）：
// 存活探测（TTL/OS 指纹）、端口扫描（20 常用端口）、网段自动发现（IP/ARP/路由/DNS 四步聚合）。
package intranet

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"aspartame/internal/engine/batch"
)

// Runner 是执行抽象（失败返回空串）。
type Runner func(ctx context.Context, cmd string) string

// CommonPorts 是 20 个常用端口（与 GUI/Java 一致）。
var CommonPorts = []int{21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 3306, 3389, 5432, 5900, 8080, 8443}

// batchSize 是并发批大小（与 GUI 一致的 20）。
const batchSize = 20

// Host 是一台存活主机（对等 Java web 返回体字段）。
type Host struct {
	IP         string `json:"ip"`
	TTL        *int   `json:"ttl"`
	OS         string `json:"os"`
	DeviceType string `json:"deviceType"`
}

// Segment 是一个网段信息（对等 IntranetDiscoveryService.SegmentInfo）。
type Segment struct {
	Network string `json:"network"`
	Netmask string `json:"netmask"`
	CIDR    string `json:"cidr"`
	Gateway string `json:"gateway"`
	Source  string `json:"source"`
	Full    string `json:"full"`
}

// Scan 扫描一个网段（CIDR / IP 范围 / 单 IP），返回存活主机。
func Scan(ctx context.Context, run Runner, isWindows bool, segment string) ([]Host, error) {
	segment = strings.TrimSpace(segment)
	if segment == "" {
		return nil, errors.New("网段不能为空")
	}
	var hosts []Host
	switch {
	case strings.Contains(segment, "/"):
		hosts = scanCIDR(ctx, run, isWindows, segment)
	case strings.Contains(segment, "-"):
		hosts = scanRange(ctx, run, isWindows, segment)
	default:
		if h := ProbeHost(ctx, run, isWindows, segment); h != nil {
			hosts = append(hosts, *h)
		}
	}
	sort.Slice(hosts, func(i, j int) bool { return ipLess(hosts[i].IP, hosts[j].IP) })
	return hosts, nil
}

// ProbeHost 探测单台主机（ping + TTL 指纹）；不可达返回 nil。
func ProbeHost(ctx context.Context, run Runner, isWindows bool, ip string) *Host {
	cmd := "ping -c 1 -W 1 " + ip
	if isWindows {
		cmd = "ping -n 1 -w 200 " + ip
	}
	out := run(ctx, cmd)
	if out == "" {
		return nil
	}
	l := strings.ToLower(out)
	if !strings.Contains(l, "bytes from") && !strings.Contains(l, "ttl=") && !strings.Contains(l, "time=") {
		return nil
	}
	ttl := ExtractTTL(out)
	os := ClassifyOS(ttl)
	return &Host{IP: ip, TTL: ttl, OS: os, DeviceType: IdentifyDeviceType(os)}
}

// Ports 扫描一个 IP 的常用端口（全部端口拼成一条隧道命令，单包往返）。
func Ports(ctx context.Context, run Runner, isWindows bool, ip string) []int {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return nil
	}
	ports := make([]string, 0, len(CommonPorts))
	for _, p := range CommonPorts {
		ports = append(ports, strconv.Itoa(p))
	}
	var script string
	if isWindows {
		script = fmt.Sprintf(`powershell -Command "foreach ($p in %s) { if (Test-NetConnection -ComputerName %s -Port $p -InformationLevel Quiet) { Write-Output ('P:' + $p) } }"`,
			strings.Join(ports, ","), ip)
	} else {
		script = fmt.Sprintf(`for p in %s; do nc -z -w 1 %s $p >/dev/null 2>&1 && echo "P:$p"; done`,
			strings.Join(ports, " "), ip)
	}
	out := run(ctx, script)
	var open []int
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if !strings.HasPrefix(t, "P:") {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimPrefix(t, "P:")); err == nil {
			open = append(open, n)
		}
	}
	sort.Ints(open)
	return open
}

// ---------------------------------------------------------------------------
// 网段发现（Windows：ipconfig/arp/route/ipconfig /all；Linux：ip addr/ip neigh/ip route/resolv.conf）
// ---------------------------------------------------------------------------

// DiscoverSegments 自动发现目标所在网段；发现不到时回填默认网段。
func DiscoverSegments(ctx context.Context, run Runner, isWindows bool) ([]Segment, string) {
	seen := map[string]bool{}
	var order []string
	add := func(ip string) {
		if !IsPrivateIP(ip) {
			return
		}
		seg := CalculateSegment(ip)
		if seg != "" && !seen[seg] {
			seen[seg] = true
			order = append(order, seg)
		}
	}

	// 四组探测命令拼成一条隧道命令一次执行（单包），按 marker 切分。
	var cmds []string
	if isWindows {
		cmds = []string{"ipconfig", "arp -a", "route print", "ipconfig /all"}
	} else {
		cmds = []string{
			"ip addr show 2>/dev/null || ifconfig 2>/dev/null",
			"ip neigh show 2>/dev/null || arp -a 2>/dev/null || cat /proc/net/arp 2>/dev/null",
			"ip route show 2>/dev/null || route -n 2>/dev/null",
			"cat /etc/resolv.conf 2>/dev/null",
		}
	}
	outs := batch.Run(ctx, run, isWindows, cmds)
	if isWindows {
		parseWindowsIPv4(outs[0], add)
		parseIPv4s(outs[1], add)
		parseIPv4s(outs[2], add)
		parseDNS(outs[3], true, add)
	} else {
		parseIPv4s(outs[0], add)
		parseIPv4s(outs[1], add)
		parseIPv4s(outs[2], add)
		parseDNS(outs[3], false, add)
	}

	segments := make([]Segment, 0, len(order))
	for _, seg := range order {
		network, cidr := splitSegment(seg)
		segments = append(segments, Segment{
			Network: network,
			Netmask: CIDRToNetmask(cidr),
			CIDR:    "/" + strconv.Itoa(cidr),
			Gateway: GetGatewayFromNetwork(network),
			Source:  "自动发现",
		})
	}
	if len(segments) == 0 {
		segments = defaultSegments()
		return segments, "未自动发现网段，已填入默认网段"
	}
	for i := range segments {
		segments[i].Full = segments[i].Network + segments[i].CIDR
	}
	return segments, fmt.Sprintf("探测完成，共发现 %d 个网段", len(segments))
}

func defaultSegments() []Segment {
	defs := []string{"192.168.1.0/24", "192.168.0.0/24", "10.0.0.0/8", "172.16.0.0/12"}
	out := make([]Segment, 0, len(defs))
	for _, def := range defs {
		network, cidr := splitSegment(def)
		out = append(out, Segment{
			Network: network,
			Netmask: CIDRToNetmask(cidr),
			CIDR:    "/" + strconv.Itoa(cidr),
			Gateway: "-",
			Source:  "备选",
			Full:    def,
		})
	}
	return out
}

func firstAvailable(ctx context.Context, run Runner, cmds ...string) string {
	for _, cmd := range cmds {
		if out := run(ctx, cmd); out != "" && !strings.Contains(strings.ToLower(out), "not found") {
			return out
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// 解析与工具
// ---------------------------------------------------------------------------

var (
	ipv4Re       = regexp.MustCompile(`(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})`)
	winIPv4Re    = regexp.MustCompile(`(?i)IPv4[^0-9]*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})`)
	winDNSRe     = regexp.MustCompile(`(?i)DNS[^\.0-9]*(\d+\.\d+\.\d+\.\d+)`)
	unixDNSRe    = regexp.MustCompile(`nameserver[^0-9]*(\d+\.\d+\.\d+\.\d+)`)
	ttlRe        = regexp.MustCompile(`(?i)ttl[=:]?\s*(\d+)`)
	segmentNumRe = regexp.MustCompile(`\d+`)
)

func parseIPv4s(output string, add func(string)) {
	for _, m := range ipv4Re.FindAllStringSubmatch(output, -1) {
		add(m[1])
	}
}

func parseWindowsIPv4(output string, add func(string)) {
	for _, m := range winIPv4Re.FindAllStringSubmatch(output, -1) {
		add(m[1])
	}
}

func parseDNS(output string, isWindows bool, add func(string)) {
	re := unixDNSRe
	if isWindows {
		re = winDNSRe
	}
	for _, m := range re.FindAllStringSubmatch(output, -1) {
		add(m[1])
	}
}

// ExtractTTL 从 ping 输出提取 TTL；取不到返回 nil。
func ExtractTTL(output string) *int {
	m := ttlRe.FindStringSubmatch(output)
	if m == nil {
		return nil
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return nil
	}
	return &n
}

// ClassifyOS 按 TTL 分类 OS（与 GUI/Java 一致）。
func ClassifyOS(ttl *int) string {
	if ttl == nil {
		return "Unknown"
	}
	switch {
	case *ttl >= 30 && *ttl <= 64:
		return "Linux"
	case *ttl >= 100 && *ttl <= 130:
		return "Windows"
	case *ttl >= 240:
		return "Router"
	default:
		return "Unknown"
	}
}

// IdentifyDeviceType 按 OS 推导设备类型（GUI 标签）。
func IdentifyDeviceType(os string) string {
	switch os {
	case "Linux":
		return "Linux 主机"
	case "Windows":
		return "Windows 主机"
	case "Router":
		return "网络设备"
	default:
		return "Unknown"
	}
}

// CIDRToNetmask CIDR 转子网掩码。
func CIDRToNetmask(cidr int) string {
	if cidr < 0 {
		cidr = 0
	}
	if cidr > 32 {
		cidr = 32
	}
	mask := uint32(0xFFFFFFFF) << uint(32-cidr)
	return fmt.Sprintf("%d.%d.%d.%d", (mask>>24)&0xFF, (mask>>16)&0xFF, (mask>>8)&0xFF, mask&0xFF)
}

// GetGatewayFromNetwork 从网段取网关（x.x.x.1）。
func GetGatewayFromNetwork(network string) string {
	parts := strings.Split(network, ".")
	if len(parts) >= 3 {
		return parts[0] + "." + parts[1] + "." + parts[2] + ".1"
	}
	return "-"
}

// IsPrivateIP 判断是否内网 IP。
func IsPrivateIP(ip string) bool {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return false
	}
	first, err1 := strconv.Atoi(parts[0])
	second, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	if first == 10 {
		return true
	}
	if first == 172 && second >= 16 && second <= 31 {
		return true
	}
	if first == 192 && second == 168 {
		return true
	}
	return false
}

// CalculateSegment 按 IP 计算网段（/16 /12 /24 语义与 Java 一致）。
func CalculateSegment(ip string) string {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return "192.168.1.0/24"
	}
	first, err1 := strconv.Atoi(parts[0])
	second, err2 := strconv.Atoi(parts[1])
	third, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return "192.168.1.0/24"
	}
	switch {
	case first == 10:
		return "10." + strconv.Itoa(second) + ".0.0/16"
	case first == 172:
		return "172.16.0.0/12"
	case first == 192 && second == 168:
		return "192.168." + strconv.Itoa(third) + ".0/24"
	default:
		return "192.168." + strconv.Itoa(third) + ".0/24"
	}
}

// splitSegment 拆 "10.1.0.0/16" → ("10.1.0.0", 16)。
func splitSegment(seg string) (string, int) {
	parts := strings.SplitN(seg, "/", 2)
	network := parts[0]
	cidr := 24
	if len(parts) == 2 {
		if n, err := strconv.Atoi(parts[1]); err == nil {
			cidr = n
		}
	}
	return network, cidr
}

// scanCIDR 扫描 "x.y.z.0/N"：按 Java 语义，只扫 base 前缀的 1..min(254, 2^min(32-N,8)-1)。
func scanCIDR(ctx context.Context, run Runner, isWindows bool, cidr string) []Host {
	parts := strings.SplitN(cidr, "/", 2)
	octets := strings.Split(strings.TrimSpace(parts[0]), ".")
	if len(octets) != 4 {
		return nil
	}
	prefixLen := 24
	if len(parts) == 2 {
		if n, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil {
			prefixLen = n
		}
	}
	hostBits := 32 - prefixLen
	if hostBits > 8 {
		hostBits = 8
	}
	if hostBits < 0 {
		hostBits = 0
	}
	total := 1 << hostBits
	end := total - 1
	if end > 254 {
		end = 254
	}
	prefix := octets[0] + "." + octets[1] + "." + octets[2]
	return scanIPs(ctx, run, isWindows, prefix, 1, end)
}

// scanRange 扫描 "x.y.z.10-20"。
func scanRange(ctx context.Context, run Runner, isWindows bool, r string) []Host {
	dash := strings.LastIndex(r, "-")
	if dash < 0 {
		return nil
	}
	startIP := strings.TrimSpace(r[:dash])
	endOctet, err := strconv.Atoi(strings.TrimSpace(r[dash+1:]))
	if err != nil {
		return nil
	}
	octets := strings.Split(startIP, ".")
	if len(octets) != 4 {
		return nil
	}
	startOctet, err := strconv.Atoi(octets[3])
	if err != nil {
		return nil
	}
	if endOctet > 254 {
		endOctet = 254
	}
	prefix := octets[0] + "." + octets[1] + "." + octets[2]
	return scanIPs(ctx, run, isWindows, prefix, startOctet, endOctet)
}

// scanIPs 并发探测 prefix.start..end（20 并发；ctx 取消即收敛）。
func scanIPs(ctx context.Context, run Runner, isWindows bool, prefix string, start, end int) []Host {
	var mu sync.Mutex
	var hosts []Host
	sem := make(chan struct{}, batchSize)
	var wg sync.WaitGroup
	for i := start; i <= end; i++ {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			ip := prefix + "." + strconv.Itoa(i)
			if h := ProbeHost(ctx, run, isWindows, ip); h != nil {
				mu.Lock()
				hosts = append(hosts, *h)
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	return hosts
}

// ipLess 按点分十进制数值比较。
func ipLess(a, b string) bool {
	as := segmentNumRe.FindAllString(a, -1)
	bs := segmentNumRe.FindAllString(b, -1)
	if len(as) != 4 || len(bs) != 4 {
		return a < b
	}
	for i := 0; i < 4; i++ {
		ai, _ := strconv.Atoi(as[i])
		bi, _ := strconv.Atoi(bs[i])
		if ai != bi {
			return ai < bi
		}
	}
	return false
}
