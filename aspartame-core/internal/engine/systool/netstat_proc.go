package systool

import (
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// 本文件提供 /proc/net/* 的只读解析，作为 netstat/ss/ip/arp 命令缺失时的兜底。
// 只读取固定几个 /proc/net 文件，不遍历目录、不递归扫描，避免影响目标站点。

// procTCPStates 是 /proc/net/tcp 的状态码（十六进制）。
var procTCPStates = map[string]string{
	"01": "ESTABLISHED",
	"02": "SYN_SENT",
	"03": "SYN_RECV",
	"04": "FIN_WAIT1",
	"05": "FIN_WAIT2",
	"06": "TIME_WAIT",
	"07": "CLOSE",
	"08": "CLOSE_WAIT",
	"09": "LAST_ACK",
	"0A": "LISTEN",
	"0B": "CLOSING",
}

type procNetConn struct {
	proto  string
	local  string
	remote string
	state  string
	uid    string
	inode  string
}

// parseProcNetTCP 解析 /proc/net/tcp 与 /proc/net/tcp6 的拼接内容。
func parseProcNetTCP(body string) []procNetConn {
	out := make([]procNetConn, 0, 16)
	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] == "sl" || fields[3] == "st" {
			continue
		}
		local, ok := decodeProcAddr(fields[1])
		if !ok {
			continue
		}
		remote, ok := decodeProcAddr(fields[2])
		if !ok {
			continue
		}
		state := procTCPStates[strings.ToUpper(fields[3])]
		if state == "" {
			state = strings.ToUpper(fields[3])
		}
		proto := "tcp"
		if isProcIPv6Addr(fields[1]) {
			proto = "tcp6"
		}
		uid, inode := "", ""
		if len(fields) > 7 {
			uid = fields[7]
		}
		if len(fields) > 9 {
			inode = fields[9]
		}
		out = append(out, procNetConn{proto: proto, local: local, remote: remote, state: state, uid: uid, inode: inode})
	}
	return out
}

// formatProcNetTCP 输出监听端口或 ESTABLISHED 连接。
// listen=true 时只保留 LISTEN；否则只保留 ESTABLISHED（与 netstat | grep 行为一致）。
func formatProcNetTCP(body string, listen bool) string {
	conns := parseProcNetTCP(body)
	var b strings.Builder
	if listen {
		b.WriteString("Proto  Local Address                   State    UID    Inode\n")
	} else {
		b.WriteString("Proto  Local Address                   Remote Address                  State        UID    Inode\n")
	}
	n := 0
	for _, c := range conns {
		if listen {
			if c.state != "LISTEN" {
				continue
			}
			fmt.Fprintf(&b, "%-6s %-29s %-8s %-6s %s\n", c.proto, c.local, c.state, c.uid, c.inode)
		} else {
			if c.state != "ESTABLISHED" {
				continue
			}
			fmt.Fprintf(&b, "%-6s %-29s %-31s %-12s %-6s %s\n", c.proto, c.local, c.remote, c.state, c.uid, c.inode)
		}
		n++
	}
	if n == 0 {
		return ""
	}
	return strings.TrimRight(b.String(), "\n")
}

func isProcIPv6Addr(s string) bool {
	idx := strings.LastIndex(s, ":")
	if idx <= 0 {
		return false
	}
	raw, err := hex.DecodeString(s[:idx])
	return err == nil && len(raw) == 16
}

// decodeProcAddr 把 0100007F:1F90 这类 /proc 地址转成 127.0.0.1:8080。
// IPv4/IPv6 都是按 32 位小端存储的。
func decodeProcAddr(s string) (string, bool) {
	idx := strings.LastIndex(s, ":")
	if idx <= 0 {
		return "", false
	}
	addrHex, portHex := s[:idx], s[idx+1:]
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return "", false
	}
	raw, err := hex.DecodeString(addrHex)
	if err != nil {
		return "", false
	}
	switch len(raw) {
	case 4:
		reverseBytes(raw)
	case 16:
		for i := 0; i < len(raw); i += 4 {
			raw[i], raw[i+3] = raw[i+3], raw[i]
			raw[i+1], raw[i+2] = raw[i+2], raw[i+1]
		}
	default:
		return "", false
	}
	return net.JoinHostPort(net.IP(raw).String(), strconv.Itoa(int(port))), true
}

func reverseBytes(b []byte) {
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
}

// formatProcNetDev 把 /proc/net/dev 整理成接口收发字节表。
func formatProcNetDev(body string) string {
	var b strings.Builder
	b.WriteString("Interface  RX bytes      TX bytes\n")
	n := 0
	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "Inter-") || strings.HasPrefix(line, "face") {
			continue
		}
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 9 {
			continue
		}
		fmt.Fprintf(&b, "%-10s %-13s %s\n", strings.TrimSpace(name), fields[0], fields[8])
		n++
	}
	if n == 0 {
		return ""
	}
	return strings.TrimRight(b.String(), "\n")
}

// formatProcNetRoute 把 /proc/net/route 的十六进制字段格式化成人可读路由表。
func formatProcNetRoute(body string) string {
	var b strings.Builder
	b.WriteString("Iface  Destination    Gateway        Mask           Flags\n")
	n := 0
	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "Iface") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		dest, ok1 := decodeProcIPv4(fields[1])
		gw, ok2 := decodeProcIPv4(fields[2])
		mask, ok3 := decodeProcIPv4(fields[7])
		if !ok1 || !ok2 || !ok3 {
			continue
		}
		fmt.Fprintf(&b, "%-6s %-14s %-14s %-14s %s\n", fields[0], dest, gw, mask, procRouteFlags(fields[3]))
		n++
	}
	if n == 0 {
		return ""
	}
	return strings.TrimRight(b.String(), "\n")
}

func decodeProcIPv4(s string) (string, bool) {
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 4 {
		return "", false
	}
	reverseBytes(raw)
	return net.IP(raw).String(), true
}

func procRouteFlags(s string) string {
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return s
	}
	var flags []string
	for _, f := range []struct {
		bit  uint64
		name string
	}{
		{0x0001, "UP"},
		{0x0002, "GATEWAY"},
		{0x0004, "HOST"},
		{0x0008, "REJECT"},
		{0x0010, "DYNAMIC"},
		{0x0020, "MODIFIED"},
		{0x0040, "MTU"},
		{0x0080, "WINDOW"},
		{0x0100, "IRTT"},
		{0x0200, "METRIC"},
	} {
		if v&f.bit != 0 {
			flags = append(flags, f.name)
		}
	}
	if len(flags) == 0 {
		return s
	}
	return strings.Join(flags, "|")
}
