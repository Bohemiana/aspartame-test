package agent

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// acceptLoop 接受本地连接（SOCKS5 或 HTTP 代理，按首字节分流）。
func (t *Tunnel) acceptLoop() {
	for {
		conn, err := t.ln.Accept()
		if err != nil {
			return
		}
		go t.handleConn(conn)
	}
}

func (t *Tunnel) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Time{})
	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil || len(first) == 0 {
		return
	}
	if first[0] == 0x05 {
		t.handleSOCKS5(conn, br)
		return
	}
	t.handleHTTPProxy(conn, br)
}

// ---- SOCKS5 ----

func (t *Tunnel) handleSOCKS5(conn net.Conn, br *bufio.Reader) {
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	ver, err := br.ReadByte()
	if err != nil || ver != 0x05 {
		return
	}
	n, err := br.ReadByte()
	if err != nil {
		return
	}
	methods := make([]byte, n)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// 只需要 no-auth
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(br, head); err != nil {
		return
	}
	if head[0] != 0x05 || head[1] != 0x01 { // 只支持 CONNECT
		switch head[1] {
		case 0x02:
			t.logf("[TCP] SOCKS5 BIND 被拒绝：隧道仅支持 CONNECT")
		case 0x03:
			t.logf("[UDP] SOCKS5 UDP ASSOCIATE 被拒绝：隧道仅转发 TCP")
		default:
			t.logf("[?] SOCKS5 命令 0x%02x 被拒绝", head[1])
		}
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch head[3] {
	case 0x01:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		host = net.IP(buf).String()
	case 0x03:
		ln, err := br.ReadByte()
		if err != nil {
			return
		}
		buf := make([]byte, ln)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		host = string(buf)
	case 0x04:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		host = net.IP(buf).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	pbuf := make([]byte, 2)
	if _, err := io.ReadFull(br, pbuf); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pbuf))
	target := net.JoinHostPort(host, strconv.Itoa(port))
	t.logf("[TCP] SOCKS5 CONNECT target=%s", target)

	// 先应答成功（OPEN 失败时连接会被立刻关闭，语义与 Java 相同）
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	t.relay(conn, br, target)
}

// ---- HTTP 代理（CONNECT + absolute-form）----

func (t *Tunnel) handleHTTPProxy(conn net.Conn, br *bufio.Reader) {
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	parts := strings.Fields(strings.TrimSpace(line))
	if len(parts) < 3 {
		httpErr(conn, 400, "Bad Request")
		return
	}
	method, target := parts[0], parts[1]
	if strings.EqualFold(method, "CONNECT") {
		t.logf("[TCP] HTTP CONNECT target=%s", target)
		if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return
		}
		_ = conn.SetDeadline(time.Time{})
		t.relay(conn, br, target)
		return
	}
	t.logf("[TCP] HTTP %s %s", method, target)
	// absolute-form：解析 host[:port]
	host, port := splitAuthority(target)
	if host == "" {
		httpErr(conn, 400, "Bad Request")
		return
	}
	// 读剩余头 + body（Content-Length）
	var head strings.Builder
	head.WriteString(line)
	contentLen := 0
	for {
		h, err := br.ReadString('\n')
		if err != nil {
			httpErr(conn, 400, "Bad Request")
			return
		}
		head.WriteString(h)
		trimmed := strings.TrimSpace(h)
		if trimmed == "" {
			break
		}
		if idx := strings.Index(strings.ToLower(trimmed), "content-length:"); idx == 0 {
			if n, err := strconv.Atoi(strings.TrimSpace(trimmed[len("content-length:"):])); err == nil {
				contentLen = n
			}
		}
	}
	body := make([]byte, contentLen)
	if contentLen > 0 {
		if _, err := io.ReadFull(br, body); err != nil {
			httpErr(conn, 400, "Bad Request")
			return
		}
	}
	ch, err := t.Open(net.JoinHostPort(host, port))
	if err != nil {
		httpErr(conn, 502, "Bad Gateway")
		return
	}
	defer t.CloseChannel(ch.id)
	payload := append([]byte(head.String()), body...)
	if err := t.Send(ch.id, payload); err != nil {
		httpErr(conn, 502, "Bad Gateway")
		return
	}
	ch.bytesOut.Add(int64(len(payload)))
	_ = conn.SetDeadline(time.Now().Add(120 * time.Second))
	for {
		select {
		case data := <-ch.fromPeer:
			if data == nil {
				return
			}
			if _, err := conn.Write(data); err != nil {
				return
			}
			ch.bytesIn.Add(int64(len(data)))
			_ = conn.SetDeadline(time.Now().Add(120 * time.Second))
			if ch.isEOF() && len(ch.fromPeer) == 0 {
				return
			}
		case <-time.After(60 * time.Second):
			return
		}
	}
}

func splitAuthority(authority string) (string, string) {
	// HTTP absolute-form 是 http://host[:port]/path；先按 URL 解析，
	// 否则整个 URL 会被当成主机名发给 agent（connect failed）。
	if strings.Contains(authority, "://") {
		if u, err := url.Parse(authority); err == nil && u.Hostname() != "" {
			port := u.Port()
			if port == "" {
				if strings.EqualFold(u.Scheme, "https") {
					port = "443"
				} else {
					port = "80"
				}
			}
			return u.Hostname(), port
		}
	}
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		return authority, "80"
	}
	return host, port
}

func httpErr(w io.Writer, code int, reason string) {
	_, _ = fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", code, reason)
}

// ---- 转发核心 ----

// relay 在本地连接与远端通道之间双向转发（stateful：S 发送 + 共享 M 接收）。
func (t *Tunnel) relay(conn net.Conn, br *bufio.Reader, target string) {
	if t.stateless {
		t.runStateless(conn, br, target)
		return
	}
	ch, err := t.Open(target)
	if err != nil {
		t.logf("[TCP] OPEN 失败 target=%s: %v", target, err)
		return
	}
	defer t.CloseChannel(ch.id)

	done := make(chan struct{}, 2)
	go func() {
		t.sendLoop(conn, br, ch)
		done <- struct{}{}
	}()
	go func() {
		t.recvLoop(conn, ch)
		done <- struct{}{}
	}()
	<-done
	_ = conn.Close() // 让另一侧解除阻塞
	t.CloseChannel(ch.id)
}

// sendLoop 本地 → 远端：读一块发一块（首读带 2ms 合并窗，避免“写一次就等”的小包客户端被滞留）。
func (t *Tunnel) sendLoop(conn net.Conn, br *bufio.Reader, ch *Channel) {
	// PHP/JSP/ASPX 用 256KB/请求；经典 ASP 的请求体上限约 200KB，
	// 256KB 明文经 CBC+base64+form 后约 360KB，会被 IIS 400 拒绝。
	// ASP 统一拆成 120KB（编码后约 168KB），避免代理里的大文件上传失败。
	maxSend := 256 * 1024
	if strings.EqualFold(t.Lang, "ASP") || strings.Contains(strings.ToLower(t.Caps.Impl), "asp") {
		maxSend = 120 * 1024
	}
	buf := make([]byte, maxSend)
	first := true
	for {
		readStart := time.Now()
		if first {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
		}
		n, err := br.Read(buf)
		readElapsed := time.Since(readStart)
		wasFirst := first
		first = false
		_ = conn.SetReadDeadline(time.Time{})
		if n > 0 {
			logSlowAgent("S.read", ch.id, readElapsed, "tx", n, "first", wasFirst)
			sendStart := time.Now()
			if serr := t.Send(ch.id, append([]byte(nil), buf[:n]...)); serr != nil {
				logSlowAgent("S.send", ch.id, time.Since(sendStart), "tx", n, "err", serr)
				return
			}
			logSlowAgent("S.send", ch.id, time.Since(sendStart), "tx", n, "readElapsed", readElapsed.Round(time.Millisecond))
			ch.bytesOut.Add(int64(n))
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue // 仅首读的合并窗会超时；继续等真实数据
			}
			return
		}
	}
}

// recvLoop 远端 → 本地。
func (t *Tunnel) recvLoop(conn net.Conn, ch *Channel) {
	for {
		select {
		case data := <-ch.fromPeer:
			if data == nil {
				return
			}
			writeStart := time.Now()
			written, err := conn.Write(data)
			writeElapsed := time.Since(writeStart)
			logSlowAgent("recvLoop.write", ch.id, writeElapsed,
				"tx", len(data), "written", written, "queueLen", len(ch.fromPeer), "queueCap", cap(ch.fromPeer))
			if err != nil {
				ch.markEOF()
				return
			}
			ch.bytesIn.Add(int64(len(data)))
			// markEOF 的哨兵在缓冲满时可能被丢掉；写完最后一块后
			// 看到标志且队列为空即可安全退出。
			if ch.isEOF() && len(ch.fromPeer) == 0 {
				return
			}
		case <-t.closeCh:
			return
		}
	}
}

// runStateless 是无状态后端的转发。两种线格式：
//   - TargetInFrame（ASP）：X body = target\0 + poll + payload；不 OPEN，
//     每个请求新建一次目标 TCP，响应读完即回（target=1 能力）；
//   - 旧格式（PHP fallback）：先 OPEN，X body = poll + payload。
//
// ASP 后端没有跨请求状态，HTTPS/SSH 这类需要同一条 TCP 多轮往返的协议
// 无法工作；这里把限制明确写进日志，避免用户误以为是网络问题。
func (t *Tunnel) runStateless(conn net.Conn, br *bufio.Reader, target string) {
	targetInFrame := t.Caps.TargetInFrame
	ch := newChannel(1)
	ch.target = target
	ch.proto = "TCP"
	ch.opened = time.Now()

	if targetInFrame {
		select {
		case t.slots <- struct{}{}:
		case <-t.closeCh:
			return
		case <-time.After(30 * time.Second):
			t.logf("无状态通道数已达上限（%d）", cap(t.slots))
			return
		}
		t.activeCh.Add(1)
		defer func() {
			t.activeCh.Add(-1)
			select {
			case <-t.slots:
			default:
			}
			t.logf("[%s] STATELESS CLOSE target=%s tx=%s rx=%s",
				ch.proto, ch.target, fmtB(ch.bytesOut.Load()), fmtB(ch.bytesIn.Load()))
		}()
		t.logf("[%s] STATELESS target=%s：每个请求新建 TCP，仅支持明文/一次性协议（HTTPS/SSH 不可用）", ch.proto, target)
	} else {
		opened, err := t.Open(target)
		if err != nil {
			t.logf("OPEN 失败(无状态) %s: %v", target, err)
			return
		}
		ch = opened
		defer t.CloseChannel(ch.id)
	}

	buf := make([]byte, 32*1024)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
		n, err := br.Read(buf)
		_ = conn.SetReadDeadline(time.Time{})
		var payload []byte
		if n > 0 {
			payload = append([]byte(nil), buf[:n]...)
		}
		poll := 150
		if len(payload) == 0 {
			poll = 400
		}
		if targetInFrame {
			// ASP 无状态：这次请求要负责把整个响应读回来，轮询窗口必须覆盖
			// 目标处理时间（和客户端 HTTP 超时之间的折中）。
			poll = 3000
		}
		body := make([]byte, 0, len(target)+3+len(payload))
		if targetInFrame {
			body = append(body, []byte(target)...)
			body = append(body, 0)
		}
		body = append(body, byte(poll>>8), byte(poll))
		body = append(body, payload...)
		if len(payload) > 0 {
			ch.bytesOut.Add(int64(len(payload)))
		}
		r, cerr := t.call(OpFused, ch.id, body)
		if cerr != nil {
			return
		}
		switch r.Status {
		case StatusOK:
			if len(r.Payload) > 0 {
				t.bytesIn.Add(int64(len(r.Payload)))
				if _, werr := conn.Write(r.Payload); werr != nil {
					return
				}
				ch.bytesIn.Add(int64(len(r.Payload)))
			}
		case StatusEOF:
			if len(r.Payload) > 0 {
				t.bytesIn.Add(int64(len(r.Payload)))
				if _, werr := conn.Write(r.Payload); werr != nil {
					return
				}
				ch.bytesIn.Add(int64(len(r.Payload)))
			}
			return
		case StatusNoData:
			// 继续
		default:
			if len(r.Payload) > 0 {
				t.logf("无状态转发错误 target=%s: %s", target, strings.TrimSpace(string(r.Payload)))
			}
			return
		}
		if err != nil {
			return
		}
	}
}
