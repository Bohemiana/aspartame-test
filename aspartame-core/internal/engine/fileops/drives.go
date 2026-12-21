package fileops

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"aspartame/internal/engine/csgen"
	"aspartame/internal/engine/jpsexec"
	"aspartame/internal/model"
)

// 本文件：盘符/磁盘信息（Windows 根目录 + 磁盘容量）。
//
// 对等 Java：WindowsFileOperations.loadWindowsDrives（wmic → powershell → 兜底四盘）、
// web FileService 的 JSP listRoots、ASP FSO.Drives、CS CodeGen.drives。

// drives 列出 Windows 目标的所有盘符（Entry.Name 形如 "C:/"）。
func (s *Service) drives(ctx context.Context, card *model.Card, lang string) ([]Entry, error) {
	switch lang {
	case "ASP":
		cmd := "Set fso = CreateObject(\"Scripting.FileSystemObject\")\n" +
			"For Each d In fso.Drives\n" +
			"    If d.DriveType = 2 Then\n" +
			"        Dim letter: letter = d.DriveLetter\n" +
			"        Response.Write letter & \"|directory|0|0|rw|unknown|unknown\" & vbCrLf\n" +
			"    End If\n" +
			"Next\n"
		resp := s.exec(ctx, card, cmd, TimeoutList)
		if resp.Err != nil && resp.Status != 404 {
			return nil, fmt.Errorf("列出盘符失败: %w", resp.Err)
		}
		return parseASPListForDrives(resp.RawBody), nil

	case "JSP":
		var cmd string
		if jpsexec.IsMode(card.Encryptor) {
			cmd = jpsexec.Call(jpsexec.OpDrives)
		} else {
			cmd = "java.io.File[] roots = java.io.File.listRoots();" +
				"if (roots != null) {" +
				"    for (java.io.File root : roots) {" +
				"        out.println(root.getPath() + \"|directory|4096|0|rwx|unknown|unknown\");" +
				"    }" +
				"}"
		}
		resp := s.exec(ctx, card, cmd, TimeoutList)
		if resp.Err == nil && (resp.OK || resp.Status == 404) {
			if entries := parsePipeList(resp.RawBody, jspLineFilter); len(entries) > 0 {
				// Java 的 File.getPath() 在 Windows 上返回 "C:\"，统一成 UI 使用的 "C:/"，
				// 否则目录树节点路径和当前路径（正斜杠）对不上，自动展开/高亮会失效。
				// 只保留真正的盘符：Linux 的 listRoots 会返回 "/"，不能当 Windows 盘符交给 UI。
				drivesOnly := entries[:0]
				for _, e := range entries {
					name := strings.TrimSpace(strings.ReplaceAll(e.Name, `\`, "/"))
					if len(name) >= 2 && isDriveLetter(name[0]) && name[1] == ':' {
						e.Name = normalizeDriveName(name)
						drivesOnly = append(drivesOnly, e)
					}
				}
				if len(drivesOnly) > 0 {
					return drivesOnly, nil
				}
			}
		}
		// 无盘符（或失败）：回落列工作目录。把原始响应写进日志，方便排查
		// JSP listRoots 编译失败 / 权限异常导致的“目录树没有盘符”。
		slog.Warn("fileops: JSP listRoots 未返回盘符，回落到工作目录", "card", card.Name,
			"status", resp.Status, "ok", resp.OK, "err", resp.Err,
			"body", clip(strings.TrimSpace(resp.RawBody), 600))
		return s.jspList(ctx, card, ".")

	case "PHP":
		for _, syscmd := range []string{
			"wmic logicaldisk get caption",
			"powershell -Command \"Get-PSDrive -PSProvider FileSystem | Select-Object -ExpandProperty Name\"",
		} {
			payload, err := s.translateCmd(card, syscmd)
			if err != nil {
				break
			}
			resp := s.exec(ctx, card, payload, TimeoutList)
			if resp.Err != nil || !resp.OK {
				continue
			}
			if entries := parseDrivesPlain(resp.RawBody); len(entries) > 0 {
				return entries, nil
			}
		}
		// 兜底常见盘符（与 Java WindowsFileOperations 一致）
		var out []Entry
		for _, d := range []string{"C:", "D:", "E:", "F:"} {
			out = append(out, Entry{Name: d + "/", Dir: true})
		}
		return out, nil

	case "ASPX", "ASHX", "ASMX":
		if jpsexec.IsDotNetMode(card.Encryptor) {
			resp := s.exec(ctx, card, jpsexec.CallDotNet(jpsexec.OpDrives), TimeoutList)
			if resp.Err != nil && resp.Status != 404 {
				return nil, fmt.Errorf("列出盘符失败: %w", resp.Err)
			}
			if entries := parsePipeList(resp.RawBody, jspLineFilter); len(entries) > 0 {
				return entries, nil
			}
			return s.jspList(ctx, card, ".")
		}
		// 与 csList 同样必须按卡片选方言：隧道壳只认 DialectResponse。
		resp := s.exec(ctx, card, csgen.Drives(csDialectOf(card)), TimeoutList)
		if resp.Err != nil && resp.Status != 404 {
			return nil, fmt.Errorf("列出盘符失败: %w", resp.Err)
		}
		body := strings.TrimSpace(resp.RawBody)
		if up := strings.ToUpper(body); strings.HasPrefix(up, "ERROR:") || strings.HasPrefix(up, "ERR:") {
			return nil, fmt.Errorf("列出盘符失败: %s", clip(body, 300))
		}
		return parseDrivesPlain(resp.RawBody), nil

	default:
		return nil, methodNotSupported(lang)
	}
}

// DiskInfo 是一条磁盘容量信息。
type DiskInfo struct {
	Device  string `json:"device"`
	Size    string `json:"size,omitempty"`
	Used    string `json:"used,omitempty"`
	Free    string `json:"free,omitempty"`
	Percent string `json:"percent,omitempty"`
	Mount   string `json:"mount,omitempty"`
}

// DiskInfoOf 读取目标磁盘容量（Windows: wmic logicaldisk；Linux: df -h）。
// 返回解析后的行 + 原始输出（UI 可原样展示）。
func (s *Service) DiskInfoOf(ctx context.Context, card *model.Card) ([]DiskInfo, string, error) {
	if isWindowsTarget(card) {
		payload, terr := s.translateCmd(card, "wmic logicaldisk get caption,size,freespace")
		if terr == nil {
			resp := s.exec(ctx, card, payload, TimeoutList)
			raw := strings.TrimSpace(resp.RawBody)
			if resp.Err == nil && resp.OK && raw != "" {
				if rows := parseWMICDisks(raw); len(rows) > 0 {
					return rows, raw, nil
				}
			}
		}
		// 回退 powershell
		if payload, err := s.translateCmd(card, "powershell -nop -c \"Get-PSDrive -PSProvider FileSystem | Select-Object Name,Used,Free | Format-Table -HideTableHeaders\""); err == nil {
			resp := s.exec(ctx, card, payload, TimeoutList)
			raw := strings.TrimSpace(resp.RawBody)
			if resp.Err == nil && resp.OK && raw != "" {
				return parsePSDisks(raw), raw, nil
			}
		}
		return nil, "", fmt.Errorf("获取磁盘信息失败")
	}

	payload, err := s.translateCmd(card, "df -h")
	if err != nil {
		return nil, "", fmt.Errorf("获取磁盘信息失败: %w", err)
	}
	resp := s.exec(ctx, card, payload, TimeoutList)
	raw := strings.TrimSpace(resp.RawBody)
	if resp.Err != nil && resp.Status != 404 {
		return nil, raw, fmt.Errorf("获取磁盘信息失败: %w", resp.Err)
	}
	return parseDFOutput(raw), raw, nil
}

// parseWMICDisks 解析 "Caption  FreeSpace  Size" 三列表格。
func parseWMICDisks(raw string) []DiskInfo {
	var out []DiskInfo
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(strings.ToLower(line), "caption") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || len(fields[0]) != 2 || fields[0][1] != ':' {
			continue
		}
		free, errFree := strconv.ParseInt(fields[1], 10, 64)
		size := int64(0)
		if len(fields) >= 3 {
			if v, err := strconv.ParseInt(fields[2], 10, 64); err == nil {
				size = v
			}
		}
		info := DiskInfo{Device: fields[0] + "/", Size: humanSize(size), Free: humanSize(free)}
		if errFree == nil && size > 0 {
			used := size - free
			info.Used = humanSize(used)
			info.Percent = fmt.Sprintf("%.0f%%", float64(used)*100/float64(size))
		}
		out = append(out, info)
	}
	return out
}

// parsePSDisks 解析 "Name Used Free"（Format-Table -HideTableHeaders）。
func parsePSDisks(raw string) []DiskInfo {
	var out []DiskInfo
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		name := strings.TrimSuffix(fields[0], ":")
		if len(name) != 1 || !isDriveLetter(name[0]) {
			continue
		}
		used, _ := strconv.ParseInt(fields[1], 10, 64)
		free, _ := strconv.ParseInt(fields[2], 10, 64)
		size := used + free
		info := DiskInfo{
			Device: strings.ToUpper(name) + ":/",
			Size:   humanSize(size),
			Used:   humanSize(used),
			Free:   humanSize(free),
		}
		if size > 0 {
			info.Percent = fmt.Sprintf("%.0f%%", float64(used)*100/float64(size))
		}
		out = append(out, info)
	}
	return out
}

// parseDFOutput 解析 df -h 输出（Filesystem Size Used Avail Use% Mounted on）。
func parseDFOutput(raw string) []DiskInfo {
	var out []DiskInfo
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "Filesystem") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		out = append(out, DiskInfo{
			Device:  fields[0],
			Size:    fields[1],
			Used:    fields[2],
			Free:    fields[3],
			Percent: fields[4],
			Mount:   strings.Join(fields[5:], " "),
		})
	}
	return out
}

// humanSize 把字节数转成人类可读（与 UI 的 formatBytes 同口径，保留 1 位小数）。
func humanSize(n int64) string {
	if n <= 0 {
		return ""
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
	v := float64(n)
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
}
