package fileops

import (
	"context"
	"fmt"
	"strings"

	"aspartame/internal/engine/csgen"
	"aspartame/internal/engine/jpsexec"
	"aspartame/internal/engine/shell"
	"aspartame/internal/model"
)

// 本文件对等 Java FileManageService.getFileStat：六语言属性 + MD5/SHA1。
//
// 输出统一为 KEY=VALUE 多行（PHP/JSP/ASP）；CS 走自定义扩展脚本（也比 Java 版多 MD5/SHA1）。

// StatResult 是文件属性。
type StatResult struct {
	Raw    string            `json:"raw"`
	Fields map[string]string `json:"fields"`
}

// Stat 取文件属性。hash=false 时只取基础属性（大小/权限/时间），
// 不读文件内容；大文件属性弹窗先走这条路，避免占用目标站磁盘/JVM。
func (s *Service) Stat(ctx context.Context, card *model.Card, path string, hash bool) (StatResult, error) {
	lang := langOf(card)
	p := sanitizePath(normPath(path), lang)
	if s.preferShell(card, p) {
		if st, err := s.phpShellStat(ctx, card, p, hash); err == nil {
			return st, nil
		}
	}

	var cmd string
	switch lang {
	case "PHP":
		cmd = "$p = @stat('" + p + "');" +
			"if($p===false){echo 'EXISTS:NO';exit;}" +
			"$m=substr(sprintf('%o',$p['mode']),-4);" +
			"echo \"NAME=\" . basename('" + p + "') . \"\\n\";" +
			"echo \"PATH=\" . realpath('" + p + "') . \"\\n\";" +
			"echo \"SIZE=\" . $p['size'] . \"\\n\";" +
			"echo \"MODE=\" . $m . \"\\n\";" +
			"echo \"ATIME=\" . date('Y-m-d H:i:s',$p['atime']) . \"\\n\";" +
			"echo \"MTIME=\" . date('Y-m-d H:i:s',$p['mtime']) . \"\\n\";" +
			"echo \"CTIME=\" . date('Y-m-d H:i:s',$p['ctime']) . \"\\n\";" +
			"echo \"UID=\" . $p['uid'] . \"\\n\";" +
			"echo \"GID=\" . $p['gid'] . \"\\n\";" +
			"echo \"INODE=\" . $p['ino'] . \"\\n\";" +
			"echo \"NLINKS=\" . $p['nlink'] . \"\\n\";" +
			"$o = @posix_getpwuid($p['uid']);" +
			"echo \"OWNER=\" . (is_array($o)?$o['name']:$p['uid']) . \"\\n\";" +
			"$g = @posix_getgrgid($p['gid']);" +
			"echo \"GROUP=\" . (is_array($g)?$g['name']:$p['gid']) . \"\\n\";"
		if hash {
			cmd += "if (is_file('" + p + "')) { echo \"MD5=\" . md5_file('" + p + "') . \"\\n\"; echo \"SHA1=\" . sha1_file('" + p + "') . \"\\n\"; }"
		}

	case "JSP":
		if jpsexec.IsMode(card.Encryptor) {
			hashArg := "0"
			if hash {
				hashArg = "1"
			}
			cmd = jpsexec.Call(jpsexec.OpStat, p, hashArg)
			break
		}
		cmd = "java.nio.file.Path sp = java.nio.file.Paths.get(\"" + p + "\");" +
			"java.nio.file.attribute.BasicFileAttributes ba = java.nio.file.Files.readAttributes(sp, java.nio.file.attribute.BasicFileAttributes.class);" +
			"out.print(\"NAME=\" + sp.getFileName().toString() + \"\\n\");" +
			"out.print(\"PATH=\" + sp.toAbsolutePath().toString() + \"\\n\");" +
			"out.print(\"SIZE=\" + ba.size() + \"\\n\");" +
			"out.print(\"ISDIR=\" + ba.isDirectory() + \"\\n\");" +
			"out.print(\"ATIME=\" + java.time.Instant.ofEpochMilli(ba.lastAccessTime().toMillis()).toString() + \"\\n\");" +
			"out.print(\"MTIME=\" + java.time.Instant.ofEpochMilli(ba.lastModifiedTime().toMillis()).toString() + \"\\n\");" +
			"out.print(\"CTIME=\" + java.time.Instant.ofEpochMilli(ba.creationTime().toMillis()).toString() + \"\\n\");" +
			"try { java.nio.file.attribute.PosixFileAttributes pa = java.nio.file.Files.readAttributes(sp, java.nio.file.attribute.PosixFileAttributes.class);" +
			" out.print(\"MODE=\" + java.nio.file.attribute.PosixFilePermissions.toString(pa.permissions()) + \"\\n\");" +
			" out.print(\"OWNER=\" + pa.owner().getName() + \"\\n\");" +
			" out.print(\"GROUP=\" + pa.group().getName() + \"\\n\");" +
			"} catch (Exception e) { out.print(\"MODE=unknown\\n\"); }"
		if hash {
			cmd += "if (ba.isRegularFile()) {" +
				" java.security.MessageDigest md5 = java.security.MessageDigest.getInstance(\"MD5\");" +
				" java.security.MessageDigest sha1 = java.security.MessageDigest.getInstance(\"SHA-1\");" +
				" java.io.InputStream in = java.nio.file.Files.newInputStream(sp);" +
				" byte[] buf = new byte[65536]; int n;" +
				" try { while ((n = in.read(buf)) > 0) { md5.update(buf, 0, n); sha1.update(buf, 0, n); } } finally { in.close(); }" +
				" byte[] h1 = md5.digest(); byte[] h2 = sha1.digest();" +
				" StringBuilder sb = new StringBuilder();" +
				" for (int i = 0; i < h1.length; i++) sb.append(String.format(\"%02x\", h1[i] & 0xff));" +
				" out.print(\"MD5=\" + sb.toString() + \"\\n\");" +
				" sb = new StringBuilder();" +
				" for (int i = 0; i < h2.length; i++) sb.append(String.format(\"%02x\", h2[i] & 0xff));" +
				" out.print(\"SHA1=\" + sb.toString() + \"\\n\");" +
				"}"
		}

	case "ASP":
		pathExpr := vbsString(p)
		cmd = "Response.CodePage = 936\n" +
			"Response.Charset = \"GB2312\"\n" +
			"Dim fso, size, isDir, mtime, attr, exists\n" +
			"Set fso = CreateObject(\"Scripting.FileSystemObject\")\n" +
			"exists = False\n" +
			"size = 0\n" +
			"isDir = False\n" +
			"mtime = \"\"\n" +
			"attr = 0\n" +
			"If fso.FileExists(" + pathExpr + ") Then\n" +
			"  Dim f\n" +
			"  Set f = fso.GetFile(" + pathExpr + ")\n" +
			"  exists = True\n" +
			"  size = f.Size\n" +
			"  mtime = Year(f.DateLastModified) & \"-\" & Right(\"0\" & Month(f.DateLastModified), 2) & \"-\" & Right(\"0\" & Day(f.DateLastModified), 2) & \" \" & Right(\"0\" & Hour(f.DateLastModified), 2) & \":\" & Right(\"0\" & Minute(f.DateLastModified), 2) & \":\" & Right(\"0\" & Second(f.DateLastModified), 2)\n" +
			"  attr = f.Attributes\n" +
			"ElseIf fso.FolderExists(" + pathExpr + ") Then\n" +
			"  Dim folder\n" +
			"  Set folder = fso.GetFolder(" + pathExpr + ")\n" +
			"  exists = True\n" +
			"  isDir = True\n" +
			"  mtime = Year(folder.DateLastModified) & \"-\" & Right(\"0\" & Month(folder.DateLastModified), 2) & \"-\" & Right(\"0\" & Day(folder.DateLastModified), 2) & \" \" & Right(\"0\" & Hour(folder.DateLastModified), 2) & \":\" & Right(\"0\" & Minute(folder.DateLastModified), 2) & \":\" & Right(\"0\" & Second(folder.DateLastModified), 2)\n" +
			"  attr = folder.Attributes\n" +
			"End If\n" +
			"If Not exists Then\n" +
			"  Response.Write \"EXISTS:NO\"\n" +
			"Else\n" +
			"  Response.Write \"NAME=\" & fso.GetFileName(" + pathExpr + ") & vbLf\n" +
			"  Response.Write \"PATH=\" & " + pathExpr + " & vbLf\n" +
			"  Response.Write \"SIZE=\" & size & vbLf\n" +
			"  Response.Write \"ISDIR=\" & isDir & vbLf\n" +
			"  Response.Write \"MTIME=\" & mtime & vbLf\n" +
			"  Response.Write \"ATIME=\" & mtime & vbLf\n" +
			"  Response.Write \"CTIME=\" & mtime & vbLf\n" +
			"  Response.Write \"MODE=\" & ((attr And 32)*4 + (attr And 1)*4 + (attr And 2)*2 + (attr And 4)) & vbLf\n" +
			"  Response.Write \"ATTRIBUTES=\" & attr & vbLf\n" +
			"End If"

	case "ASPX", "ASHX", "ASMX":
		if jpsexec.IsDotNetMode(card.Encryptor) {
			cmd = jpsexec.CallDotNet(jpsexec.OpStat, p)
			break
		}
		cmd = csStatExtended(csDialectOf(card), normPath(path), hash)

	default:
		return StatResult{}, methodNotSupported(lang)
	}

	timeout := TimeoutDefault
	if hash {
		// 大文件哈希是用户显式触发的，给足时间；普通属性仍用短超时。
		timeout = TimeoutUpload
	}
	resp := s.exec(ctx, card, cmd, timeout)
	// 页面/源码高亮装饰会混进 KEY=VALUE，先剥掉再解析。
	body := shell.StripBanner(resp.RawBody)
	// PHP open_basedir 越界时 stat 会失败；只在单文件上降级到 ls -ldL。
	statFallback := func() (StatResult, bool) {
		if lang != "PHP" {
			return StatResult{}, false
		}
		st, err := s.phpShellStat(ctx, card, p, hash)
		if err != nil {
			return StatResult{}, false
		}
		s.markShell(card, p)
		return st, true
	}
	if resp.Err != nil && resp.Status != 404 {
		if st, ok := statFallback(); ok {
			return st, nil
		}
		return StatResult{}, resp.Err
	}
	if strings.HasPrefix(body, "EXISTS:NO") {
		if st, ok := statFallback(); ok {
			return st, nil
		}
		return StatResult{}, fmt.Errorf("文件不存在: %s", path)
	}
	if body == "" {
		if st, ok := statFallback(); ok {
			return st, nil
		}
		return StatResult{}, fmt.Errorf("获取属性失败: 空响应")
	}
	if strings.HasPrefix(body, "ERR") || strings.HasPrefix(body, "Parse error") || strings.Contains(body, "Fatal error") {
		if st, ok := statFallback(); ok {
			return st, nil
		}
		return StatResult{}, fmt.Errorf("获取属性失败: %s", clip(body, 200))
	}

	fields := parseKV(body)
	return StatResult{Raw: body, Fields: fields}, nil
}

// parseKV 解析 KEY=VALUE 多行（容忍 log 前缀行）。
func parseKV(body string) map[string]string {
	out := map[string]string{}
	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || !strings.Contains(line, "=") {
			continue
		}
		idx := strings.Index(line, "=")
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		if key == "" || strings.ContainsAny(key, " \t<>") {
			continue
		}
		out[key] = val
	}
	return out
}

// csStatExtended 生成 C# 扩展属性脚本（hash=true 时含 MD5/SHA1，
// 比 Java 的 CodeGen.Stat 字段更多）。
func csStatExtended(d csgen.Dialect, path string, hash bool) string {
	body := "    try {\n" +
		"        var target = " + csgen.CSString(path) + ";\n" +
		"        if (Directory.Exists(target)) {\n" +
		"            var di = new DirectoryInfo(target);\n" +
		"            r.Write(\"NAME=\" + di.Name + \"\\n\");\n" +
		"            r.Write(\"PATH=\" + di.FullName + \"\\n\");\n" +
		"            r.Write(\"SIZE=0\\n\");\n" +
		"            r.Write(\"ISDIR=True\\n\");\n" +
		"            r.Write(\"ATIME=\" + di.LastAccessTime.ToString(\"yyyy-MM-dd HH:mm:ss\") + \"\\n\");\n" +
		"            r.Write(\"MTIME=\" + di.LastWriteTime.ToString(\"yyyy-MM-dd HH:mm:ss\") + \"\\n\");\n" +
		"            r.Write(\"CTIME=\" + di.CreationTime.ToString(\"yyyy-MM-dd HH:mm:ss\") + \"\\n\");\n" +
		"            r.Write(\"ATTRIBUTES=\" + di.Attributes + \"\\n\");\n" +
		"        } else if (File.Exists(target)) {\n" +
		"            var fi = new FileInfo(target);\n" +
		"            r.Write(\"NAME=\" + fi.Name + \"\\n\");\n" +
		"            r.Write(\"PATH=\" + fi.FullName + \"\\n\");\n" +
		"            r.Write(\"SIZE=\" + fi.Length + \"\\n\");\n" +
		"            r.Write(\"ISDIR=False\\n\");\n" +
		"            r.Write(\"ATIME=\" + fi.LastAccessTime.ToString(\"yyyy-MM-dd HH:mm:ss\") + \"\\n\");\n" +
		"            r.Write(\"MTIME=\" + fi.LastWriteTime.ToString(\"yyyy-MM-dd HH:mm:ss\") + \"\\n\");\n" +
		"            r.Write(\"CTIME=\" + fi.CreationTime.ToString(\"yyyy-MM-dd HH:mm:ss\") + \"\\n\");\n" +
		"            r.Write(\"ATTRIBUTES=\" + fi.Attributes + \"\\n\");\n"
	if hash {
		body += "            using (var md5 = System.Security.Cryptography.MD5.Create())\n" +
			"            using (var fs = File.OpenRead(target)) {\n" +
			"                var h = md5.ComputeHash(fs);\n" +
			"                var sb = new StringBuilder();\n" +
			"                foreach (var b in h) sb.Append(b.ToString(\"x2\"));\n" +
			"                r.Write(\"MD5=\" + sb.ToString() + \"\\n\");\n" +
			"            }\n" +
			"            using (var sha1 = System.Security.Cryptography.SHA1.Create())\n" +
			"            using (var fs = File.OpenRead(target)) {\n" +
			"                var h = sha1.ComputeHash(fs);\n" +
			"                var sb = new StringBuilder();\n" +
			"                foreach (var b in h) sb.Append(b.ToString(\"x2\"));\n" +
			"                r.Write(\"SHA1=\" + sb.ToString() + \"\\n\");\n" +
			"            }\n"
	}
	body += "        } else { r.Write(\"EXISTS:NO\"); }\n" +
		"    } catch (Exception ex) { r.Write(\"ERR:\" + ex.Message); }\n"
	return csWrapBody(d, "", body)
}
