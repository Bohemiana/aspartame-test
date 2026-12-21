package fileops

import (
	"context"
	"fmt"
	"strings"

	"aspartame/internal/engine/csgen"
	"aspartame/internal/engine/jpsexec"
	"aspartame/internal/model"
)

// 本文件对等 Java FileManageService 的 CRUD：
// deleteFile / createFolder / renameFile / copyFile / moveFile / chmod。
//
// 统一决策（Stage 4 细化计划 §4）：
//   - 改名/移动/复制走各语言原生 API（MovePath/CopyPath），二进制安全；
//   - 成败判定统一 OK/FAIL/ERR 前缀（shell.ParseOpStatus）。

// Delete 删除文件或目录。
func (s *Service) Delete(ctx context.Context, card *model.Card, path string, isDirectory bool) OpResult {
	defer s.invalidateListCache(card)
	lang := langOf(card)
	p := sanitizePath(normPath(path), lang)

	var cmd string
	switch lang {
	case "PHP":
		if isDirectory {
			cmd = "function rrmdir($dir) {" +
				"    if (is_dir($dir)) {" +
				"        $objects = scandir($dir);" +
				"        foreach ($objects as $object) {" +
				"            if ($object != '.' && $object != '..') {" +
				"                if (is_dir($dir . '/' . $object)) rrmdir($dir . '/' . $object);" +
				"                else @unlink($dir . '/' . $object);" +
				"            }" +
				"        }" +
				"        @rmdir($dir);" +
				"    }" +
				"}" +
				"rrmdir('" + p + "');" +
				"echo is_dir('" + p + "') ? 'FAIL' : 'OK';"
		} else {
			cmd = "unlink('" + p + "');" +
				"echo file_exists('" + p + "') ? 'FAIL' : 'OK';"
		}
	case "JSP":
		if jpsexec.IsMode(card.Encryptor) {
			if isDirectory {
				cmd = jpsexec.Call(jpsexec.OpRm, p, "1")
			} else {
				cmd = jpsexec.Call(jpsexec.OpRm, p, "0")
			}
			break
		}
		if isDirectory {
			cmd = "java.nio.file.Files.walk(java.nio.file.Paths.get(\"" + p + "\"))" +
				"    .sorted(java.util.Comparator.reverseOrder())" +
				"    .forEach(x -> { try { java.nio.file.Files.deleteIfExists(x); } catch (Exception e) {} });" +
				"out.print(java.nio.file.Files.exists(java.nio.file.Paths.get(\"" + p + "\")) ? \"FAIL\" : \"OK\");"
		} else {
			cmd = "java.nio.file.Files.deleteIfExists(java.nio.file.Paths.get(\"" + p + "\"));" +
				"out.print(java.nio.file.Files.exists(java.nio.file.Paths.get(\"" + p + "\")) ? \"FAIL\" : \"OK\");"
		}
	case "ASP":
		cmd = aspDeleteScript(vbsString(p), isDirectory, true)
	case "ASPX", "ASHX", "ASMX":
		if jpsexec.IsDotNetMode(card.Encryptor) {
			if isDirectory {
				cmd = jpsexec.CallDotNet(jpsexec.OpRm, p, "1")
			} else {
				cmd = jpsexec.CallDotNet(jpsexec.OpRm, p, "0")
			}
			break
		}
		cmd = csgen.Rm(csDialectOf(card), normPath(path))
	default:
		return failResult("删除失败", "不支持的Shell类型: "+lang)
	}

	op, detail, err := s.execOp(ctx, card, cmd, TimeoutDefault)
	if err != nil {
		if s.shellReady(card) {
			return s.phpShellDelete(ctx, card, p, isDirectory)
		}
		return failResult("删除失败", err.Error())
	}
	if op.OK() {
		if isDirectory {
			return okResult("目录删除成功")
		}
		return okResult("文件删除成功")
	}
	if s.shellReady(card) {
		if res := s.phpShellDelete(ctx, card, p, isDirectory); res.Success {
			return res
		}
	}
	what := "文件"
	if isDirectory {
		what = "目录"
	}
	return failResult(what+"删除失败: "+opDetail(op.Detail, detail), detail)
}

// Mkdir 创建目录（含父目录）。
func (s *Service) Mkdir(ctx context.Context, card *model.Card, path string) OpResult {
	defer s.invalidateListCache(card)
	lang := langOf(card)
	p := sanitizePath(normPath(path), lang)

	var cmd string
	switch lang {
	case "PHP":
		cmd = "mkdir('" + p + "', 0777, true);" +
			"echo is_dir('" + p + "') ? 'OK' : 'FAIL';"
	case "JSP":
		if jpsexec.IsMode(card.Encryptor) {
			cmd = jpsexec.Call(jpsexec.OpMkdir, p)
			break
		}
		cmd = "java.nio.file.Files.createDirectories(java.nio.file.Paths.get(\"" + p + "\"));" +
			"out.print(java.nio.file.Files.exists(java.nio.file.Paths.get(\"" + p + "\")) ? \"OK\" : \"FAIL\");"
	case "ASP":
		pathExpr := vbsString(p)
		cmd = "Set fso = CreateObject(\"Scripting.FileSystemObject\")\n" +
			"If Not fso.FolderExists(" + pathExpr + ") Then\n" +
			"    fso.CreateFolder " + pathExpr + "\n" +
			"End If\n" +
			"If fso.FolderExists(" + pathExpr + ") Then\n" +
			"    Response.Write \"OK\"\n" +
			"Else\n" +
			"    Response.Write \"FAIL\"\n" +
			"End If"
	case "ASPX", "ASHX", "ASMX":
		if jpsexec.IsDotNetMode(card.Encryptor) {
			cmd = jpsexec.CallDotNet(jpsexec.OpMkdir, p)
			break
		}
		cmd = csgen.Mkdir(csDialectOf(card), normPath(path))
	default:
		return failResult("创建文件夹失败", "不支持的Shell类型: "+lang)
	}

	op, detail, err := s.execOp(ctx, card, cmd, TimeoutDefault)
	if err != nil {
		if s.shellReady(card) {
			return s.phpShellMkdir(ctx, card, p)
		}
		return failResult("创建文件夹失败", err.Error())
	}
	if op.OK() {
		return okResult("文件夹创建成功")
	}
	if s.shellReady(card) {
		if res := s.phpShellMkdir(ctx, card, p); res.Success {
			return res
		}
	}
	return failResult("文件夹创建失败: "+opDetail(op.Detail, detail), detail)
}

// MovePath 把 src 移动/改名为 dst（完整目标路径，含新文件名）。
func (s *Service) MovePath(ctx context.Context, card *model.Card, src, dst string) OpResult {
	defer s.invalidateListCache(card)
	lang := langOf(card)
	src = normPath(src)
	dst = normPath(dst)
	if src == "" || dst == "" {
		return failResult("移动失败", "源路径或目标路径为空")
	}

	var cmd string
	switch lang {
	case "PHP":
		sq, dq := sanitizePath(src, lang), sanitizePath(dst, lang)
		cmd = "$to = '" + dq + "';" +
			"$parent = dirname($to);" +
			"if ($parent !== '' && $parent !== '.' && !is_dir($parent)) @mkdir($parent, 0777, true);" +
			"@rename('" + sq + "', $to);" +
			"echo (file_exists($to) || is_dir($to)) ? 'OK' : 'FAIL';"
	case "JSP":
		if jpsexec.IsMode(card.Encryptor) {
			cmd = jpsexec.Call(jpsexec.OpMove, sanitizePath(src, lang), sanitizePath(dst, lang))
			break
		}
		cmd = "java.nio.file.Path srcP = java.nio.file.Paths.get(\"" + sanitizePath(src, lang) + "\");" +
			"java.nio.file.Path dstP = java.nio.file.Paths.get(\"" + sanitizePath(dst, lang) + "\");" +
			"if (dstP.getParent() != null) java.nio.file.Files.createDirectories(dstP.getParent());" +
			"java.nio.file.Files.move(srcP, dstP, java.nio.file.StandardCopyOption.REPLACE_EXISTING);" +
			"out.print(\"OK\");"
	case "ASP":
		cmd = aspMoveScript(vbsString(src), vbsString(dst))
	case "ASPX", "ASHX", "ASMX":
		if jpsexec.IsDotNetMode(card.Encryptor) {
			cmd = jpsexec.CallDotNet(jpsexec.OpMove, sanitizePath(src, lang), sanitizePath(dst, lang))
			break
		}
		cmd = csMoveScript(csDialectOf(card), src, dst)
	default:
		return failResult("移动失败", "不支持的Shell类型: "+lang)
	}

	op, detail, err := s.execOp(ctx, card, cmd, TimeoutDefault)
	if err != nil {
		if s.shellReady(card) {
			return s.phpShellMove(ctx, card, src, dst)
		}
		return failResult("移动失败", err.Error())
	}
	if op.OK() {
		return okResult("移动成功")
	}
	if s.shellReady(card) {
		if res := s.phpShellMove(ctx, card, src, dst); res.Success {
			return res
		}
	}
	return failResult("移动失败: "+opDetail(op.Detail, detail), detail)
}

// CopyPath 把 src 复制为 dst（目录递归）。
func (s *Service) CopyPath(ctx context.Context, card *model.Card, src, dst string) OpResult {
	defer s.invalidateListCache(card)
	lang := langOf(card)
	src = normPath(src)
	dst = normPath(dst)
	if src == "" || dst == "" {
		return failResult("复制失败", "源路径或目标路径为空")
	}

	var cmd string
	switch lang {
	case "PHP":
		sq, dq := sanitizePath(src, lang), sanitizePath(dst, lang)
		cmd = "function rcopy($s,$d){" +
			"if(is_dir($s)){" +
			"if(!is_dir($d))mkdir($d,0777,true);" +
			"foreach(scandir($s) as $f){if($f=='.'||$f=='..')continue;rcopy($s.'/'.$f,$d.'/'.$f);}" +
			"}else{" +
			"$parent=dirname($d);if($parent!==''&&$parent!=='.'&&!is_dir($parent))@mkdir($parent,0777,true);" +
			"copy($s,$d);}" +
			"}" +
			"rcopy('" + sq + "','" + dq + "');" +
			"echo (file_exists('" + dq + "')||is_dir('" + dq + "')) ? 'OK' : 'FAIL';"
	case "JSP":
		if jpsexec.IsMode(card.Encryptor) {
			cmd = jpsexec.Call(jpsexec.OpCopy, sanitizePath(src, lang), sanitizePath(dst, lang))
			break
		}
		cmd = "final int[] rcopyErr = {0};" +
			"java.nio.file.Path rcopySrc = java.nio.file.Paths.get(\"" + sanitizePath(src, lang) + "\");" +
			"java.nio.file.Path rcopyDst = java.nio.file.Paths.get(\"" + sanitizePath(dst, lang) + "\");" +
			"java.nio.file.Files.walk(rcopySrc)" +
			"    .forEach(x -> { try {" +
			"        java.nio.file.Path t = rcopyDst.resolve(rcopySrc.relativize(x));" +
			"        if (t.getParent() != null) java.nio.file.Files.createDirectories(t.getParent());" +
			"        java.nio.file.Files.copy(x, t, java.nio.file.StandardCopyOption.REPLACE_EXISTING);" +
			"    } catch (Exception e) { rcopyErr[0]++; } });" +
			"out.print(rcopyErr[0] == 0 ? \"OK\" : \"FAIL:copy errors=\" + rcopyErr[0]);"
	case "ASP":
		cmd = aspCopyScript(vbsString(src), vbsString(dst))
	case "ASPX", "ASHX", "ASMX":
		if jpsexec.IsDotNetMode(card.Encryptor) {
			cmd = jpsexec.CallDotNet(jpsexec.OpCopy, sanitizePath(src, lang), sanitizePath(dst, lang))
			break
		}
		cmd = csCopyScript(csDialectOf(card), src, dst)
	default:
		return failResult("复制失败", "不支持的Shell类型: "+lang)
	}

	op, detail, err := s.execOp(ctx, card, cmd, TimeoutDefault)
	if err != nil {
		if s.shellReady(card) {
			return s.phpShellCopy(ctx, card, src, dst)
		}
		return failResult("复制失败", err.Error())
	}
	if op.OK() {
		return okResult("复制成功")
	}
	if s.shellReady(card) {
		if res := s.phpShellCopy(ctx, card, src, dst); res.Success {
			return res
		}
	}
	return failResult("复制失败: "+opDetail(op.Detail, detail), detail)
}

// Chmod 修改权限（mode 形如 "644"/"755"，可带前导 0）。
func (s *Service) Chmod(ctx context.Context, card *model.Card, path, mode string) OpResult {
	defer s.invalidateListCache(card)
	lang := langOf(card)
	m := strings.TrimSpace(mode)
	if strings.HasPrefix(m, "0") && len(m) == 4 {
		m = m[1:]
	}
	if len(m) != 3 || !isOctal(m) {
		return failResult("权限修改失败", "权限格式应为 3 位八进制数, 如 644")
	}
	p := sanitizePath(normPath(path), lang)

	var cmd string
	switch lang {
	case "PHP":
		cmd = "@chmod('" + p + "', 0" + m + ");" +
			"$x = @fileperms('" + p + "');" +
			"echo ($x !== false && substr(sprintf('%o', $x), -4) === '0" + m + "') ? 'OK' : 'FAIL';"
	case "JSP":
		if jpsexec.IsMode(card.Encryptor) {
			cmd = jpsexec.Call(jpsexec.OpChmod, p, m)
			break
		}
		cmd = "try { java.nio.file.Files.setPosixFilePermissions(java.nio.file.Paths.get(\"" + p + "\"), " +
			"java.nio.file.attribute.PosixFilePermissions.fromString(\"" + octalToPosix(m) + "\")); out.print(\"OK\"); " +
			"} catch (Exception e) { out.print(\"FAIL: \" + e.getMessage()); }"
	case "ASP":
		grant := "N"
		switch m[0] {
		case '7', '5':
			grant = "F"
		case '6', '4':
			grant = "R"
		}
		cmd = "Set sh = CreateObject(\"WScript.Shell\"):" +
			"sh.Run \"%COMSPEC% /c icacls \"\"\" & Replace(" + vbsString(p) + ", \"\\\", \"\\\\\") & \"\"\" /grant Everyone:" + grant + "\", 0, True:" +
			"Response.Write \"OK\""
	case "ASPX", "ASHX", "ASMX":
		if jpsexec.IsDotNetMode(card.Encryptor) {
			cmd = jpsexec.CallDotNet(jpsexec.OpChmod, p, m)
			break
		}
		grant := "N"
		switch m[0] {
		case '7', '5':
			grant = "F"
		case '6', '4':
			grant = "R"
		}
		body := "    try {\n" +
			"        var target = " + csgen.CSString(p) + ";\n" +
			"        if (!File.Exists(target) && !Directory.Exists(target)) { r.Write(\"FAIL: not found\"); return; }\n" +
			"        var psi = new System.Diagnostics.ProcessStartInfo(\"cmd.exe\", \"/c icacls \\\"\" + target.Replace(\"\\\\\", \"\\\\\\\\\") + \"\\\" /grant Everyone:" + grant + "\") { UseShellExecute = false, CreateNoWindow = true };\n" +
			"        using (var p2 = System.Diagnostics.Process.Start(psi)) { p2.WaitForExit(); }\n" +
			"        r.Write(\"OK\");\n" +
			"    } catch (Exception ex) { r.Write(\"FAIL: \" + ex.Message); }\n"
		cmd = csWrapBody(csDialectOf(card), "", body)
	default:
		return failResult("权限修改失败", "不支持的Shell类型: "+lang)
	}

	op, detail, err := s.execOp(ctx, card, cmd, TimeoutDefault)
	if err != nil {
		if s.shellReady(card) {
			return s.phpShellChmod(ctx, card, p, m)
		}
		return failResult("权限修改失败", err.Error())
	}
	if op.OK() {
		return okResult("权限修改成功")
	}
	if s.shellReady(card) {
		if res := s.phpShellChmod(ctx, card, p, m); res.Success {
			return res
		}
	}
	return failResult("权限修改失败: "+opDetail(op.Detail, detail), detail)
}

// ---- ASP / C# 脚本片段 ----

func aspMoveScript(srcExpr, dstExpr string) string {
	return "Response.CodePage = 936\n" +
		"Response.Charset = \"GB2312\"\n" +
		"Dim fso\n" +
		"Set fso = CreateObject(\"Scripting.FileSystemObject\")\n" +
		"Dim src, dst, parentD\n" +
		"src = " + srcExpr + "\n" +
		"dst = " + dstExpr + "\n" +
		"parentD = fso.GetParentFolderName(dst)\n" +
		"If Len(parentD) > 0 Then\n" +
		"  If Not fso.FolderExists(parentD) Then fso.CreateFolder parentD\n" +
		"End If\n" +
		"If fso.FolderExists(src) Then\n" +
		"  fso.MoveFolder src, dst\n" +
		"Else\n" +
		"  fso.MoveFile src, dst\n" +
		"End If\n" +
		"If fso.FileExists(dst) Or fso.FolderExists(dst) Then\n" +
		"  Response.Write \"OK\"\n" +
		"Else\n" +
		"  Response.Write \"FAIL\"\n" +
		"End If"
}

func aspCopyScript(srcExpr, dstExpr string) string {
	return "Response.CodePage = 936\n" +
		"Response.Charset = \"GB2312\"\n" +
		"Dim fso\n" +
		"Set fso = CreateObject(\"Scripting.FileSystemObject\")\n" +
		"Dim finalDst, ok, src, dst, dstParent\n" +
		"src = " + srcExpr + "\n" +
		"dst = " + dstExpr + "\n" +
		"ok = False\n" +
		"If fso.FolderExists(dst) Then\n" +
		"    finalDst = dst & \"\\\" & fso.GetFileName(src)\n" +
		"Else\n" +
		"    finalDst = dst\n" +
		"End If\n" +
		"Dim p\n" +
		"p = InStrRev(finalDst, \"\\\")\n" +
		"If p > 0 Then\n" +
		"    dstParent = Left(finalDst, p - 1)\n" +
		"Else\n" +
		"    dstParent = \"\"\n" +
		"End If\n" +
		"If Len(dstParent) > 0 And Not fso.FolderExists(dstParent) Then\n" +
		"    fso.CreateFolder dstParent\n" +
		"End If\n" +
		"If fso.FileExists(src) Then\n" +
		"    fso.CopyFile src, finalDst, True\n" +
		"    ok = True\n" +
		"ElseIf fso.FolderExists(src) Then\n" +
		"    fso.CopyFolder src, finalDst, True\n" +
		"    ok = True\n" +
		"End If\n" +
		"If ok Then\n" +
		"    Response.Write \"OK\"\n" +
		"Else\n" +
		"    Response.Write \"FAIL\"\n" +
		"End If"
}

func csMoveScript(d csgen.Dialect, src, dst string) string {
	body := "    try {\n" +
		"        var src = " + csgen.CSString(src) + ";\n" +
		"        var dst = " + csgen.CSString(dst) + ";\n" +
		"        var pd = Path.GetDirectoryName(dst);\n" +
		"        if (!string.IsNullOrEmpty(pd) && !Directory.Exists(pd)) Directory.CreateDirectory(pd);\n" +
		"        if (Directory.Exists(src)) {\n" +
		"            Directory.Move(src, dst);\n" +
		"        } else {\n" +
		"            if (File.Exists(dst)) File.Delete(dst);\n" +
		"            File.Move(src, dst);\n" +
		"        }\n" +
		"        r.Write(\"OK\");\n" +
		"    } catch (Exception ex) { r.Write(\"FAIL: \" + ex.Message); }\n"
	return csWrapBody(d, "", body)
}

func csCopyScript(d csgen.Dialect, src, dst string) string {
	body := "    try {\n" +
		"        var src = " + csgen.CSString(src) + ";\n" +
		"        var dst = " + csgen.CSString(dst) + ";\n" +
		"        var pd = Path.GetDirectoryName(dst);\n" +
		"        if (!string.IsNullOrEmpty(pd) && !Directory.Exists(pd)) Directory.CreateDirectory(pd);\n" +
		"        if (Directory.Exists(src)) {\n" +
		"            Directory.CreateDirectory(dst);\n" +
		"            var baseS = src.TrimEnd('\\\\', '/') + Path.DirectorySeparatorChar;\n" +
		"            foreach (var entry in Directory.GetFileSystemEntries(src, \"*\", SearchOption.AllDirectories)) {\n" +
		"                var rel = entry.Substring(baseS.Length);\n" +
		"                var t = Path.Combine(dst, rel);\n" +
		"                var td = Path.GetDirectoryName(t);\n" +
		"                if (!string.IsNullOrEmpty(td) && !Directory.Exists(td)) Directory.CreateDirectory(td);\n" +
		"                if (Directory.Exists(entry)) Directory.CreateDirectory(t);\n" +
		"                else File.Copy(entry, t, true);\n" +
		"            }\n" +
		"        } else {\n" +
		"            File.Copy(src, dst, true);\n" +
		"        }\n" +
		"        r.Write(\"OK\");\n" +
		"    } catch (Exception ex) { r.Write(\"FAIL: \" + ex.Message); }\n"
	return csWrapBody(d, "", body)
}

// ---- helpers ----

func isOctal(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '7' {
			return false
		}
	}
	return true
}

func octalToPosix(mode string) string {
	if len(mode) < 3 {
		return "rw-r--r--"
	}
	return triplet(mode[0]) + triplet(mode[1]) + triplet(mode[2])
}

func triplet(c byte) string {
	switch c {
	case '7':
		return "rwx"
	case '6':
		return "rw-"
	case '5':
		return "r-x"
	case '4':
		return "r--"
	case '3':
		return "-wx"
	case '2':
		return "-w-"
	case '1':
		return "--x"
	default:
		return "---"
	}
}

func opDetail(detail, raw string) string {
	if strings.TrimSpace(detail) != "" {
		return strings.TrimSpace(detail)
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "未知错误"
	}
	if len(raw) > 200 {
		raw = raw[:200] + "..."
	}
	return raw
}

var _ = fmt.Sprintf
