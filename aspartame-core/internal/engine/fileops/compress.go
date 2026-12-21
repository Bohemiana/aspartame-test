package fileops

import (
	"context"
	"strings"

	"aspartame/internal/engine/csgen"
	"aspartame/internal/engine/jpsexec"
	"aspartame/internal/model"
)

// 本文件对等 Java FileManageService.compressToZip（120s 读超时）。
// ASP 走纯 VBScript stored-zip writer（vbs_zip.go）；CS 走 ZipFile.CreateFromDirectory。

// Compress 把 srcPath 压缩为 zip（zipPath 为空则源同目录 + 源名.zip）。
// 返回压缩后的 zip 完整路径（成功时）。
func (s *Service) Compress(ctx context.Context, card *model.Card, srcPath, zipPath string) (string, OpResult) {
	defer s.invalidateListCache(card)
	lang := langOf(card)
	srcPath = normPath(srcPath)
	if srcPath == "" {
		return "", failResult("压缩失败", "源路径为空")
	}
	if zipPath == "" {
		zipPath = joinPath(dirName(srcPath), baseName(srcPath)+".zip")
	}
	zipPath = normPath(zipPath)
	if !strings.HasSuffix(strings.ToLower(zipPath), ".zip") {
		zipPath += ".zip"
	}

	src := sanitizePath(srcPath, lang)
	dst := sanitizePath(zipPath, lang)

	var cmd string
	switch lang {
	case "PHP":
		cmd = "$zip = new ZipArchive();" +
			"$zip->open('" + dst + "', ZipArchive::CREATE | ZipArchive::OVERWRITE);" +
			"$base = '" + src + "';" +
			"function addZip($z, $p, $b) {" +
			"  if (is_dir($p)) {" +
			"    $z->addEmptyDir(str_replace($b, '', $p));" +
			"    foreach (scandir($p) as $f) {if($f=='.'||$f=='..')continue;addZip($z, $p.'/'.$f, $b);}" +
			"  } else {" +
			"    $z->addFile($p, ltrim(str_replace($b, '', $p), '/'));" +
			"  }" +
			"}" +
			"if (is_dir('" + src + "')) { addZip($zip, '" + src + "', '" + src + "'); } else { $zip->addFile('" + src + "', basename('" + src + "')); }" +
			"$zip->close();" +
			"echo file_exists('" + dst + "') ? 'OK' : 'FAIL';"
	case "JSP":
		if jpsexec.IsMode(card.Encryptor) {
			cmd = jpsexec.Call(jpsexec.OpZip, src, dst)
			break
		}
		cmd = "java.nio.file.Path zDst = java.nio.file.Paths.get(\"" + dst + "\");" +
			"if (zDst.getParent() != null) java.nio.file.Files.createDirectories(zDst.getParent());" +
			"java.io.FileOutputStream fos = new java.io.FileOutputStream(zDst.toFile());" +
			"java.util.zip.ZipOutputStream zos = new java.util.zip.ZipOutputStream(fos);" +
			"java.nio.file.Path zSrc = java.nio.file.Paths.get(\"" + src + "\");" +
			"java.util.stream.Stream<java.nio.file.Path> walker = java.nio.file.Files.walk(zSrc);" +
			"walker.forEach(x -> { try { String rel = zSrc.relativize(x).toString().replace('\\\\','/'); if (rel.isEmpty()) return; " +
			"if (java.nio.file.Files.isDirectory(x)) { zos.putNextEntry(new java.util.zip.ZipEntry(rel + \"/\")); zos.closeEntry(); } " +
			"else { zos.putNextEntry(new java.util.zip.ZipEntry(rel)); java.nio.file.Files.copy(x, zos); zos.closeEntry(); } } catch (Exception e) {} });" +
			"zos.close(); out.print(\"OK\");"
	case "ASP":
		cmd = "Response.CodePage = 936\n" +
			"Response.Charset = \"GB2312\"\n" +
			aspZipStoredVBS(vbsString(srcPath), vbsString(zipPath))
	case "ASPX", "ASHX", "ASMX":
		if jpsexec.IsDotNetMode(card.Encryptor) {
			cmd = jpsexec.CallDotNet(jpsexec.OpZip, src, dst)
			break
		}
		body := "    try {\n" +
			"        var src = " + csgen.CSString(srcPath) + ";\n" +
			"        var dst = " + csgen.CSString(zipPath) + ";\n" +
			"        var dd = Path.GetDirectoryName(dst);\n" +
			"        if (!string.IsNullOrEmpty(dd) && !Directory.Exists(dd)) Directory.CreateDirectory(dd);\n" +
			"        if (File.Exists(dst)) File.Delete(dst);\n" +
			"        if (Directory.Exists(src)) {\n" +
			"            System.IO.Compression.ZipFile.CreateFromDirectory(src, dst);\n" +
			"        } else if (File.Exists(src)) {\n" +
			"            using (var za = new System.IO.Compression.ZipArchive(System.IO.Compression.ZipFile.Open(dst, System.IO.Compression.ZipArchiveMode.Create))) {\n" +
			"                za.CreateEntryFromFile(src, Path.GetFileName(src), System.IO.Compression.CompressionLevel.Optimal);\n" +
			"            }\n" +
			"        } else { r.Write(\"ERR_NO_FILE:\" + src); return; }\n" +
			"        r.Write(\"OK\");\n" +
			"    } catch (Exception ex) { r.Write(\"FAIL: \" + ex.Message); }\n"
		cmd = csWrapBody(csDialectOf(card), "", body)
	default:
		return "", failResult("压缩失败", "不支持的Shell类型: "+lang)
	}

	op, detail, err := s.execOp(ctx, card, cmd, TimeoutCompress)
	if lang == "PHP" && s.shellReady(card) && (err != nil || !op.OK()) {
		// PHP ZipArchive 会受 open_basedir 限制；shell zip 只压缩用户选中的路径。
		if res := s.phpShellCompress(ctx, card, srcPath, zipPath); res.Success {
			return zipPath, res
		}
	}
	if err != nil {
		return "", failResult("压缩失败", err.Error())
	}
	if op.OK() {
		return zipPath, okResult("压缩成功: " + zipPath)
	}
	return "", failResult("压缩失败: "+opDetail(op.Detail, detail), detail)
}
