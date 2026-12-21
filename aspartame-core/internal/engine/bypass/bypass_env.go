package bypass

import (
	"strconv"
	"strings"
)

// HtaccessServer 判断目标 Web 服务器是否会读取 .htaccess（Apache / LiteSpeed）。
func HtaccessServer(fields map[string]string) bool {
	if fields["APACHE"] == "1" {
		return true
	}
	sw := strings.ToLower(fields["SERVER_SW"])
	return strings.Contains(sw, "apache") || strings.Contains(sw, "litespeed")
}

// MethodEnvReason 在「原语都可用」之外检查手法的环境前提（服务器类型、文件读写等）。
func MethodEnvReason(m Method, fields map[string]string) string {
	fileWrite := fields["FILE_PUT"] == "1" || fields["FOPEN"] == "1"
	fileRead := fields["FILE_GET"] == "1" || fields["FOPEN"] == "1"
	switch m.ID {
	case "m_modcgi":
		if !HtaccessServer(fields) {
			return "目标不是 Apache / LiteSpeed，.htaccess 不会生效"
		}
		if !fileWrite {
			return "file_put_contents / fopen 均不可用，无法写入 .htaccess 与 CGI 脚本"
		}
		if !fileRead {
			return "file_get_contents / fopen 均不可用，无法读取 CGI 输出"
		}
		if fields["CHMOD"] != "1" {
			return "chmod() 已被禁用，CGI 脚本无法设置可执行权限"
		}
		if fields["URL_OPEN"] != "1" && fields["FSOCKOPEN"] != "1" {
			return "allow_url_fopen 已关闭且 fsockopen 不可用，无法取回 CGI 输出"
		}
	case "m_fpm":
		if !fileRead {
			return "file_get_contents / fopen 均不可用，无法读取命令输出"
		}
	case "m_fpm_ext":
		if targetIsWindows(fields) {
			return "FastCGI 扩展加载仅适用于 Linux / *nix 目标"
		}
	case "m_expect":
		if targetIsWindows(fields) {
			return "expect_popen 仅在 Linux / *nix 目标可用"
		}
	case "m_ldpreload":
		if !fileRead {
			return "file_get_contents / fopen 均不可用，无法读取命令输出"
		}
	case "m_gcuaf":
		if strings.Contains(strings.ToUpper(fields["OS"]), "WIN") {
			return "GC UAF 仅适用于 Linux / *nix 目标"
		}
		v := strings.TrimSpace(fields["VER"])
		if v == "" {
			return "未获取到 PHP 版本，无法确认是否在 GC UAF 影响范围（7.0 ~ 7.3）"
		}
		if VersionLessThan(v, "7.0") || !VersionLessThan(v, "7.4") {
			return "GC UAF 仅影响 PHP 7.0 ~ 7.3（当前 PHP " + v + "）"
		}
	case "m_jsonuaf":
		if targetIsWindows(fields) {
			return "Json Serializer UAF 仅适用于 Linux / *nix 目标"
		}
		return jsonUAFVersionReason(fields["VER"])
	case "m_btuaf":
		if targetIsWindows(fields) {
			return "Backtrace UAF 仅适用于 Linux / *nix 目标"
		}
		return btUAFVersionReason(fields["VER"])
	case "m_filteruaf":
		if targetIsWindows(fields) {
			return "php://filter UAF 仅适用于 Linux / *nix 目标"
		}
		return filterUAFVersionReason(fields["VER"])
	case "m_concat":
		if targetIsWindows(fields) {
			return "字符串拼接 UAF 仅适用于 Linux / *nix 目标"
		}
		return concatUAFVersionReason(fields["VER"])
	case "m_pcntl":
		if targetIsWindows(fields) {
			return "pcntl 仅在 Linux / *nix 目标可用"
		}
		if !fileRead {
			return "file_get_contents / fopen 均不可用，无法读取命令输出"
		}
	case "m_imap":
		if targetIsWindows(fields) {
			return "imap_open 注入仅在 Linux / *nix 目标可用"
		}
		if v := strings.ToLower(strings.TrimSpace(fields["IMAP_RSH"])); v == "0" || v == "off" || v == "false" || v == "no" {
			return "imap.enable_insecure_rsh 已关闭，imap_open 不会调用 ssh/rsh"
		}
		if fields["SSH"] == "0" && strings.TrimSpace(fields["BASEDIR"]) == "" {
			return "未找到 ssh/rsh 客户端，imap_open 注入无法执行命令"
		}
		if !fileRead {
			return "file_get_contents / fopen 均不可用，无法读取命令输出"
		}
	case "m_shock":
		if targetIsWindows(fields) {
			return "ShellShock 仅适用于 Linux / *nix 目标"
		}
		if fields["ERROR_LOG"] != "1" && fields["MAIL"] != "1" && fields["MB_SEND_MAIL"] != "1" {
			return "error_log / mail / mb_send_mail 均不可用，无法触发 sendmail 链"
		}
		if fields["READLINK"] == "1" && fields["BASH"] == "0" {
			return "/bin/sh 未指向 bash（ShellShock 需要存在 CVE-2014-6271 的 bash）"
		}
		if !fileRead {
			return "file_get_contents / fopen 均不可用，无法读取命令输出"
		}
	case "m_iconv", "m_iconv1", "m_iconv2":
		if targetIsWindows(fields) {
			return "iconv gconv 劫持仅适用于 Linux / *nix 目标"
		}
		if !fileWrite {
			return "file_put_contents / fopen 均不可用，无法写入 gconv-modules"
		}
		if !fileRead {
			return "file_get_contents / fopen 均不可用，无法读取命令输出"
		}
	case "m_com":
		if !targetIsWindows(fields) {
			return "COM 组件仅适用于 Windows 目标"
		}
	case "m_cve20244577":
		if !targetIsWindows(fields) {
			return "CVE-2024-4577 仅影响 Windows 上的 PHP-CGI"
		}
		if reason := cve20244577VersionReason(fields["VER"]); reason != "" {
			return reason
		}
		switch strings.ToLower(strings.TrimSpace(fields["SAPI"])) {
		case "", "cgi", "cgi-fcgi":
		default:
			return "当前 SAPI 为 " + fields["SAPI"] + "，CVE-2024-4577 需要 PHP-CGI（SAPI=cgi/cgi-fcgi）"
		}
	case "m_imagick":
		if !fileWrite {
			return "file_put_contents / fopen 均不可用，无法写入 MVG 文件"
		}
		if !fileRead {
			return "file_get_contents / fopen 均不可用，无法读取命令输出"
		}
	}
	return ""
}

// targetIsWindows 由探测到的 php_uname 判断目标是否 Windows。
func targetIsWindows(fields map[string]string) bool {
	return strings.Contains(strings.ToUpper(fields["OS"]), "WIN")
}

// jsonUAFVersionReason 返回 Json Serializer UAF 的版本不满足原因；空串表示在影响范围内。
func jsonUAFVersionReason(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "未获取到 PHP 版本，无法确认是否在 Json Serializer UAF 影响范围（7.1 ~ 7.3）"
	}
	if VersionLessThan(v, "7.1") || !VersionLessThan(v, "7.4") {
		return "Json Serializer UAF 仅影响 PHP 7.1 ~ 7.3（当前 PHP " + v + "）"
	}
	if VersionLessThan(v, "7.3") && !VersionLessThan(v, "7.2.19") {
		return "Json Serializer UAF 已在 PHP 7.2.19 修复（当前 PHP " + v + "）"
	}
	if !VersionLessThan(v, "7.3.6") {
		return "Json Serializer UAF 已在 PHP 7.3.6 修复（当前 PHP " + v + "）"
	}
	return ""
}

// btUAFVersionReason 返回 Backtrace UAF 的版本不满足原因；空串表示在影响范围内。
func btUAFVersionReason(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "未获取到 PHP 版本，无法确认是否在 Backtrace UAF 影响范围（7.0 ~ 7.4）"
	}
	if VersionLessThan(v, "7.0") || !VersionLessThan(v, "7.5") {
		return "Backtrace UAF 仅影响 PHP 7.0 ~ 7.4（当前 PHP " + v + "）"
	}
	if !VersionLessThan(v, "7.3") {
		if VersionLessThan(v, "7.4") && !VersionLessThan(v, "7.3.15") {
			return "Backtrace UAF 已在 PHP 7.3.15 修复（当前 PHP " + v + "）"
		}
		if !VersionLessThan(v, "7.4.3") {
			return "Backtrace UAF 已在 PHP 7.4.3 修复（当前 PHP " + v + "）"
		}
	}
	return ""
}

// cve20244577VersionReason 返回 CVE-2024-4577 的版本不满足原因；空串表示在影响范围内。
// 修复版本：8.1.29 / 8.2.20 / 8.3.8，8.4+ 不受影响。
func cve20244577VersionReason(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "未获取到 PHP 版本，无法确认是否受 CVE-2024-4577 影响"
	}
	switch {
	case VersionLessThan(v, "8.1"):
		return ""
	case VersionLessThan(v, "8.2"):
		if !VersionLessThan(v, "8.1.29") {
			return "CVE-2024-4577 已在 PHP 8.1.29 修复（当前 PHP " + v + "）"
		}
	case VersionLessThan(v, "8.3"):
		if !VersionLessThan(v, "8.2.20") {
			return "CVE-2024-4577 已在 PHP 8.2.20 修复（当前 PHP " + v + "）"
		}
	case VersionLessThan(v, "8.4"):
		if !VersionLessThan(v, "8.3.8") {
			return "CVE-2024-4577 已在 PHP 8.3.8 修复（当前 PHP " + v + "）"
		}
	default:
		return "CVE-2024-4577 已在 PHP 8.4 修复（当前 PHP " + v + "）"
	}
	return ""
}

// UnavailableReason 解释某手法为何不可用（RB7：UI 逐手法显示 [-] + 原因）。
func UnavailableReason(m Method, fields map[string]string, has map[string]bool) string {
	for _, need := range RequiredPrimitives(m) {
		if has[need] {
			continue
		}
		switch need {
		case "preg_replace":
			return "PHP " + fields["VER"] + " 已移除 preg_replace /e（需要 " + m.VersionHint + "）"
		case "create_function":
			return "PHP " + fields["VER"] + " 已移除 create_function（需要 " + m.VersionHint + "）"
		case "assert":
			return "assert 字符串求值不可用（需要 " + m.VersionHint + "；zend.assertions=-1 时也不生效）"
		case "system":
			return "system() 已被禁用，该手法内部仍需调用 system()，无法绕过"
		case "usort":
			return "usort() 已被禁用"
		case "unserialize":
			return "unserialize() 已被禁用或不存在"
		case "gc_collect_cycles":
			return "gc_collect_cycles() 已被禁用或不存在"
		case "json_encode":
			return "json_encode() 已被禁用或不存在"
		case "json_serializable":
			return "JsonSerializable 接口不存在"
		case "spl_fixed_array":
			return "SplFixedArray 类不存在（SPL 扩展未启用）"
		case "date_interval":
			return "DateInterval 类不存在"
		case "debug_backtrace":
			return "debug_backtrace() 已被禁用或不存在"
		case "str_shuffle":
			return "str_shuffle() 已被禁用（UAF 需要它避免 opcache 字符串驻留）"
		case "str_repeat":
			return "str_repeat() 已被禁用"
		case "stream_filter_register":
			return "stream_filter_register() 已被禁用或不存在"
		case "php_user_filter":
			return "php_user_filter 类不存在（无法注册用户流过滤器）"
		case "set_error_handler":
			return "set_error_handler() 已被禁用或不存在"
		case "pack":
			return "pack() 已被禁用或不存在"
		case "pcntl_exec":
			return "pcntl_exec() 已被禁用或不存在（pcntl 扩展未启用）"
		case "pcntl_fork":
			return "pcntl_fork() 已被禁用或不存在"
		case "pcntl_waitpid":
			return "pcntl_waitpid() 已被禁用或不存在"
		case "imap_open":
			return "imap_open() 已被禁用或不存在（imap 扩展未启用）"
		case "expect_popen":
			return "expect_popen() 已被禁用或不存在（expect 扩展未启用）"
		case "com":
			return "COM 类不存在（仅 Windows + 启用 COM 扩展时可用）"
		case "imagick":
			return "Imagick 扩展未加载"
		case "iconv_strlen":
			return "iconv_strlen() 已被禁用或不存在"
		case "file_get_contents":
			return "file_get_contents() 已被禁用（php://filter 触发不可用）"
		case "putenv":
			return "putenv() 已被禁用，无法注入环境变量"
		case "ffi":
			return "FFI 不可用（扩展未加载，或 ffi.enable 限制 Web 请求调用）"
		case "fsockopen":
			return "fsockopen() 已被禁用，无法连接本地 FastCGI"
		default:
			return "未检测到依赖原语 " + need + "（需要 " + m.VersionHint + "）"
		}
	}
	return ""
}

// VersionLessThan 简单版本比较：a < b。
func VersionLessThan(a, b string) bool {
	clean := func(parts []string, i int) int {
		if i >= len(parts) {
			return 0
		}
		digits := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, parts[i])
		if digits == "" {
			return 0
		}
		n, _ := strconv.Atoi(digits)
		return n
	}
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		va, vb := clean(pa, i), clean(pb, i)
		if va != vb {
			return va < vb
		}
	}
	return false
}
