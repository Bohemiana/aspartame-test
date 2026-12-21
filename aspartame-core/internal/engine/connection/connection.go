// Package connection 判定"这张卡片该走哪种物理管道"，对等 Java service/connection/ConnectionType{,Mapping}.java。
//
// Java 原来把 if/else 散落在 ConnectionService / CommandService / FileManageService 里，
// 后来收敛成 ConnectionTypeMapping.resolve(lang, encryptor)；Go 版保持同一收敛点。
package connection

import (
	"strings"
)

// Type 是连接类型（与 Java ConnectionType 一一对应）。
type Type string

const (
	// FormPost 传统密码表单 POST（PHP/JSP 的兼容模式，服务端读 Request.Form(password)）。
	FormPost Type = "FORM_POST"
	// RawPost 无密码 raw body（PHP/JSP/ASP 的加密器模式；服务端 eval/Execute body）。
	RawPost Type = "RAW_POST"
	// CompileExec ASPX/ASHX：body 是（编码后的）C# 源码，服务端编译执行。
	CompileExec Type = "COMPILE_EXEC"
	// SoapEnvelope ASMX：body 是 SOAP 1.1 信封，<pass> 放编码后的 C# 源码。
	SoapEnvelope Type = "SOAP_ENVELOPE"
	// EcdhTunnel ECDH v2 加密隧道（Stage 2B）。
	EcdhTunnel Type = "ECDH_TUNNEL"
	// MagicTunnel MAGIC v3 加密隧道（一次性 DH + 棘轮；4 字节 LEN）。
	MagicTunnel Type = "MAGIC_TUNNEL"
	// MagicXorTunnel MAGIC_XOR 加密隧道（一次性 DH 换根 + 棘轮；HMAC 密钥流，无填充）。
	MagicXorTunnel Type = "MAGIC_XOR_TUNNEL"
)

// Resolve 把 (语言, 加密器) 映射到连接类型（Java ConnectionTypeMapping.resolve 的规则 +
// Go 新增的 PHP EVAL/INPUT_EVAL 拆分）。
func Resolve(lang, encryptor string) Type {
	l := strings.ToUpper(strings.TrimSpace(lang))
	e := strings.TrimSpace(encryptor)

	// 1. ECDH / MAGIC 都是独立隧道协议，绝不落到普通加密器分支
	if strings.EqualFold(e, "ECDH") || strings.EqualFold(e, "ECDH_XOR") {
		return EcdhTunnel
	}
	if strings.EqualFold(e, "MAGIC") {
		return MagicTunnel
	}
	if strings.EqualFold(e, "MAGIC_XOR") || strings.EqualFold(e, "MAGIC2") {
		// MAGIC2 为旧名（线格式未变），别名兼容存量卡片。
		return MagicXorTunnel
	}

	// 2. ASMX 永远走 SOAP 信封（信封是传输层，不随加密器变化）
	if l == "ASMX" {
		return SoapEnvelope
	}

	// 3. ASPX / ASHX 永远走 C# 编译执行
	if l == "ASPX" || l == "ASHX" {
		return CompileExec
	}

	// 4. ASP 服务端不支持任何客户端加密器（JSP 字节码 / C# 编译在 VBScript 里无效）→ 强制 raw body 明文
	if l == "ASP" {
		return RawPost
	}

	// 5. 空 / None → 传统 form POST（有 password）
	if e == "" || strings.EqualFold(e, "None") {
		return FormPost
	}

	// 6. PHP 的 EVAL 是传统密码 eval（@eval($_POST[password])），必须走 form POST；
	//    其它语言的 EVAL 仍是 raw body / 编译执行。INPUT_EVAL 继续走 raw body。
	if l == "PHP" && strings.EqualFold(e, "EVAL") {
		return FormPost
	}

	// 7. 其余（input_eval / none_eval / Base64 / ROT13 / XOR / Base58 / ASCII / HEX / RSA）都走 raw body
	return RawPost
}

// RequiresPassword 只有 FormPost 需要在 body 里带 password 参数。
func RequiresPassword(t Type) bool { return t == FormPost }

// IsTunnel 是否是加密隧道（ECDH/MAGIC/MAGIC_XOR）。
func IsTunnel(t Type) bool { return t == EcdhTunnel || t == MagicTunnel || t == MagicXorTunnel }
