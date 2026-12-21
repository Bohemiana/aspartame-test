// Package engine 是 Aspartame 的业务引擎门面，对等 Java 版 service/ 目录。
//
// 依赖方向：api → engine → {shell, encryptor, proto, command, httpx} → 目标 webshell；
// store 只被 engine/api 依赖。engine 不依赖 api，因此可被 CLI（aspartame probe/exec）直接调用。
//
// 子包（Stage 2 已落地标注 ✅）：
//
//	shell/       统一入口 Dispatcher + 响应解码 + OP 状态 ✅
//	encryptor/   各语言加密器（PHP/JSP/ASP/ASPX/ASMX + RSA）✅
//	csgen/       ASPX/ASHX/ASMX 的 C# 源码生成 ✅
//	proto/       协议驱动（aspx/ashx/asmx ✅；ecdh/magic Stage 2B）
//	connection/  连接类型判定 + 目标 OS 判定（收敛三套启发式）✅
//	command/     命令 → payload 翻译（PHP/JSP/ASP/C#）+ 探活 payload ✅
//	fileops/     文件列表/CRUD/上传/下载/压缩/搜索（Stage 4）
//	sysinfo/     ping/DNS/phpinfo/杀软识别/进程/netstat（Stage 7）
//	intranet/    网段发现/存活探测/端口扫描（Stage 7）
//	dbworkbench/ 数据库工作台（Stage 6）
//	revshell/ bypass/ generator/ agent/ sync/ proxy/（Stage 3/8）
package engine
