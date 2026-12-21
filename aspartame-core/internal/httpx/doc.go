// Package httpx 是统一的 HTTP 客户端层，对等 Java 版 util/HttpUtil.java。
//
// 目标 webshell 部署千奇百怪，这一层集中处理：
//   - 超时（默认 10s；文件上下载/压缩可传更长读超时）与可选网络层重试（默认关）
//   - 代理（含代理认证；按请求配置，连接池按代理分桶，支持多代理并存）
//   - charset（GBK ↔ UTF-8，请求体与响应体分别设置；未指定时按 BOM/Content-Type/UTF-8/GBK 探测）
//   - 调试日志（ASPARTAME_HTTP_DEBUG=1，敏感头/令牌脱敏）
//   - 自签证书放行；POST 默认强制 Content-Type: application/octet-stream（§8.3）
//
// 业务层不得直接 import net/http 构造目标端请求，一律走本包。
package httpx
