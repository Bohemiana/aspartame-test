// Package ashx 是 ASHX（IHttpHandler，编译执行型）shell 的传输封装，
// 对等 Java service/protocol/AshxShellProtocol.java。
//
// 与 ASPX 完全对称，唯一区别：入口是 R.Run(HttpContext)（HttpContext 含 Request/Response/Server/...）。
package ashx

import (
	"context"

	"aspartame/internal/engine/encryptor"
	"aspartame/internal/engine/proto"
	"aspartame/internal/httpx"
)

// Type 是卡片类型常量。
const Type = "ASHX"

// SendCode 发送（已编码的）C# 源码给 a.ashx。
func SendCode(ctx context.Context, t *proto.Target, encodedCsSource string) *httpx.Response {
	return t.PostRaw(ctx, encodedCsSource)
}

// SendRawCode 发送原始 C# 源码（None 编码）。
func SendRawCode(ctx context.Context, t *proto.Target, csSource string) *httpx.Response {
	return SendCode(ctx, t, encryptor.EncodeCSSource(csSource, "none"))
}
