package shell

import "context"

type ctxKey int

const (
	longCommandKey ctxKey = iota
	laneKey
	jspKey
	bypassConsentKey
)

// WithBypassConsent 标记一次执行是否允许自动绕过 disable_functions。
// 只有终端链路会显式设置（默认 false，等待用户确认）；其它调用路径不设置，
// 保持原有的自动绕过语义（它们本身就是用户点按钮触发的明确操作）。
func WithBypassConsent(ctx context.Context, allowed bool) context.Context {
	return context.WithValue(ctx, bypassConsentKey, allowed)
}

// BypassConsent 返回 ctx 上的自动绕过授权；set=false 表示调用方没有设置策略。
func BypassConsent(ctx context.Context) (allowed bool, set bool) {
	v, ok := ctx.Value(bypassConsentKey).(bool)
	return v, ok
}

// WithLongCommand 标记终端类长命令：这类命令允许长时间占用隧道会话，
// 不参与“忙则换新会话”，避免用户的一条慢命令被文件操作顶掉。
func WithLongCommand(ctx context.Context) context.Context {
	return context.WithValue(ctx, longCommandKey, true)
}

// IsLongCommand 判断是否为终端长命令。
func IsLongCommand(ctx context.Context) bool {
	v, _ := ctx.Value(longCommandKey).(bool)
	return v
}

// WithLane 给一次执行指定隧道会话通道。并行上传的每个 worker 用不同 lane，
// 各自持有独立的 ECDH 会话（服务端需支持多会话；旧壳自动回退到串行）。
func WithLane(ctx context.Context, lane int) context.Context {
	if lane <= 0 {
		return ctx
	}
	return context.WithValue(ctx, laneKey, lane)
}

// LaneFrom 返回 ctx 上的会话通道号（0 = 默认通道）。
func LaneFrom(ctx context.Context) int {
	v, _ := ctx.Value(laneKey).(int)
	if v < 0 {
		return 0
	}
	return v
}

// WithJSPKey 标记一次终端执行所属的 JSP 常驻 Shell 会话 key。
// 只有终端链路会设置它；其它执行路径（/api/command、CLI）保持原一次性语义。
func WithJSPKey(ctx context.Context, key string) context.Context {
	if key == "" || len(key) > 64 {
		return ctx
	}
	return context.WithValue(ctx, jspKey, key)
}

// JSPKeyFrom 返回 ctx 上的 JSP 常驻 Shell key。
func JSPKeyFrom(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(jspKey).(string)
	if !ok || v == "" {
		return "", false
	}
	return v, true
}
