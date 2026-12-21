package sync

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"aspartame/internal/httpx"
	"aspartame/internal/model"
)

// Result 是一次同步动作的响应（对等 Java WebSyncService 返回的 Map<String,Object>）。
type Result struct {
	Success bool
	Message string
	Count   int      // ping/pull 的卡片数
	Added   int      // push 新增
	Updated int      // push 更新
	Failed  int      // push 失败
	Errors  []string // push 失败明细（最多 10 条）
	Cards   []model.Card
	Status  int            // HTTP 状态码
	Raw     map[string]any // 原始响应（排障用）
}

// Client 是同步协议客户端（对等 Java com.Aspartame.service.sync.WebSyncService）。
//
// 三个动作一律 POST（GET 无自定义头，签名发不出去；POST 让"改了内容签名必失效"一致成立）。
type Client struct {
	BaseURL string // 例：http://127.0.0.1:9876（自动去尾部 /）
	KeyID   string // 默认 "default"
	Key     string
	HTTP    *httpx.Client
	Timeout time.Duration // 默认 10s
}

// NewClient 创建同步客户端（httpClient 为 nil 时用 httpx.New()）。
func NewClient(baseURL, keyID, key string, httpClient *httpx.Client) *Client {
	return &Client{BaseURL: baseURL, KeyID: keyID, Key: key, HTTP: httpClient}
}

// Ping 连通性自检（POST /api/sync/ping）。
func (c *Client) Ping(ctx context.Context) (*Result, error) {
	return c.request(ctx, "/api/sync/ping", "{}")
}

// Push 把本地卡片上传到远端（同名 upsert）。
func (c *Client) Push(ctx context.Context, cards []model.Card) (*Result, error) {
	return c.request(ctx, "/api/sync/push", ToJSONArrayCompact(cards))
}

// Pull 从远端拉取全部卡片。
func (c *Client) Pull(ctx context.Context) (*Result, error) {
	res, err := c.request(ctx, "/api/sync/pull", "{}")
	if err != nil {
		return nil, err
	}
	if res.Success {
		res.Cards = cardsFromAny(res.Raw["cards"])
	}
	return res, nil
}

// request 执行一次签名 POST 并解析响应。
func (c *Client) request(ctx context.Context, path, body string) (*Result, error) {
	base := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if base == "" {
		return nil, errors.New("未配置同步地址")
	}
	if strings.TrimSpace(c.Key) == "" {
		return nil, errors.New("未配置同步密钥")
	}
	keyID := c.KeyID
	if strings.TrimSpace(keyID) == "" {
		keyID = DefaultKeyID
	}

	ts := time.Now().UnixMilli()
	nonce := NewNonce()
	sig := Sign(c.Key, "POST", path, ts, nonce, body)

	headers := map[string]string{
		"Content-Type": "application/json; charset=UTF-8",
		HeaderKeyID:    keyID,
		HeaderTS:       strconv.FormatInt(ts, 10),
		HeaderNonce:    nonce,
		HeaderSig:      sig,
	}
	client := c.HTTP
	if client == nil {
		client = httpx.New()
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	resp := client.PostRaw(ctx, base+path, body, httpx.Options{
		Headers:         headers,
		RequestCharset:  "UTF-8",
		ResponseCharset: "UTF-8",
		ConnectTimeout:  timeout,
		ReadTimeout:     timeout,
	})
	if resp.Failed() {
		return nil, fmt.Errorf("无法连接到 Web 端，请检查地址与网络（%s）", resp.Error)
	}

	parsed := ParseObject(resp.Body)
	if parsed == nil {
		return nil, fmt.Errorf("Web 端返回了非 JSON 响应（HTTP %d）", resp.Status)
	}

	res := &Result{Status: resp.Status, Raw: parsed}
	if !resp.OK() {
		if _, has := parsed["success"]; !has {
			parsed["success"] = false
			parsed["message"] = fmt.Sprintf("Web 端返回 HTTP %d", resp.Status)
		}
	}
	res.Success = truthy(parsed["success"])
	res.Message = str(parsed, "message")
	res.Count = intVal(parsed["count"])
	res.Added = intVal(parsed["added"])
	res.Updated = intVal(parsed["updated"])
	res.Failed = intVal(parsed["failed"])
	res.Errors = strList(parsed["errors"])
	return res, nil
}

// truthy 宽容解析布尔（bool / "true" 忽略大小写）。
func truthy(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return strings.EqualFold(strings.TrimSpace(t), "true")
	default:
		return false
	}
}

// intVal 宽容解析整数（JSON number / float / string）。
func intVal(v any) int {
	switch t := v.(type) {
	case nil:
		return 0
	case float64:
		return int(t)
	case int:
		return t
	case int64:
		return int(t)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(t))
		return n
	default:
		if n, ok := v.(interface{ Int64() (int64, error) }); ok {
			if i, err := n.Int64(); err == nil {
				return int(i)
			}
		}
		if n, ok := v.(interface{ Float64() (float64, error) }); ok {
			if f, err := n.Float64(); err == nil {
				return int(f)
			}
		}
		return 0
	}
}

// strList 宽容解析字符串数组（errors 字段）。
func strList(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		out = append(out, fmt.Sprint(e))
	}
	return out
}
