package shell

import (
	"strings"

	"aspartame/internal/httpx"
	"aspartame/internal/model"
)

// 本文件对等 Java util/ProxyUtil.java：从卡片字段装配代理与自定义头。

// HeadersOf 解析卡片的 custom_header（格式：每行一个 "Header-Name: value"）。
func HeadersOf(card *model.Card) map[string]string {
	out := map[string]string{}
	if card == nil {
		return out
	}
	for _, line := range strings.Split(strings.ReplaceAll(card.CustomHeader, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		i := strings.Index(line, ":")
		if i <= 0 || i >= len(line)-1 {
			continue
		}
		key := strings.TrimSpace(line[:i])
		val := strings.TrimSpace(line[i+1:])
		if key != "" && val != "" {
			out[key] = val
		}
	}
	return out
}

// ProxyOf 从卡片装配代理配置（useProxy=false 时返回禁用配置；不回落到全局设置，
// 与 Java ProxyUtil.getCardProxy 一致）。
func ProxyOf(card *model.Card) *httpx.ProxyConfig {
	if card == nil || !card.UseProxy {
		return &httpx.ProxyConfig{}
	}
	pc := httpx.NewProxyConfig(true, card.ProxyHost, card.ProxyPort, card.ProxyUsername, card.ProxyPassword)
	pc.WarnOnce() // 勾了代理但配置无效时提示一次（Java warnOnce 语义）
	return pc
}
