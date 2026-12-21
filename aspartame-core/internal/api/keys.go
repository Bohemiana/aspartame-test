package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"aspartame/internal/engine/encryptor"
	syncpkg "aspartame/internal/engine/sync"
	"aspartame/internal/model"
)

// 本文件是密钥类接口（对等 aspartame-web AspartameController 的 /api/rsa-keys 与 /api/sync-key）：
//   - /api/rsa-keys        GET 列表 / POST 生成
//   - /api/rsa-keys/{name} DELETE 删除
//   - /api/sync-key        GET 查看（默认掩码，?plain=1 明文）/ POST 保存
//
// 与 Java 的差异（stage3 计划 §8.6 决定）：GET /api/sync-key 默认只回掩码。

// rsaKeyBrief 是列表项（Java 只回 name + createTime）。
type rsaKeyBrief struct {
	Name       string `json:"name"`
	CreateTime string `json:"createTime"`
}

// handleRSAKeys 处理 /api/rsa-keys（GET 列表 / POST 生成 2048 位密钥对）。
func (s *Server) handleRSAKeys(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		keys, err := s.store.ListRSAKeys(ctx)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
			return
		}
		list := make([]rsaKeyBrief, 0, len(keys))
		for _, k := range keys {
			list = append(list, rsaKeyBrief{Name: k.Name, CreateTime: k.CreateTime})
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "keys": list})

	case http.MethodPost:
		var req struct {
			Name string `json:"name"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "名称不能为空"})
			return
		}
		pair, err := encryptor.GenerateKeyPair(2048)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
			return
		}
		rec := model.RSAKey{
			Name:       name,
			PublicKey:  pair.PublicKeyBase64,
			PrivateKey: pair.PrivateKeyBase64,
			CreateTime: time.Now().Format("2006-01-02 15:04:05"),
		}
		if err := s.store.SaveRSAKey(ctx, rec); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
			return
		}
		s.reloadRSAKeys(ctx)
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"message": "生成成功",
			"key": map[string]any{
				"name":       rec.Name,
				"publicKey":  rec.PublicKey,
				"privateKey": rec.PrivateKey,
				"createTime": rec.CreateTime,
			},
		})

	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
	}
}

// handleRSAKeyByName 处理 DELETE /api/rsa-keys/{name}。
func (s *Server) handleRSAKeyByName(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	if r.Method != http.MethodDelete {
		methodNotAllowed(w, http.MethodDelete)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/api/rsa-keys/")
	if unescaped, err := decodePathSegment(name); err == nil {
		name = unescaped
	}
	if name == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "缺少名称"})
		return
	}
	if err := s.store.DeleteRSAKey(r.Context(), name); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "删除成功"})
}

// reloadRSAKeys 让引擎重新装载全部 RSA 密钥（新增/删除后立即可用）。
func (s *Server) reloadRSAKeys(ctx context.Context) {
	if s.engine == nil {
		return
	}
	if err := s.engine.LoadRSAKeys(ctx); err != nil {
		slog.Warn("RSA 密钥重载失败：新增/删除的密钥本次不生效", "err", err)
	}
}

// handleSyncKey 处理 /api/sync-key（GET 查看 / POST 保存）。
//
// 合并形态（stage3 计划"口径核实结论"第 9 条）：本程序同时是同步服务端与客户端：
//   - 服务端校验密钥 = 环境变量 ASPARTAME_SYNC_KEYS + app_kv sync_key（keyId=default，
//     另注册到用户配置的 sync_key_id 别名上，方便对端用自定义 keyId）；
//   - 客户端出站配置 = app_kv sync_url / sync_key_id / sync_key。
func (s *Server) handleSyncKey(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	ctx := r.Context()

	switch r.Method {
	case http.MethodGet:
		key, _ := s.store.Setting(ctx, "sync_key")
		webURL, _ := s.store.Setting(ctx, "sync_url")
		keyID, _ := s.store.Setting(ctx, "sync_key_id")
		if strings.TrimSpace(keyID) == "" {
			keyID = syncpkg.DefaultKeyID
		}
		if r.URL.Query().Get("plain") != "1" {
			key = maskSecret(key)
		}
		role := "server"
		if s.desktop {
			role = "desktop"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"enabled": s.verifier.Enabled(),
			"keyId":   keyID,
			"key":     key,
			"webUrl":  webURL,
			// platformUrl 是「本机作为平台对外可访问的地址」，只服务端有值：
			// 复制配置永远用它，避免把保存过的对端地址（或客户端本地地址）带出去。
			"platformUrl": s.displayOrigin(r),
			"role":        role,
		})

	case http.MethodPost:
		var req struct {
			Key    *string `json:"key"`
			KeyID  string  `json:"keyId"`
			WebURL string  `json:"webUrl"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
			return
		}
		key := ""
		if req.Key != nil {
			key = strings.TrimSpace(*req.Key)
		}
		if len(key) > 512 {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "密钥过长（上限 512 字符）"})
			return
		}

		if err := s.store.SetSetting(ctx, "sync_key", key); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "保存失败: " + err.Error()})
			return
		}
		// 显式清空 = 用户主动关闭同步：置标记，重启后不再自动生成平台密钥。
		if key == "" {
			_ = s.store.SetSetting(ctx, "sync_key_off", "1")
		} else {
			_ = s.store.SetSetting(ctx, "sync_key_off", "")
		}
		keyID := strings.TrimSpace(req.KeyID)
		if keyID != "" {
			if err := s.store.SetSetting(ctx, "sync_key_id", keyID); err != nil {
				writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "保存失败: " + err.Error()})
				return
			}
		}
		if wu := strings.TrimSpace(req.WebURL); wu != "" {
			if err := s.store.SetSetting(ctx, "sync_url", wu); err != nil {
				writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "保存失败: " + err.Error()})
				return
			}
		}
		s.applyStoredSyncKeyExplicit(ctx)

		enabled := s.verifier.Enabled()
		msg := "同步密钥已保存并生效，另一台设备填同一把即可同步"
		if !enabled {
			msg = "已清空同步密钥，同步接口处于关闭状态"
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "enabled": enabled, "message": msg})

	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
	}
}

// applyStoredSyncKey 把 app_kv 里的 sync_key 注册进验签器（键为空 = 关闭）。
// applyStoredSyncKey 叠加库内保存的同步钥匙（启动路径）。
// key 为空时不动验签器：本函数在 LoadFromEnv 之后执行，而 SetKey(id, "") 的语义是
// 「删除该 id」——会把环境变量 ASPARTAME_SYNC_KEYS 配进来的钥匙一并删掉，
// 导致「环境变量优先」形同虚设（对端 401）。
func (s *Server) applyStoredSyncKey(ctx context.Context) {
	key, _ := s.store.Setting(ctx, "sync_key")
	if strings.TrimSpace(key) == "" {
		return
	}
	s.applySyncKeyValue(ctx, key)
}

// ensureAutoSyncKey 首次启动时自动生成平台同步密钥（32 字节随机，hex 64 位）。
// 这样服务端部署完就能被对端「从平台拉取」，不用先手工编一把钥匙。
// 桌面客户端不是平台：不自动生成。用户显式清空过（sync_key_off=1）也不再生成；
// 环境变量/库内已有密钥时不动。
func (s *Server) ensureAutoSyncKey(ctx context.Context) {
	if s.desktop || s.verifier.Enabled() {
		return
	}
	if off, _ := s.store.Setting(ctx, "sync_key_off"); off == "1" {
		return
	}
	key, _ := s.store.Setting(ctx, "sync_key")
	if strings.TrimSpace(key) == "" {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			slog.Warn("sync: 自动生成平台密钥失败", "err", err)
			return
		}
		key = hex.EncodeToString(buf)
		if err := s.store.SetSetting(ctx, "sync_key", key); err != nil {
			slog.Warn("sync: 保存自动生成的平台密钥失败", "err", err)
			return
		}
		slog.Info("sync: 已自动生成平台同步密钥（界面「同步」可查看/复制，对端填同一把即可拉取）")
	}
	s.applySyncKeyValue(ctx, key)
}

// applyStoredSyncKeyExplicit 用户显式保存后调用：空 key 也照应用（清空 = 删除该 keyId，关闭同步）。
func (s *Server) applyStoredSyncKeyExplicit(ctx context.Context) {
	key, _ := s.store.Setting(ctx, "sync_key")
	s.applySyncKeyValue(ctx, key)
}

// applySyncKeyValue 把 key 注册到 default 及用户自定义 keyId 上（key 为空 = 删除）。
func (s *Server) applySyncKeyValue(ctx context.Context, key string) {
	keyID, _ := s.store.Setting(ctx, "sync_key_id")
	s.verifier.SetKey(syncpkg.DefaultKeyID, key)
	if strings.TrimSpace(keyID) != "" && keyID != syncpkg.DefaultKeyID {
		s.verifier.SetKey(keyID, key)
	}
}

// maskSecret 生成密钥掩码（只留前 4 位）。
func maskSecret(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 4 {
		return "****"
	}
	return s[:4] + "****"
}

// displayOrigin 返回给界面展示的平台地址：
//   - 客户端（桌面壳）：始终返回空——它不是平台，复制本机地址没有意义；
//   - 服务端：优先用请求的 scheme://Host（浏览器从局域网/域名访问时就是它）；
//     从本机回环访问时，用本机第一个非回环 IPv4 + 同一端口兜底，
//     这样即使只在服务器上开 localhost，复制出去的也是可被客户端访问的地址。
func (s *Server) displayOrigin(r *http.Request) string {
	if s.desktop {
		return ""
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if p := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])); p == "http" || p == "https" {
		scheme = p
	}
	host := r.Host
	if fh := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]); fh != "" {
		host = fh
	}
	hostname := host
	port := ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		hostname, port = h, p
	}
	hostname = strings.Trim(hostname, "[]")
	if hostname == "" || hostname == "localhost" {
		hostname = ""
	}
	if ip := net.ParseIP(hostname); hostname != "" && ip != nil && ip.IsLoopback() {
		hostname = ""
	}
	if hostname != "" {
		return scheme + "://" + host
	}
	// 回环访问：换成本机局域网 IP。
	lan := firstLANIPv4()
	if lan == "" {
		return ""
	}
	if port == "" {
		return scheme + "://" + lan
	}
	return scheme + "://" + net.JoinHostPort(lan, port)
}

// firstLANIPv4 返回本机第一个非回环 IPv4（没有则空串）。
func firstLANIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil {
				return ipnet.IP.String()
			}
		}
	}
	return ""
}
