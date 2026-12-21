package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	syncpkg "aspartame/internal/engine/sync"
	"aspartame/internal/httpx"
)

// 本文件是同步接口，两套端点各司其职：
//
//   - 服务端（入站）：POST /api/sync/{ping,push,pull} —— 远程对端（Java web 版或另一
//     Go 实例）调我们。鉴权 = HMAC 请求签名（fail-closed），**不走本地一次性令牌**
//     （远程对端没有令牌；见 auth.go 的 guard 白名单）。
//   - 客户端动作（出站）：POST /api/sync/remote/{ping,push,pull} —— 本地 UI 驱动本进程
//     去调对端；读 app_kv 的 sync_url/sync_key_id/sync_key 配置。Java GUI 是进程内直接
//     调 WebSyncService，没有对应 HTTP 契约（stage3 计划偏差 #5）。

// 服务端三端点路径（免本地令牌的精确白名单）。
func isSyncServerPath(path string) bool {
	switch path {
	case "/api/sync/ping", "/api/sync/push", "/api/sync/pull":
		return true
	}
	return false
}

// handleSyncServer 处理入站同步请求（鉴权 = HMAC 签名，未配置密钥一律 401）。
func (s *Server) handleSyncServer(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "同步接口只接受 POST"})
		return
	}
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "message": "数据层未初始化"})
		return
	}
	ctx := r.Context()

	// 先读原始字节再验签——签名覆盖的就是它（body 上限 16MB，卡片文本远小于此）。
	body, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "读取请求体失败: " + err.Error()})
		return
	}
	reason := s.verifier.Verify(r.Method, r.URL.Path, string(body),
		r.Header.Get(syncpkg.HeaderKeyID), r.Header.Get(syncpkg.HeaderTS),
		r.Header.Get(syncpkg.HeaderNonce), r.Header.Get(syncpkg.HeaderSig))
	if reason != "" {
		s.recordAudit("sync", auditClientIP(r), r.UserAgent(), "平台同步验签失败: "+reason)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"success": false, "message": reason})
		return
	}
	s.recordAudit("sync", auditClientIP(r), r.UserAgent(), "收到平台同步请求: "+r.URL.Path)

	switch r.URL.Path {
	case "/api/sync/ping":
		cards, err := s.store.ListCards(ctx)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "连接正常", "count": len(cards)})

	case "/api/sync/push":
		cards := syncpkg.ListFromJSON(string(body))
		if len(cards) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"success": false,
				"message": "没有解析到任何卡片（请求体需为 shells 数组或单个卡片对象）",
			})
			return
		}
		added, updated, failed, errs := s.upsertCards(ctx, cards)
		writeJSON(w, http.StatusOK, upsertSummary("上传完成", added, updated, failed, errs))

	case "/api/sync/pull":
		cards, err := s.store.ListCards(ctx)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"count":   len(cards),
			"cards":   syncpkg.WireCards(cards),
		})

	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"success": false, "message": "未知同步端点"})
	}
}

// handleSyncRemote 处理本地 UI 触发的出站同步动作（默认令牌/Origin 闸门，与其它 /api/* 一致）。
func (s *Server) handleSyncRemote(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	ctx := r.Context()
	s.recordAudit("sync", auditClientIP(r), r.UserAgent(), "发起平台同步: "+r.URL.Path)

	switch r.URL.Path {
	case "/api/sync/remote/ping":
		res, err := s.syncRemoteClient(ctx)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
			return
		}
		result, err := res.Ping(ctx)
		s.writeSyncResult(w, result, err)

	case "/api/sync/remote/push":
		client, err := s.syncRemoteClient(ctx)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
			return
		}
		local, err := s.store.ListCards(ctx)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
			return
		}
		if len(local) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "本地没有可上传的卡片"})
			return
		}
		result, err := client.Push(ctx, local)
		s.writeSyncResult(w, result, err)

	case "/api/sync/remote/pull":
		client, err := s.syncRemoteClient(ctx)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
			return
		}
		result, err := client.Pull(ctx)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
			return
		}
		if !result.Success {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": result.Message})
			return
		}
		if len(result.Cards) == 0 {
			// 对端可达、验签通过，只是平台上还没卡片：按成功返回，避免误判成连接问题。
			writeJSON(w, http.StatusOK, map[string]any{
				"success": true,
				"count":   0,
				"added":   0,
				"updated": 0,
				"failed":  0,
				"message": "已连上平台，但平台上暂无卡片（可先在服务端建卡或上传）",
			})
			return
		}
		added, updated, failed, errs := s.upsertCards(ctx, result.Cards)
		msg := "拉取完成：新增 " + strconv.Itoa(added) + "，更新 " + strconv.Itoa(updated)
		if failed > 0 {
			msg += "，失败 " + strconv.Itoa(failed)
		}
		body := map[string]any{
			"success": failed == 0,
			"count":   len(result.Cards),
			"added":   added,
			"updated": updated,
			"failed":  failed,
			"message": msg,
		}
		if len(errs) > 0 {
			body["errors"] = errs
		}
		writeJSON(w, http.StatusOK, body)

	default:
		writeError(w, http.StatusNotFound, "not_found", "未知同步动作: "+r.URL.Path)
	}
}

// syncRemoteClient 按 app_kv 配置构造出站同步客户端。
func (s *Server) syncRemoteClient(ctx context.Context) (*syncpkg.Client, error) {
	url, _ := s.store.Setting(ctx, "sync_url")
	keyID, _ := s.store.Setting(ctx, "sync_key_id")
	key, _ := s.store.Setting(ctx, "sync_key")
	if strings.TrimSpace(url) == "" {
		return nil, errors.New("请先填写同步地址")
	}
	if strings.TrimSpace(key) == "" {
		return nil, errors.New("请先填写同步密钥")
	}
	if strings.TrimSpace(keyID) == "" {
		keyID = syncpkg.DefaultKeyID
	}
	if s.syncHTTP == nil {
		s.syncHTTP = httpx.New()
	}
	return syncpkg.NewClient(url, keyID, key, s.syncHTTP), nil
}

// writeSyncResult 统一下发 ping/push 的客户端动作结果（协议层拒绝也是 200 + success:false）。
func (s *Server) writeSyncResult(w http.ResponseWriter, result *syncpkg.Result, err error) {
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	body := map[string]any{
		"success": result.Success,
		"message": result.Message,
		"count":   result.Count,
		"added":   result.Added,
		"updated": result.Updated,
		"failed":  result.Failed,
	}
	if len(result.Errors) > 0 {
		body["errors"] = result.Errors
	}
	writeJSON(w, http.StatusOK, body)
}
