package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"aspartame/internal/model"
	"aspartame/internal/store"
)

// 本文件是"卡片 + 设置"的 HTTP 接口（对等 aspartame-web 的 AspartameController / SettingsController，D7）。
// 路径与 JSON 形状照搬 Java 版；Go 版在卡片 JSON 上补充 id/webshellDir/agent* 字段（兼容超集）。

// handleShells 处理 /api/shells 的 GET（列表）与 POST（新增）。
func (s *Server) handleShells(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	ctx := r.Context()

	switch r.Method {
	case http.MethodGet:
		cards, err := s.store.ListCards(ctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "store_error", err.Error())
			return
		}
		if cards == nil {
			cards = []model.Card{} // 空列表也要是 []，别给前端 null
		}
		writeJSON(w, http.StatusOK, cards)

	case http.MethodPost:
		var card model.Card
		if err := decodeJSON(r, &card); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		if strings.TrimSpace(card.Name) == "" || strings.TrimSpace(card.URL) == "" {
			writeError(w, http.StatusBadRequest, "bad_request", "name 与 url 必填")
			return
		}
		if _, err := s.store.AddCard(ctx, &card); err != nil {
			writeError(w, http.StatusInternalServerError, "store_error", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, successBody("添加成功"))

	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
	}
}

// handleShellByName 处理 /api/shells/{name}：DELETE 删除、PUT 更新（兼容旧调用）。
func (s *Server) handleShellByName(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	ctx := r.Context()
	name := strings.TrimPrefix(r.URL.Path, "/api/shells/")
	if name == "" || strings.Contains(name, "/") {
		writeError(w, http.StatusBadRequest, "bad_request", "缺少卡片名")
		return
	}
	// 名称里可能含 URL 特殊字符，路径解码交给 net/http（PathValue 不做二次解码）
	if unescaped, err := decodePathSegment(name); err == nil {
		name = unescaped
	}

	switch r.Method {
	case http.MethodDelete:
		if err := s.store.DeleteCardByName(ctx, name); err != nil {
			writeStoreDeleteError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, successBody("删除成功"))

	case http.MethodPut:
		s.updateShellByName(w, r, name)

	default:
		methodNotAllowed(w, http.MethodDelete, http.MethodPut)
	}
}

// handleShellUpdate 是 POST /api/shells/update?name=<原名>（Java 用 POST+query 规避 Tomcat 对 URL 特殊字符的限制）。
func (s *Server) handleShellUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	s.updateShellByName(w, r, r.URL.Query().Get("name"))
}

func (s *Server) updateShellByName(w http.ResponseWriter, r *http.Request, originalName string) {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	if strings.TrimSpace(originalName) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "缺少 name 参数（原始卡片名）")
		return
	}
	var card model.Card
	if err := decodeJSON(r, &card); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if strings.TrimSpace(card.Name) == "" || strings.TrimSpace(card.URL) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "name 与 url 必填")
		return
	}
	if err := s.store.UpdateCard(r.Context(), &card, originalName); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "卡片不存在: "+originalName)
			return
		}
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, successBody("更新成功"))
}

// handleSettings 处理 GET /api/settings（读取）与 POST /api/settings（部分更新，未提供的键保持原值）。
func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	ctx := r.Context()

	switch r.Method {
	case http.MethodGet:
		st, err := s.store.LoadSettings(ctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "store_error", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, st)

	case http.MethodPost:
		var patch map[string]json.RawMessage
		if err := decodeJSON(r, &patch); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		st, err := s.store.LoadSettings(ctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "store_error", err.Error())
			return
		}
		if err := applySettingsPatch(&st, patch); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		if err := s.store.SaveSettings(ctx, st); err != nil {
			writeError(w, http.StatusInternalServerError, "store_error", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, successBody("保存成功"))

	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
	}
}

// handleMigrateSources 返回探测到的旧库列表 + 迁移标记（GET /api/migrate/sources）。
func (s *Server) handleMigrateSources(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	migrated, marker, err := s.store.Migrated(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	sources := s.scanLegacy(r)
	if sources == nil {
		sources = []store.LegacySource{} // 空列表也要是 []，别给前端 null
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"dataDir":  s.opts.DataDir,
		"dbPath":   s.store.Path(),
		"migrated": migrated,
		"marker":   marker,
		"sources":  sources,
	})
}

// handleMigrateImport 执行导入（POST /api/migrate/import，body {"path": "..."}；path 为空则导入第一处探测结果）。
func (s *Server) handleMigrateImport(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	sources := s.scanLegacy(r)
	if len(sources) == 0 {
		writeError(w, http.StatusNotFound, "no_sources", "没有探测到可导入的旧库")
		return
	}
	target := sources[0]
	if req.Path != "" {
		found := false
		for _, src := range sources {
			if src.Path == req.Path {
				target, found = src, true
				break
			}
		}
		if !found {
			writeError(w, http.StatusNotFound, "no_sources", "指定路径不在探测结果里: "+req.Path)
			return
		}
	}

	sum, err := s.store.ImportLegacy(r.Context(), target)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "migrate_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "summary": sum})
}

// scanLegacy 用当前数据目录/exe 目录/工作目录探测旧库。
func (s *Server) scanLegacy(r *http.Request) []store.LegacySource {
	return store.ScanLegacy(r.Context(), s.store.Path(), s.legacyDirs())
}

// ---- helpers ----

// successBody 构造 Java 版风格的 {"success":true,"message":"..."}。
func successBody(msg string) map[string]any {
	return map[string]any{"success": true, "message": msg}
}

// decodeJSON 严格解码 JSON 请求体（拒绝未知字段太苛刻，这里只做大小限制与语法校验）。
func decodeJSON(r *http.Request, v any) error {
	if r.Body == nil {
		return errors.New("请求体为空")
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 4<<20))
	if err := dec.Decode(v); err != nil {
		return errors.New("JSON 解析失败: " + err.Error())
	}
	return nil
}

// methodNotAllowed 统一 405（并回显 Allow 头）。
func methodNotAllowed(w http.ResponseWriter, methods ...string) {
	w.Header().Set("Allow", strings.Join(methods, ", "))
	writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "方法不允许")
}

// writeStoreDeleteError 把删除类错误翻译成 HTTP 语义。
func writeStoreDeleteError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "卡片不存在")
		return
	}
	writeError(w, http.StatusInternalServerError, "store_error", err.Error())
}

// decodePathSegment 对路径里可能出现的 %xx 做一次反转义（卡片名可能含中文/空格）。
func decodePathSegment(s string) (string, error) {
	if !strings.Contains(s, "%") {
		return s, nil
	}
	return urlPathUnescape(s)
}

// applySettingsPatch 把 JSON 补丁叠加到现有设置上（未知键忽略）。
func applySettingsPatch(st *model.Settings, patch map[string]json.RawMessage) error {
	for k, raw := range patch {
		var target any
		switch k {
		case "proxy_enabled":
			target = &st.ProxyEnabled
		case "proxy_host":
			target = &st.ProxyHost
		case "proxy_port":
			target = &st.ProxyPort
		case "proxy_username":
			target = &st.ProxyUsername
		case "proxy_password":
			target = &st.ProxyPassword
		case "zoom_scale":
			target = &st.ZoomScale
		case "dark_mode":
			target = &st.DarkMode
		case "ping_targets":
			target = &st.PingTargets
		case "dns_targets":
			target = &st.DNSTargets
		case "language":
			target = &st.Language
		case "splash_enabled":
			target = &st.SplashEnabled
		case "splash_image_path":
			target = &st.SplashImagePath
		default:
			continue
		}
		if err := json.Unmarshal(raw, target); err != nil {
			return errors.New("字段 " + k + " 类型不对: " + err.Error())
		}
	}
	return nil
}
