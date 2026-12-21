package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"aspartame/internal/engine"
	"aspartame/internal/engine/generator"
	syncpkg "aspartame/internal/engine/sync"
	"aspartame/internal/model"
	"aspartame/internal/store"
)

// 本文件是 Stage 3 的"卡片操作"接口（对等 aspartame-web AspartameController 的对应片段）：
//   - GET  /api/encryptors      加密器清单（按语言；含 ECDH/MAGIC 伪条目）
//   - GET  /api/test?name=X     测试连接（ASPARTAME_TEST_OK 解析 + 回写 DB）
//   - POST /api/shells/import   粘贴导入（三形态 JSON，按 name upsert）
//   - /api/proxy-templates      代理模板 CRUD（GL3 起可写，对等 SettingsDialog）

// encryptorLanguages 固定字段顺序（对齐 Java LinkedHashMap：PHP,JSP,ASP,ASPX,ASHX,ASMX）。
type encryptorLanguages struct {
	PHP  []string `json:"PHP"`
	JSP  []string `json:"JSP"`
	ASP  []string `json:"ASP"`
	ASPX []string `json:"ASPX"`
	ASHX []string `json:"ASHX"`
	ASMX []string `json:"ASMX"`
}

// handleEncryptors 返回各语言的加密器名单（GET /api/encryptors）。
//
// 唯一真源是生成矩阵（generator.Combinations）：能生成什么，连接时才能选什么，
// 不再维护一份独立的"连接侧伪条目"清单。JSPX 生成品在建卡时归一到 JSP（FamilyLang）。
func (s *Server) handleEncryptors(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	order := []string{"PHP", "JSP", "ASP", "ASPX", "ASHX", "ASMX"}
	out := make(map[string][]string, len(order))
	seen := make(map[string]map[string]bool, len(order))
	for _, lang := range order {
		out[lang] = []string{}
		seen[lang] = map[string]bool{}
	}
	for _, c := range generator.Combinations() {
		lang := string(generator.FamilyLang(c.Lang))
		if _, ok := out[lang]; !ok {
			continue
		}
		name := c.EncryptDisplay
		if seen[lang][name] {
			continue
		}
		seen[lang][name] = true
		out[lang] = append(out[lang], name)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"languages": encryptorLanguages{
			PHP:  out["PHP"],
			JSP:  out["JSP"],
			ASP:  out["ASP"],
			ASPX: out["ASPX"],
			ASHX: out["ASHX"],
			ASMX: out["ASMX"],
		},
	})
}

// handleTestShell 处理 GET /api/test?name=X（已保存卡片；成功回写 os/lastOnlineTime/version 后回读）
// 与 POST /api/test（表单内存 payload，**不落库**；SH1 起卡片编辑用它做"测试连接不留残卡"）。
//
// 文案与 Java 逐条对齐（stage3 计划"口径核实结论"第 7 条）。
func (s *Server) handleTestShell(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	if s.engine == nil {
		writeError(w, http.StatusServiceUnavailable, "no_engine", "引擎未初始化")
		return
	}
	ctx := r.Context()

	var card *model.Card
	persist := false
	switch r.Method {
	case http.MethodGet:
		name := r.URL.Query().Get("name")
		c, err := s.store.GetCardByName(ctx, name)
		if err != nil {
			if err == store.ErrNotFound || name == "" {
				writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "Aspartame不存在"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
			return
		}
		card = c
		persist = true

	case http.MethodPost:
		var payload model.Card
		if err := decodeJSON(r, &payload); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		payload.Normalize()
		if strings.TrimSpace(payload.URL) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "URL 不能为空"})
			return
		}
		card = &payload

	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
		return
	}

	res := s.engine.Probe(ctx, card, engine.ExecOptions{})

	if !res.OK {
		message := "连接成功，但响应内容异常，可能密码错误或 Shell 已失效"
		switch {
		case strings.Contains(res.Body, "ASPARTAME_ERR_BCMATH"):
			message = "目标 PHP 缺少 bcmath 扩展：Base58 壳依赖它，请改用 Base64/None 重新生成壳"
		case res.Err != nil && res.Err.Error() != "":
			message = res.Err.Error()
		case res.Status == 0:
			message = "无法连接到目标"
		case res.Status < 200 || res.Status >= 400:
			message = "HTTP 状态码异常：" + strconv.Itoa(res.Status)
			if res.Status >= 500 && strings.EqualFold(strings.TrimSpace(card.Encryptor), "Base58") {
				message += "（PHP 壳内部报错；Base58 壳依赖 bcmath 扩展，目标可能未安装——建议改用 Base64/None 重新生成壳）"
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": message})
		return
	}

	osType := res.Fields["os"]
	lastOnline := time.Now().Format("2006-01-02 15:04:05")
	version := testVersion(res.Info)
	execFunc := strings.ToLower(strings.TrimSpace(res.Fields["exec"]))
	if persist {
		if err := s.store.UpdateCardRuntimeInfo(ctx, card.Name, osType, lastOnline, version, execFunc); err != nil {
			// 回写失败不影响测试结论（Java 同样只是顺带更新）
		}
	}
	message := "连接成功！Aspartame 响应正常"
	if enc := strings.ToUpper(strings.TrimSpace(card.Encryptor)); enc == "ECDH" || enc == "MAGIC" || enc == "MAGIC_XOR" {
		message += " (" + enc + ")"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success":        true,
		"message":        message,
		"os":             osType,
		"serverInfo":     parseServerInfo(res.Info, card.Type),
		"lastOnlineTime": lastOnline,
		"version":        version,
		// PHP 可用命令执行函数（system/shell_exec/…/none）：终端/命令执行据此选原语。
		"availableExecFunc": execFunc,
	})
}

// testVersion 取探测信息串第 4 段作为「版本」（对齐 Java ShellItemCard.updateVersion(parts[3])）。
func testVersion(info string) string {
	parts := strings.Split(info, "|")
	if len(parts) > 3 {
		return strings.TrimSpace(parts[3])
	}
	return ""
}

// parseServerInfo 从 ASPARTAME_TEST_OK 之后的 info 串拼展示文案。
//
// 探活字段顺序固定为 os|host|user|ver|addr|exec：
//   - PHP/JSP：user=parts[2]、版本=parts[3]、IP=parts[4]；
//   - ASPX/ASHX/ASMX：机器名=parts[1]、user=parts[2]、.NET 版本=parts[3]。
func parseServerInfo(info, shellType string) string {
	if info == "" {
		return ""
	}
	parts := strings.Split(info, "|")
	get := func(i int) string {
		if i < len(parts) {
			return strings.TrimSpace(parts[i])
		}
		return ""
	}
	upper := strings.ToUpper(strings.TrimSpace(shellType))
	if upper == "ASPX" || upper == "ASHX" || upper == "ASMX" {
		machine := get(1)
		user := get(2)
		version := get(3)
		sb := strings.Builder{}
		if user != "" {
			sb.WriteString("@" + user + " ")
		}
		if machine != "" {
			sb.WriteString(machine + " ")
		}
		if version != "" {
			sb.WriteString(".NET " + version)
		}
		return strings.TrimSpace(sb.String())
	}
	user := get(2)
	phpVersion := get(3)
	ip := get(4)
	sb := strings.Builder{}
	if user != "" {
		sb.WriteString("@" + user + " ")
	}
	if phpVersion != "" {
		sb.WriteString("PHP " + phpVersion + " ")
	}
	if ip != "" {
		sb.WriteString(ip)
	}
	return strings.TrimSpace(sb.String())
}

// handleProxyTemplates 代理模板 CRUD（GET 列表 / POST 新增 / PUT 更新 / DELETE ?id= 删除）。
//
// 由来：Go 版最早只有 GET（UI 需要模板下拉）；GL3 起对齐 Java GUI
// （SettingsDialog.java 增/改/删 + ProxyTemplateService 的 name 唯一约束）补齐写接口。
func (s *Server) handleProxyTemplates(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	ctx := r.Context()

	switch r.Method {
	case http.MethodGet:
		list, err := s.store.ListProxyTemplates(ctx)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
			return
		}
		if list == nil {
			list = []model.ProxyTemplate{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "templates": list})

	case http.MethodPost, http.MethodPut:
		var req struct {
			ID       int64  `json:"id"`
			Name     string `json:"name"`
			Host     string `json:"host"`
			Port     string `json:"port"`
			Username string `json:"username"`
			Password string `json:"password"`
			Enabled  *bool  `json:"enabled"` // 缺省 true（对齐 Java：新增时写 enabled=1）
		}
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		tpl := model.ProxyTemplate{
			ID:       req.ID,
			Name:     strings.TrimSpace(req.Name),
			Host:     strings.TrimSpace(req.Host),
			Port:     strings.TrimSpace(req.Port),
			Username: strings.TrimSpace(req.Username),
			Password: req.Password,
			Enabled:  true,
		}
		if req.Enabled != nil {
			tpl.Enabled = *req.Enabled
		}
		// 必填校验（对齐 Java：「请填写模板名称、代理地址和端口」）
		if tpl.Name == "" || tpl.Host == "" || tpl.Port == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"success": false,
				"message": "请填写模板名称、代理地址和端口",
			})
			return
		}
		// name 唯一（对齐 Java：撞 UNIQUE(name) 时报「可能已存在」/「已存在」）
		list, err := s.store.ListProxyTemplates(ctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "store_error", err.Error())
			return
		}
		for _, x := range list {
			if x.Name != tpl.Name {
				continue
			}
			if r.Method == http.MethodPost || x.ID != tpl.ID {
				msg := "添加失败，模板名称可能已存在"
				if r.Method == http.MethodPut {
					msg = "更新失败，模板名称已存在"
				}
				writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": msg})
				return
			}
		}
		if r.Method == http.MethodPost {
			if _, err := s.store.SaveProxyTemplate(ctx, tpl); err != nil {
				writeError(w, http.StatusInternalServerError, "store_error", err.Error())
				return
			}
			writeJSON(w, http.StatusOK, successBody("模板添加成功"))
			return
		}
		if tpl.ID == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "缺少模板 id"})
			return
		}
		if err := s.store.UpdateProxyTemplate(ctx, tpl); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "模板不存在")
				return
			}
			writeError(w, http.StatusInternalServerError, "store_error", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, successBody("模板更新成功"))

	case http.MethodDelete:
		id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if err != nil || id <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "缺少有效的模板 id"})
			return
		}
		if err := s.store.DeleteProxyTemplate(ctx, id); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "模板不存在")
				return
			}
			writeError(w, http.StatusInternalServerError, "store_error", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, successBody("模板删除成功"))

	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete)
	}
}

// handleShellsImport 处理 POST /api/shells/import（粘贴导入，本地会话鉴权；对等 Java importShells）。
func (s *Server) handleShellsImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "读取请求体失败: " + err.Error()})
		return
	}
	cards := syncpkg.ListFromJSON(string(body))
	if len(cards) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"success": false,
			"message": "没解析到卡片：请确认粘贴的是复制出来的卡片内容",
		})
		return
	}
	added, updated, failed, errs := s.upsertCards(r.Context(), cards)
	writeJSON(w, http.StatusOK, upsertSummary("导入完成", added, updated, failed, errs))
}

// upsertCards 按 name 把卡片写入本地库（存在→更新最新一条；不存在→新增）。
// 返回 added/updated/failed 与最多 10 条错误明细（对等 Java push/import 的循环语义）。
func (s *Server) upsertCards(ctx context.Context, cards []model.Card) (added, updated, failed int, errs []string) {
	existing := map[string]bool{}
	if cur, err := s.store.ListCards(ctx); err == nil {
		for _, c := range cur {
			existing[c.Name] = true
		}
	}
	for i := range cards {
		c := cards[i]
		var err error
		if existing[c.Name] {
			err = s.store.UpdateCard(ctx, &c, c.Name)
			if err == nil {
				updated++
			}
		} else {
			err = func() error { _, e := s.store.AddCard(ctx, &c); return e }()
			if err == nil {
				added++
				existing[c.Name] = true
			}
		}
		if err != nil {
			failed++
			if len(errs) < 10 {
				errs = append(errs, c.Name+": "+err.Error())
			}
		}
	}
	return added, updated, failed, errs
}

// upsertSummary 构造导入/推送的统一摘要体（对等 Java 文案）。
func upsertSummary(verb string, added, updated, failed int, errs []string) map[string]any {
	msg := verb + "：新增 " + strconv.Itoa(added) + "，更新 " + strconv.Itoa(updated)
	if failed > 0 {
		msg += "，失败 " + strconv.Itoa(failed)
	}
	body := map[string]any{
		"success": failed == 0,
		"added":   added,
		"updated": updated,
		"failed":  failed,
		"message": msg,
	}
	if len(errs) > 0 {
		body["errors"] = errs
	}
	return body
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
