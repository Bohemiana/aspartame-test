// collect.go 是"凭据收集 / 敏感文件扫描 / 主机态势 / 漏洞检测 / 域枚举 / 截屏"接口。
//
// 目标端原则与 Potato 一致：优先只用系统自带命令（sh/cmd/netsh/reg/PowerShell），
// 解析全部在本地完成。mimikatz 的预上传/提取在 collect_mimikatz_upload.go 与
// potato_mimikatz.go。
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"aspartame/internal/engine/collect"
	"aspartame/internal/model"
)

const (
	collectCredsKey   = "collect_creds_v1"
	collectMaxFiles   = 200
	collectMaxCredits = 1000
	collectReadLimit  = 300 << 10
)

type credBook struct {
	Cards map[string][]collect.Credential `json:"cards"`
}

type collectRequest struct {
	Name  string   `json:"name"`
	Roots []string `json:"roots,omitempty"`
	Kind  string   `json:"kind,omitempty"`
}

func (s *Server) loadCredBook(ctx context.Context) map[string][]collect.Credential {
	out := map[string][]collect.Credential{}
	if s.store == nil {
		return out
	}
	raw, err := s.store.Setting(ctx, collectCredsKey)
	if err != nil || strings.TrimSpace(raw) == "" {
		return out
	}
	var book credBook
	if err := json.Unmarshal([]byte(raw), &book); err != nil || book.Cards == nil {
		return out
	}
	return book.Cards
}

func (s *Server) saveCredBook(ctx context.Context, cards map[string][]collect.Credential) error {
	if s.store == nil {
		return errors.New("数据层未初始化")
	}
	data, err := json.Marshal(credBook{Cards: cards})
	if err != nil {
		return err
	}
	return s.store.SetSetting(ctx, collectCredsKey, string(data))
}

// mergeCreds 合并去重（按 Credential.ID），返回新增条数。
func (s *Server) mergeCreds(ctx context.Context, card string, add []collect.Credential) (int, error) {
	if len(add) == 0 {
		return 0, nil
	}
	s.toolsMu.Lock()
	defer s.toolsMu.Unlock()
	cards := s.loadCredBook(ctx)
	list := cards[card]
	seen := map[string]bool{}
	for _, c := range list {
		seen[c.ID] = true
	}
	added := 0
	for _, c := range add {
		c = c.WithID()
		if seen[c.ID] {
			continue
		}
		seen[c.ID] = true
		list = append(list, c)
		added++
	}
	if len(list) > collectMaxCredits {
		list = list[len(list)-collectMaxCredits:]
	}
	cards[card] = list
	if err := s.saveCredBook(ctx, cards); err != nil {
		return 0, err
	}
	return added, nil
}

func (s *Server) decCollectCard(w http.ResponseWriter, r *http.Request) (*model.Card, collectRequest, bool) {
	var req collectRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return nil, req, false
	}
	card := s.cardByName(w, r, strings.TrimSpace(req.Name))
	if card == nil {
		return nil, req, false
	}
	return card, req, true
}

func (s *Server) collectWindows(ctx context.Context, card *model.Card) bool {
	return s.isWindowsTarget(ctx, card)
}

// handleCollectCreds: GET 列表 / POST 收集。
func (s *Server) handleCollectCreds(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	if r.Method == http.MethodGet {
		name := strings.TrimSpace(r.URL.Query().Get("name"))
		if name == "" {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "缺少 name 参数"})
			return
		}
		s.toolsMu.Lock()
		list := s.loadCredBook(r.Context())[name]
		s.toolsMu.Unlock()
		if list == nil {
			list = []collect.Credential{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "credentials": list})
		return
	}
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	card, _, ok := s.decCollectCard(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	run := s.toolRunner(card, 45*time.Second)
	windows := s.collectWindows(ctx, card)
	var creds []collect.Credential
	var warns []string
	if windows {
		creds, warns = collect.CollectWindows(ctx, run)
	} else {
		creds, warns = collect.CollectLinux(ctx, run)
	}
	added, err := s.mergeCreds(ctx, card.Name, creds)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "保存凭据失败: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true, "windows": windows, "found": len(creds), "added": added,
		"warnings": warns,
	})
}

// handleCollectCredsClear: POST 清空某卡片的凭据库。
func (s *Server) handleCollectCredsClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	var req collectRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil || strings.TrimSpace(req.Name) == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "缺少 name"})
		return
	}
	s.toolsMu.Lock()
	cards := s.loadCredBook(r.Context())
	delete(cards, req.Name)
	err := s.saveCredBook(r.Context(), cards)
	s.toolsMu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "凭据库已清空"})
}

// handleCollectScan: POST 扫描敏感文件并回填凭据。
func (s *Server) handleCollectScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	card, req, ok := s.decCollectCard(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Minute)
	defer cancel()
	windows := s.collectWindows(ctx, card)
	run := s.toolRunner(card, 30*time.Second)
	roots := req.Roots
	if len(roots) == 0 && strings.TrimSpace(card.WebshellDir) != "" {
		roots = []string{strings.TrimRight(card.WebshellDir, "/")}
	}
	paths, warns := collect.FindCandidates(ctx, windows, run, roots)
	if len(paths) > collectMaxFiles {
		paths = paths[:collectMaxFiles]
	}
	var hits []collect.ScanHit
	var creds []collect.Credential
	scanned := 0
	for _, p := range paths {
		if ctx.Err() != nil {
			warns = append(warns, "扫描超时，已返回部分结果")
			break
		}
		text, _, _, err := s.engine.Files().ReadText(ctx, card, p)
		if err != nil || text == "" || len(text) > collectReadLimit {
			continue
		}
		scanned++
		fileHits := collect.ScanText(p, text)
		hits = append(hits, fileHits...)
		for _, m := range collect.ExtractSecrets(text) {
			creds = append(creds, collect.Credential{Source: "config", Protocol: "secret", User: p,
				Secret: m.Value, SecretType: "note", Detail: m.Rule}.WithID())
		}
		if len(hits) > 500 {
			hits = hits[:500]
			warns = append(warns, "命中过多，已截断到 500 条")
			break
		}
	}
	added, _ := s.mergeCreds(ctx, card.Name, creds)
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true, "windows": windows, "candidates": len(paths), "scanned": scanned,
		"hits": hits, "credsAdded": added, "warnings": warns,
	})
}

// handleCollectSitrep: POST Windows 主机态势。
func (s *Server) handleCollectSitrep(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	card, _, ok := s.decCollectCard(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()
	if !s.collectWindows(ctx, card) {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "主机态势当前仅支持 Windows 目标"})
		return
	}
	sections, warns := collect.WindowsSitrep(ctx, s.toolRunner(card, 45*time.Second))
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "sections": sections, "warnings": warns})
}

// handleCollectVuln: POST 漏洞/风险启发式检测。
func (s *Server) handleCollectVuln(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	card, _, ok := s.decCollectCard(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	windows := s.collectWindows(ctx, card)
	findings, warns := collect.VulnCheck(ctx, windows, s.toolRunner(card, 45*time.Second))
	s.putVuln(card, findings, warns)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "windows": windows, "findings": findings, "warnings": warns})
}

// handleCollectKerberos: POST 域内 Kerberos 攻击面枚举。
func (s *Server) handleCollectKerberos(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	card, _, ok := s.decCollectCard(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	if !s.collectWindows(ctx, card) {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "域枚举仅支持 Windows 目标"})
		return
	}
	res, warns := collect.KerberosEnum(ctx, s.toolRunner(card, 60*time.Second))
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "result": res, "warnings": warns})
}

// handleCollectScreen: POST 截图 / 剪贴板（Windows）。
func (s *Server) handleCollectScreen(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	card, req, ok := s.decCollectCard(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if !s.collectWindows(ctx, card) {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "截屏/剪贴板仅支持 Windows 目标"})
		return
	}
	run := s.toolRunner(card, 60*time.Second)
	if strings.EqualFold(req.Kind, "clipboard") {
		text, err := collect.Clipboard(ctx, run)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "kind": "clipboard", "text": text})
		return
	}
	png, err := collect.Screenshot(ctx, run)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "kind": "screenshot", "image": png})
}

// handleCollectReuse: POST 在【目标机】上验证凭据可复用性（SMB/WinRM/SSH）。
func (s *Server) handleCollectReuse(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	var req struct {
		Name   string   `json:"name"`
		Hosts  []string `json:"hosts"`
		Method string   `json:"method"`
		User   string   `json:"user"`
		Secret string   `json:"secret"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return
	}
	card := s.cardByName(w, r, strings.TrimSpace(req.Name))
	if card == nil {
		return
	}
	if len(req.Hosts) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "缺少 hosts"})
		return
	}
	if len(req.Hosts) > 20 {
		req.Hosts = req.Hosts[:20]
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	windows := s.collectWindows(ctx, card)
	run := s.toolRunner(card, 45*time.Second)
	items := make([]collect.ReuseResult, 0, len(req.Hosts))
	for _, h := range req.Hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		ok, out := collect.ReuseCheck(ctx, windows, run, req.Method, h, req.User, req.Secret)
		items = append(items, collect.ReuseResult{Host: h, Method: req.Method, OK: ok, Output: out})
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "windows": windows, "items": items})
}

// handleCollectLateral: POST 在【目标机】上执行横向命令（wmic/winrs/schtasks/ssh）。
func (s *Server) handleCollectLateral(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	var req struct {
		Name    string `json:"name"`
		Host    string `json:"host"`
		Method  string `json:"method"`
		User    string `json:"user"`
		Secret  string `json:"secret"`
		Command string `json:"command"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return
	}
	card := s.cardByName(w, r, strings.TrimSpace(req.Name))
	if card == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	run := s.toolRunner(card, 60*time.Second)
	windows := s.collectWindows(ctx, card)
	ok, out := collect.LateralExec(ctx, windows, run, req.Method, req.Host, req.User, req.Secret, req.Command)
	slog.Info("collect: 横向执行", "card", card.Name, "host", req.Host, "method", req.Method, "ok", ok)
	writeJSON(w, http.StatusOK, map[string]any{"success": ok, "windows": windows, "output": out})
}

func errString(err error) string {
	if err == nil {
		return "文件为空"
	}
	return err.Error()
}
