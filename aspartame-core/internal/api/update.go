package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"aspartame/internal/engine/fileops"
)

const (
	updateURLKey   = "update_url"
	updateCacheKey = "update_cache"
	updateCheckTTL = 24 * time.Hour
	// defaultUpdateSource 是写死的默认更新源（github:owner/repo）；可在启动时用 --update-url 覆盖。
	defaultUpdateSource = "github:Bohemiana/aspartame-test"
)

// updateAsset 是某个平台/架构对应的安装包。
type updateAsset struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// updateManifest 是静态更新清单（发在 GitHub Releases 附件 / Pages / 任意 HTTPS 静态服务器）。
type updateManifest struct {
	Version      string                 `json:"version"`
	MinSupported string                 `json:"minSupported"`
	Notes        string                 `json:"notes"`
	ReleasedAt   string                 `json:"releasedAt"`
	Assets       map[string]updateAsset `json:"assets"`
}

type updateCache struct {
	CheckedAt time.Time      `json:"checkedAt"`
	Manifest  updateManifest `json:"manifest"`
}

// updateDownloadState 是已下载、待安装的新版本信息（只驻内存）。
type updateDownloadState struct {
	Path    string
	Version string
	SHA256  string
}

func platformKey() string {
	return runtime.GOOS + "-" + runtime.GOARCH
}

func isDevBuild(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	return v == "" || v == "dev" || strings.HasPrefix(v, "dev")
}

func normalizeVersion(v string) string {
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), "v"))
}

// versionGreater 比较 a 是否大于 b（按点分数字段；非数字后缀忽略）。
func versionGreater(a, b string) bool {
	trimNum := func(s string) int {
		n := 0
		for _, r := range strings.TrimSpace(s) {
			if r < '0' || r > '9' {
				break
			}
			n = n*10 + int(r-'0')
		}
		return n
	}
	pa := strings.Split(normalizeVersion(a), ".")
	pb := strings.Split(normalizeVersion(b), ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = trimNum(pa[i])
		}
		if i < len(pb) {
			y = trimNum(pb[i])
		}
		if x != y {
			return x > y
		}
	}
	return false
}

// updateSource 返回更新源地址：启动参数 > app_kv 设置。
func (s *Server) updateSource(ctx context.Context) string {
	if v := normalizeUpdateSource(s.opts.UpdateURL); v != "" {
		return v
	}
	if s.store != nil {
		if v, err := s.store.Setting(ctx, updateURLKey); err == nil {
			if v = normalizeUpdateSource(v); v != "" {
				return v
			}
		}
	}
	return defaultUpdateSource
}

// githubSlug 解析 github:owner/repo 形式的更新源。
func githubSlug(src string) (string, bool) {
	src = strings.TrimSpace(src)
	if len(src) < len("github:") || !strings.EqualFold(src[:len("github:")], "github:") {
		return "", false
	}
	slug := strings.TrimSpace(src[len("github:"):])
	parts := strings.Split(slug, "/")
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return "", false
	}
	return slug, true
}

// normalizeUpdateSource 归一化更新源：
//   - github:owner/repo 原样返回；
//   - https://github.com/owner/repo（可带 .git / 尾斜杠 / 多余路径）→ github:owner/repo；
//   - 其他地址原样返回（按静态 update.json 处理）。
func normalizeUpdateSource(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if _, ok := githubSlug(raw); ok {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	if strings.EqualFold(u.Host, "github.com") || strings.EqualFold(u.Host, "www.github.com") {
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
			repo := strings.TrimSuffix(parts[1], ".git")
			if repo != "" && parts[0] != "releases" {
				return "github:" + parts[0] + "/" + repo
			}
		}
	}
	return raw
}

// githubAPIBase 允许用环境变量指向本地 mock（测试用）。
func githubAPIBase() string {
	if v := strings.TrimSpace(os.Getenv("ASPARTAME_GITHUB_API")); v != "" {
		return strings.TrimRight(v, "/")
	}
	return "https://api.github.com"
}

// loadUpdateManifest 读取更新清单；非强制时 24h 内复用 app_kv 缓存。
// 更新源支持两种：github:owner/repo（查 Releases API）或静态 update.json 地址。
func (s *Server) loadUpdateManifest(ctx context.Context, src string, force bool) (updateManifest, time.Time, error) {
	if !force && s.store != nil {
		if raw, err := s.store.Setting(ctx, updateCacheKey); err == nil && raw != "" {
			var c updateCache
			if json.Unmarshal([]byte(raw), &c) == nil && !c.CheckedAt.IsZero() && time.Since(c.CheckedAt) < updateCheckTTL {
				return c.Manifest, c.CheckedAt, nil
			}
		}
	}
	var mf updateManifest
	var err error
	if slug, ok := githubSlug(src); ok {
		mf, err = fetchGitHubManifest(ctx, slug)
	} else {
		mf, err = fetchStaticManifest(ctx, src)
	}
	if err != nil {
		return updateManifest{}, time.Time{}, err
	}
	now := time.Now()
	if s.store != nil {
		if b, err := json.Marshal(updateCache{CheckedAt: now, Manifest: mf}); err == nil {
			_ = s.store.SetSetting(ctx, updateCacheKey, string(b))
		}
	}
	return mf, now, nil
}

// fetchStaticManifest 拉取静态 update.json 清单。
func fetchStaticManifest(ctx context.Context, src string) (updateManifest, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return updateManifest{}, err
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return updateManifest{}, err
	}
	defer resp.Body.Close() //nolint:errcheck // 只读响应
	if resp.StatusCode != http.StatusOK {
		return updateManifest{}, fmt.Errorf("更新源返回 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return updateManifest{}, err
	}
	if strings.HasPrefix(strings.TrimSpace(string(body)), "<") {
		return updateManifest{}, errors.New("该地址返回的是网页（HTML）而不是 update.json；如果这是 GitHub 仓库地址，请填 github:owner/repo（直接粘贴仓库主页链接也会自动识别）")
	}
	var mf updateManifest
	if err := json.Unmarshal(body, &mf); err != nil {
		return updateManifest{}, fmt.Errorf("更新清单不是合法 JSON: %w", err)
	}
	if strings.TrimSpace(mf.Version) == "" {
		return updateManifest{}, errors.New("更新清单缺少 version 字段")
	}
	return mf, nil
}

// ghRelease / ghAsset 是 GitHub Releases API 的最小字段集。
type ghAsset struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	URL    string `json:"browser_download_url"`
	Digest string `json:"digest"`
}

type ghRelease struct {
	TagName     string    `json:"tag_name"`
	Body        string    `json:"body"`
	PublishedAt string    `json:"published_at"`
	Assets      []ghAsset `json:"assets"`
}

// fetchGitHubManifest 调 GitHub Releases API，按当前平台挑资产并组装成统一清单。
func fetchGitHubManifest(ctx context.Context, slug string) (updateManifest, error) {
	apiURL := githubAPIBase() + "/repos/" + slug + "/releases/latest"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return updateManifest{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "aspartame-updater")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return updateManifest{}, err
	}
	defer resp.Body.Close() //nolint:errcheck // 只读响应
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return updateManifest{}, fmt.Errorf("仓库或 Release 不存在: %s", slug)
	case http.StatusForbidden, http.StatusTooManyRequests:
		return updateManifest{}, errors.New("GitHub API 触发限流（未认证每小时 60 次/IP），请稍后重试或改用静态 update.json")
	default:
		return updateManifest{}, fmt.Errorf("GitHub API 返回 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return updateManifest{}, err
	}
	var rel ghRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return updateManifest{}, fmt.Errorf("GitHub Release 响应不是合法 JSON: %w", err)
	}
	if strings.TrimSpace(rel.TagName) == "" {
		return updateManifest{}, errors.New("GitHub Release 缺少 tag_name")
	}
	mf := updateManifest{
		Version:    normalizeVersion(rel.TagName),
		Notes:      truncateRunes(strings.TrimSpace(rel.Body), 6000),
		ReleasedAt: rel.PublishedAt,
		Assets:     map[string]updateAsset{},
	}
	if asset, ok := matchReleaseAsset(rel.Assets, runtime.GOOS, runtime.GOARCH); ok {
		sha := ""
		d := strings.ToLower(strings.TrimSpace(asset.Digest))
		if strings.HasPrefix(d, "sha256:") {
			sha = strings.TrimPrefix(d, "sha256:")
		}
		mf.Assets[platformKey()] = updateAsset{URL: asset.URL, SHA256: sha, Size: asset.Size}
	}
	return mf, nil
}

// matchReleaseAsset 按 GOOS/GOARCH 别名匹配 Release 资产（只接受可直接替换的裸二进制）。
func matchReleaseAsset(assets []ghAsset, goos, goarch string) (ghAsset, bool) {
	osTokens := map[string][]string{
		"windows": {"windows", "win"},
		"linux":   {"linux"},
		"darwin":  {"darwin", "macos", "osx", "mac"},
		"freebsd": {"freebsd"},
	}[goos]
	archTokens := map[string][]string{
		"amd64": {"amd64", "x86_64", "x64"},
		"arm64": {"arm64", "aarch64"},
		"386":   {"386", "i386"},
	}[goarch]
	if len(osTokens) == 0 || len(archTokens) == 0 {
		return ghAsset{}, false
	}
	best := -1
	var pick ghAsset
	for _, a := range assets {
		n := strings.ToLower(a.Name)
		if strings.HasSuffix(n, ".zip") || strings.HasSuffix(n, ".gz") || strings.HasSuffix(n, ".tgz") ||
			strings.HasSuffix(n, ".bz2") || strings.HasSuffix(n, ".xz") || strings.HasSuffix(n, ".7z") {
			continue // 压缩包不能直接替换二进制
		}
		if strings.Contains(n, "checksum") || strings.Contains(n, "sha256") || strings.HasSuffix(n, ".sig") ||
			strings.HasSuffix(n, ".json") || strings.HasSuffix(n, ".txt") {
			continue
		}
		hasOS, hasArch := false, false
		for _, tkn := range osTokens {
			if strings.Contains(n, tkn) {
				hasOS = true
				break
			}
		}
		for _, tkn := range archTokens {
			if strings.Contains(n, tkn) {
				hasArch = true
				break
			}
		}
		if !hasOS || !hasArch {
			continue
		}
		score := 1
		for _, ot := range osTokens {
			for _, at := range archTokens {
				if strings.Contains(n, ot+"-"+at) || strings.Contains(n, ot+"_"+at) {
					score = 2
				}
			}
		}
		if score > best || (score == best && best >= 0 && len(a.Name) < len(pick.Name)) {
			best, pick = score, a
		}
	}
	return pick, best >= 0
}

// truncateRunes 按字符截断（避免把 UTF-8 截坏）。
func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// executableDirWritable 检测程序所在目录是否可写（决定能否自动替换二进制）。
func executableDirWritable() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	dir := filepath.Dir(exe)
	f, err := os.CreateTemp(dir, ".asp-update-probe-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

// checkPayload 组装 /api/update/check 的返回体。
func (s *Server) checkPayload(mf updateManifest, checkedAt time.Time, src string) map[string]any {
	key := platformKey()
	asset := mf.Assets[key]
	dev := isDevBuild(s.opts.Version)
	available := versionGreater(mf.Version, s.opts.Version)
	reason := ""
	if available && dev {
		reason = "当前是开发构建（dev）：只提示新版本，不支持自动替换"
	}
	if available && asset.URL == "" {
		reason = "更新源未提供当前平台的安装包: " + key
	}
	canSelf := available && asset.URL != "" && !dev
	if canSelf && strings.TrimSpace(asset.SHA256) == "" && reason == "" {
		reason = "该资产未提供 sha256（GitHub 未返回 digest），安装时将跳过校验"
	}
	if canSelf && !executableDirWritable() {
		canSelf = false
		reason = "程序所在目录不可写，无法自动替换（可手动下载替换）"
	}
	return map[string]any{
		"success":        true,
		"configured":     true,
		"updateUrl":      src,
		"currentVersion": s.opts.Version,
		"available":      available,
		"latestVersion":  mf.Version,
		"notes":          mf.Notes,
		"releasedAt":     mf.ReleasedAt,
		"assetKey":       key,
		"assetUrl":       asset.URL,
		"assetSize":      asset.Size,
		"canSelfUpdate":  canSelf,
		"reason":         reason,
		"checkedAt":      checkedAt.Format(time.RFC3339),
	}
}

// handleUpdateCheck 处理 GET /api/update/check[?force=1]。
func (s *Server) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	src := s.updateSource(ctx)
	if src == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"success":        true,
			"configured":     false,
			"currentVersion": s.opts.Version,
			"available":      false,
			"canSelfUpdate":  false,
			"message":        "未配置更新源",
		})
		return
	}
	mf, at, err := s.loadUpdateManifest(ctx, src, r.URL.Query().Get("force") == "1")
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"success":        false,
			"configured":     true,
			"updateUrl":      src,
			"currentVersion": s.opts.Version,
			"available":      false,
			"message":        "检查更新失败：" + err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, s.checkPayload(mf, at, src))
}

// handleUpdateConfig 处理 POST /api/update/config（保存更新源地址）。
func (s *Server) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return
	}
	var body struct {
		URL string `json:"url"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	raw := normalizeUpdateSource(body.URL)
	if raw != "" {
		if _, ok := githubSlug(raw); !ok {
			u, err := url.Parse(raw)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "更新源必须是 http(s) 地址或 github:owner/repo"})
				return
			}
		}
	}
	if err := s.store.SetSetting(r.Context(), updateURLKey, raw); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "保存失败: " + err.Error()})
		return
	}
	_ = s.store.SetSetting(r.Context(), updateCacheKey, "")
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "已保存"})
}

// handleUpdateDownload 处理 POST /api/update/download：下载并校验新版本二进制。
func (s *Server) handleUpdateDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()
	src := s.updateSource(ctx)
	if src == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "未配置更新源"})
		return
	}
	mf, _, err := s.loadUpdateManifest(ctx, src, false)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "读取更新清单失败: " + err.Error()})
		return
	}
	key := platformKey()
	asset := mf.Assets[key]
	if asset.URL == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "更新源未提供当前平台的安装包: " + key})
		return
	}
	dir := filepath.Join(s.opts.DataDir, "updates")
	if s.opts.DataDir == "" {
		dir = filepath.Join(os.TempDir(), "aspartame-updates")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "创建下载目录失败: " + err.Error()})
		return
	}
	safeVer := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			return r
		}
		return '-'
	}, normalizeVersion(mf.Version))
	name := "aspartame-" + safeVer + "-" + key
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	dest := filepath.Join(dir, name)
	tmp := dest + ".part"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, asset.URL, nil)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	resp, err := (&http.Client{Timeout: 30 * time.Minute}).Do(req)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "下载失败: " + err.Error()})
		return
	}
	defer resp.Body.Close() //nolint:errcheck // 只读响应
	if resp.StatusCode != http.StatusOK {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": fmt.Sprintf("下载返回 HTTP %d", resp.StatusCode)})
		return
	}

	var sink fileops.Sink
	if s.transfers != nil {
		sink = s.transfers.Begin(fileops.SinkSpec{
			ID:    transferID(r),
			Kind:  fileops.KindDownload,
			Name:  "aspartame " + normalizeVersion(mf.Version),
			Total: asset.Size,
		})
	}
	dlErr := func() error {
		f, err := os.Create(tmp)
		if err != nil {
			return err
		}
		defer f.Close() //nolint:errcheck // 关闭错误已在下方校验
		h := sha256.New()
		buf := make([]byte, 256<<10)
		var done int64
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				if _, werr := f.Write(buf[:n]); werr != nil {
					return werr
				}
				h.Write(buf[:n])
				done += int64(n)
				if sink != nil {
					sink.Progress(fileops.Progress{Done: done, Total: asset.Size})
				}
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				return rerr
			}
		}
		if err := f.Close(); err != nil {
			return err
		}
		got := hex.EncodeToString(h.Sum(nil))
		if want := strings.TrimSpace(asset.SHA256); want != "" && !strings.EqualFold(got, want) {
			_ = os.Remove(tmp)
			return fmt.Errorf("sha256 校验失败（期望 %s，实际 %s）", want, got)
		}
		return os.Rename(tmp, dest)
	}()
	if sink != nil {
		sink.End(dlErr)
	}
	if dlErr != nil {
		_ = os.Remove(tmp)
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "下载失败: " + dlErr.Error()})
		return
	}
	s.updateMu.Lock()
	s.updateDL = &updateDownloadState{Path: dest, Version: mf.Version, SHA256: asset.SHA256}
	s.updateMu.Unlock()
	msg := "已下载并通过 sha256 校验"
	if strings.TrimSpace(asset.SHA256) == "" {
		msg = "已下载（该资产未提供 sha256，已跳过校验）"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true, "message": msg, "path": dest, "version": mf.Version,
	})
}

// handleUpdateApply 处理 POST /api/update/apply：替换二进制并重启进程。
func (s *Server) handleUpdateApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if isDevBuild(s.opts.Version) {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "开发构建不支持自动更新"})
		return
	}
	s.updateMu.Lock()
	dl := s.updateDL
	s.updateMu.Unlock()
	if dl == nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "请先下载更新包"})
		return
	}
	if _, err := os.Stat(dl.Path); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "更新包不存在，请重新下载"})
		return
	}
	exe, err := os.Executable()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "无法定位当前程序: " + err.Error()})
		return
	}
	if !executableDirWritable() {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "程序所在目录不可写，请手动替换二进制"})
		return
	}
	if err := prepareReplacement(exe, dl.Path); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "restarting": true, "message": "正在替换并重启…"})
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		if err := restartSelf(exe); err != nil {
			slog.Error("自动更新：重启失败", "exe", exe, "err", err)
		}
	}()
}
