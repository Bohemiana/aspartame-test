package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"aspartame/internal/model"
)

// 迁移口径（master-plan §8.9）：
//   - 旧库只读打开（mode=ro），绝不写；
//   - 导入前把旧文件复制一份 .bak-YYYYMMDD-HHMMSS 备份；
//   - 表名/列名一字不差 → 按列交集直拷；同名冲突 INSERT OR IGNORE（幂等）；
//   - 完成后在新库 app_kv 写 migrated_v1 标记（JSON 摘要）。

// LegacySource 描述一个探测到的旧库文件。
type LegacySource struct {
	Path       string         `json:"path"`
	Kind       string         `json:"kind"` // main（主库，含卡片）/ workbench（工作台连接）/ unknown
	Size       int64          `json:"size"`
	ModTime    time.Time      `json:"modTime"`
	Tables     map[string]int `json:"tables"`     // 表 → 行数（仅已识别的表）
	Cards      []model.Card   `json:"cards"`      // 卡片摘要（最多 previewCardLimit 条，只保留展示字段）
	CardTotal  int            `json:"cardTotal"`  // 卡片总数
	Recognized bool           `json:"recognized"` // 是否像 Aspartame 旧库
	// PostEvalSplit 表示源库已经跑过“PHP EVAL → INPUT_EVAL”迁移（即新版本库），
	// 导入时不能再把 PHP EVAL 当成旧 php://input 壳改写。
	PostEvalSplit bool `json:"postEvalSplit,omitempty"`
}

// previewCardLimit 是预览时读取的卡片条数上限。
const previewCardLimit = 20

// migratedKey 是"已迁移"标记在 app_kv 中的键。
const migratedKey = "migrated_v1"

// ScanLegacy 探测旧库候选：对每个目录检查 database.db / aspartame.db。
// activeDB（当前主库，绝对路径）会被排除；返回结果按"主库优先、其次修改时间"排序。
func ScanLegacy(ctx context.Context, activeDB string, dirs []string) []LegacySource {
	active, _ := filepath.Abs(activeDB)
	seen := map[string]bool{}
	var out []LegacySource

	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		for _, name := range []string{"database.db", "aspartame.db"} {
			p := filepath.Join(dir, name)
			abs, err := filepath.Abs(p)
			if err != nil || abs == active || seen[abs] {
				continue
			}
			seen[abs] = true

			st, err := os.Stat(p)
			if err != nil || st.IsDir() {
				continue
			}
			src, err := inspectLegacy(ctx, abs, st)
			if err != nil {
				slog.Debug("store: 旧库探测失败（跳过）", "path", abs, "err", err)
				continue
			}
			if !src.Recognized {
				continue
			}
			out = append(out, src)
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Kind == "main") != (out[j].Kind == "main") {
			return out[i].Kind == "main"
		}
		return out[i].ModTime.After(out[j].ModTime)
	})
	return out
}

// InspectLegacy 只读检查一个指定的旧库文件（不做目录扫描）。
// 用于 --migrate-from 指定的显式路径，或调用方自行探测。
func InspectLegacy(ctx context.Context, path string) (LegacySource, error) {
	st, err := os.Stat(path)
	if err != nil {
		return LegacySource{}, fmt.Errorf("store: 旧库不存在 %s: %w", path, err)
	}
	if st.IsDir() {
		return LegacySource{}, fmt.Errorf("store: %s 是目录（请指向 database.db/aspartame.db 文件）", path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return LegacySource{}, err
	}
	src, err := inspectLegacy(ctx, abs, st)
	if err != nil {
		return LegacySource{}, err
	}
	if !src.Recognized {
		return src, fmt.Errorf("store: %s 不是可识别的 Aspartame 旧库", path)
	}
	return src, nil
}

// inspectLegacy 只读打开一个候选文件，统计已识别的表与卡片摘要。
// 打开失败/不是 SQLite/没有一张已知表 → Recognized=false（不报错，交给调用方跳过）。
func inspectLegacy(ctx context.Context, path string, st os.FileInfo) (LegacySource, error) {
	src := LegacySource{
		Path:    path,
		Size:    st.Size(),
		ModTime: st.ModTime(),
		Tables:  map[string]int{},
	}
	db, err := sql.Open("sqlite", dsn(path, true))
	if err != nil {
		return src, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	if err := db.PingContext(ctx); err != nil {
		return src, err
	}

	for _, table := range knownTables {
		ok, err := tableExistsOn(ctx, db, table)
		if err != nil {
			return src, err
		}
		if !ok {
			continue
		}
		var n int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil {
			return src, err
		}
		src.Tables[table] = n
		src.Recognized = true
	}
	if !src.Recognized {
		return src, nil
	}

	// 新版本库已经做过协议名迁移：导入时保留 PHP EVAL 的新语义（$_POST 密码表单）。
	if ok, _ := tableExistsOn(ctx, db, "app_kv"); ok {
		var n int
		if err := db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM app_kv WHERE k = ?`, encryptorRenameKey).Scan(&n); err == nil {
			src.PostEvalSplit = n > 0
		}
	}

	// 主库判定：有卡片表，或有 settings/app_kv；只有 db_connections 的算工作台库。
	if _, ok := src.Tables["aspartames"]; ok {
		src.Kind = "main"
	} else if _, ok := src.Tables["db_connections"]; ok {
		src.Kind = "workbench"
	} else {
		src.Kind = "main"
	}

	if src.Tables["aspartames"] > 0 {
		cards, err := previewCards(ctx, db)
		if err != nil {
			return src, err
		}
		src.Cards = cards
		src.CardTotal = src.Tables["aspartames"]
	}
	return src, nil
}

// previewCards 从旧库读少量卡片用于预览（只读名称/URL/类型等展示字段）。
func previewCards(ctx context.Context, db *sql.DB) ([]model.Card, error) {
	cols, err := columnsOf(ctx, db, "aspartames")
	if err != nil {
		return nil, err
	}
	// 老库可能缺列：只挑存在的。
	want := []string{"name", "url", "type", "remark", "os", "group_name", "last_online_time", "aspartame_version", "charset", "create_time"}
	sel := make([]string, 0, len(want))
	for _, c := range want {
		if cols[c] {
			sel = append(sel, c)
		}
	}
	if len(sel) == 0 {
		return nil, nil
	}
	q := "SELECT " + strings.Join(sel, ", ") + " FROM aspartames ORDER BY id LIMIT ?"
	rows, err := db.QueryContext(ctx, q, previewCardLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.Card
	for rows.Next() {
		vals := make([]any, len(sel))
		ptrs := make([]any, len(sel))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		var c model.Card
		for i, col := range sel {
			s := asString(vals[i])
			switch col {
			case "name":
				c.Name = s
			case "url":
				c.URL = s
			case "type":
				c.Type = s
			case "remark":
				c.Remark = s
			case "os":
				c.OS = s
			case "group_name":
				c.Group = s
			case "last_online_time":
				c.LastOnlineTime = s
			case "aspartame_version":
				c.AspartameVersion = s
			case "charset":
				c.Charset = s
			case "create_time":
				c.CreateTime = s
			}
		}
		c.Normalize()
		out = append(out, c)
	}
	return out, rows.Err()
}

// ImportSummary 是一次迁移的结果摘要（同时写进 migrated_v1 标记）。
type ImportSummary struct {
	Time    string         `json:"time"`
	Source  string         `json:"source"`
	Backup  string         `json:"backup"`
	Counts  map[string]int `json:"counts"`  // 实际新导入的行数（按表）
	Scanned map[string]int `json:"scanned"` // 源库中读到的行数（按表）
}

// ImportLegacy 把旧库导入主库：备份 → 按表直拷 → 写标记。
// 重复调用是幂等的（INSERT OR IGNORE），settings 以旧库为准（INSERT OR REPLACE）。
func (s *Store) ImportLegacy(ctx context.Context, src LegacySource) (ImportSummary, error) {
	sum := ImportSummary{
		Time:    time.Now().Format(time.RFC3339),
		Source:  src.Path,
		Counts:  map[string]int{},
		Scanned: map[string]int{},
	}
	if !src.Recognized {
		return sum, fmt.Errorf("store: %s 不是可识别的 Aspartame 旧库", src.Path)
	}

	backup, err := backupFile(src.Path)
	if err != nil {
		return sum, err
	}
	sum.Backup = backup

	srcDB, err := sql.Open("sqlite", dsn(src.Path, true))
	if err != nil {
		return sum, fmt.Errorf("store: 打开旧库失败: %w", err)
	}
	defer srcDB.Close()
	srcDB.SetMaxOpenConns(1)

	for _, table := range knownTables {
		ok, err := tableExistsOn(ctx, srcDB, table)
		if err != nil {
			return sum, err
		}
		if !ok {
			continue
		}
		n, scanned, err := s.copyTable(ctx, srcDB, table, !src.PostEvalSplit)
		if err != nil {
			return sum, err
		}
		sum.Counts[table] = n
		sum.Scanned[table] = scanned
	}

	// 标记：来源 + 条数 + 备份路径（部署排障用）。
	if b, err := json.Marshal(sum); err == nil {
		if err := s.SetSetting(ctx, migratedKey, string(b)); err != nil {
			return sum, err
		}
	}
	slog.Info("store: 旧库迁移完成", "source", src.Path, "backup", backup, "counts", sum.Counts)
	return sum, nil
}

// copyTable 把 srcDB 的 table 按"列交集"复制进主库；返回（新导入行数, 源行数）。
// 注意：本方法在主库事务外逐行写入（源库可能很大时也不会长事务卡住 UI）。
func (s *Store) copyTable(ctx context.Context, srcDB *sql.DB, table string, normalizeCards bool) (int, int, error) {
	srcCols, err := columnsOf(ctx, srcDB, table)
	if err != nil {
		return 0, 0, err
	}
	dstCols, err := s.columns(ctx, table)
	if err != nil {
		return 0, 0, err
	}
	// 列交集（保持目标表列顺序，排除自增主键之外的自动列：这里包含 id，保持引用一致）
	cols := make([]string, 0, len(dstCols))
	for _, c := range orderedColumns(table, dstCols) {
		if srcCols[c] {
			cols = append(cols, c)
		}
	}
	if len(cols) == 0 {
		return 0, 0, nil
	}

	sel := "SELECT " + strings.Join(cols, ", ") + " FROM " + table
	rows, err := srcDB.QueryContext(ctx, sel)
	if err != nil {
		return 0, 0, fmt.Errorf("store: 读取旧表 %s 失败: %w", table, err)
	}
	defer rows.Close()

	insertSQL := insertTemplate(table, cols)
	scanned, inserted := 0, 0
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return inserted, scanned, fmt.Errorf("store: 读取旧表 %s 行失败: %w", table, err)
		}
		scanned++
		if table == "aspartames" && normalizeCards {
			normalizeLegacyCardRow(cols, vals)
		}
		res, err := s.db.ExecContext(ctx, insertSQL, vals...)
		if err != nil {
			return inserted, scanned, fmt.Errorf("store: 导入表 %s 失败: %w", table, err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			inserted += int(n)
		}
	}
	return inserted, scanned, rows.Err()
}

// normalizeLegacyCardRow 在导入旧库时修正协议名：
//   - PHP 的 none_eval / EVAL 是 php://input 壳 → INPUT_EVAL；
//   - 非 PHP 的 none_eval → EVAL（保持原来的无传参最简壳语义）。
//
// 只处理“从旧库读出来的行”，不会影响升级后新建的 PHP 密码 eval 卡片。
func normalizeLegacyCardRow(cols []string, vals []any) {
	typeIdx, encIdx := -1, -1
	for i, c := range cols {
		switch strings.ToLower(c) {
		case "type":
			typeIdx = i
		case "encryptor":
			encIdx = i
		}
	}
	if typeIdx < 0 || encIdx < 0 || typeIdx >= len(vals) || encIdx >= len(vals) {
		return
	}
	typ := strings.TrimSpace(asString(vals[typeIdx]))
	enc := strings.TrimSpace(asString(vals[encIdx]))
	if strings.EqualFold(typ, "PHP") {
		if strings.EqualFold(enc, "EVAL") || strings.EqualFold(enc, "NONE_EVAL") {
			vals[encIdx] = "INPUT_EVAL"
		}
		return
	}
	if strings.EqualFold(enc, "NONE_EVAL") {
		vals[encIdx] = "EVAL"
	}
}

// insertTemplate 生成导入语句：settings 用 REPLACE（旧值覆盖默认行），其余 IGNORE（幂等）。
func insertTemplate(table string, cols []string) string {
	verb := "OR IGNORE"
	if table == "settings" {
		verb = "OR REPLACE"
	}
	return fmt.Sprintf("INSERT %s INTO %s (%s) VALUES (%s)",
		verb, table, strings.Join(cols, ", "), placeholders(len(cols)))
}

// orderedColumns 返回表的主力列顺序（aspartames 用 cardColumns 的顺序，保证 id 在前）。
func orderedColumns(table string, have map[string]bool) []string {
	var base []string
	switch table {
	case "aspartames":
		base = cardFields
	case "settings":
		base = []string{"id", "proxy_enabled", "proxy_host", "proxy_port", "proxy_username", "proxy_password",
			"zoom_scale", "dark_mode", "ping_targets", "dns_targets", "language", "splash_enabled", "splash_image_path"}
	case "rsa_keys":
		base = []string{"id", "name", "public_key", "private_key", "create_time"}
	case "reverse_shell_history":
		base = []string{"id", "ip", "port", "type", "last_used"}
	case "app_kv":
		base = []string{"k", "v"}
	case "proxy_templates":
		base = []string{"id", "name", "host", "port", "username", "password", "enabled"}
	case "db_connections":
		base = []string{"id", "card", "name", "type", "host", "port", "database", "username", "password", "sid"}
	}
	out := make([]string, 0, len(base))
	for _, c := range base {
		if have[c] {
			out = append(out, c)
		}
	}
	return out
}

// Migrated 返回是否已迁移过（以及标记内容）。
func (s *Store) Migrated(ctx context.Context) (bool, string, error) {
	v, err := s.Setting(ctx, migratedKey)
	if err != nil {
		return false, "", err
	}
	return v != "", v, nil
}

// backupFile 复制一个文件到 <path>.bak-YYYYMMDD-HHMMSS；已存在同名备份时补 -N。
func backupFile(path string) (string, error) {
	src, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("store: 备份旧库失败（打开源文件）: %w", err)
	}
	defer src.Close()

	stamp := time.Now().Format("20060102-150405")
	backup := path + ".bak-" + stamp
	for i := 1; ; i++ {
		if _, err := os.Stat(backup); os.IsNotExist(err) {
			break
		}
		backup = fmt.Sprintf("%s.bak-%s-%d", path, stamp, i)
	}

	dst, err := os.OpenFile(backup, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return "", fmt.Errorf("store: 备份旧库失败（创建备份）: %w", err)
	}
	defer dst.Close()

	if _, err := io.Copy(dst, src); err != nil {
		return "", fmt.Errorf("store: 备份旧库失败（复制）: %w", err)
	}
	if err := dst.Sync(); err != nil {
		return "", fmt.Errorf("store: 备份旧库失败（落盘）: %w", err)
	}
	// WAL 模式下的旧库还可能带 -wal/-shm 边车文件（Java 版是 DELETE 日志，正常不会有；
	// 万一用户用别的工具打开过，也一并备份，保证备份可独立恢复）。
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(path + suffix); err == nil {
			if err := copyFile(path+suffix, backup+suffix); err != nil {
				return "", err
			}
		}
	}
	return backup, nil
}

// copyFile 复制单个文件（备份边车文件用）。
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("store: 备份文件失败（打开 %s）: %w", src, err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("store: 备份文件失败（创建 %s）: %w", dst, err)
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return fmt.Errorf("store: 备份文件失败（复制 %s）: %w", src, err)
	}
	return out.Sync()
}

// tableExistsOn 判断任意连接上的表是否存在。
func tableExistsOn(ctx context.Context, db *sql.DB, table string) (bool, error) {
	var n int
	err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("store: 查询表 %s 失败: %w", table, err)
	}
	return n > 0, nil
}

// asString 把从 SQLite 读出的任意值转成字符串（NULL → ""）。
func asString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case []byte:
		return string(t)
	default:
		return fmt.Sprint(t)
	}
}
