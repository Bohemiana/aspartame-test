// Package dbscript 是「在目标机上执行 SQL」的业务层。
//
// 设计变化（2026-10-26）：数据库工作台不再由 Go 进程经 agent/SOCKS5/TCP 转发
// 去连目标库；当请求里带 card 时，SQL 交给目标机执行。高层方言/元数据逻辑与
// 执行器无关，由 Runner 决定落地方式：
//
//	PHP  → PDO（MySQL/PostgreSQL/SQL Server/Oracle/SQLite），MySQL 可回落 mysqli
//	JSP  → JDBC（com.mysql.cj.jdbc / org.postgresql / mssql-jdbc / oracle thin / sqlite-jdbc）
//	ASP  → ADODB.Connection（SQLOLEDB / MSOLEDBSQL / MySQL ODBC / PostgreSQL ODBC / OraOLEDB / SQLite ODBC）
//	ASPX → ADO.NET（MySql.Data / MySqlConnector / System.Data.SqlClient / ODBC / Oracle ManagedDataAccess / System.Data.SQLite）
//
// 这样 127.0.0.1 / localhost 天然按目标机解析，且不需要开本地端口或
// 让 Go 驱动去握手目标数据库。脚本端只实现“连接 + 执行一条 SQL + 回传 JSON”，
// 元数据/分页/DDL 等方言逻辑仍复用 dbwork 的 SQL 构造器。
package dbscript

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"aspartame/internal/engine/dbwork"
	"aspartame/internal/engine/shell"
	"aspartame/internal/model"
)

const (
	beginMarker = "ASPARTAME_DB_BEGIN"
	endMarker   = "ASPARTAME_DB_END"

	defaultTimeout = 30 * time.Second
	maxCell        = 2000
)

// ExecFunc 是一次 shell 往返（由 engine/dispatcher 注入）。
type ExecFunc func(ctx context.Context, card *model.Card, payload string, timeout time.Duration) *shell.Response

// Runner 是数据库操作的底层执行器（当前为 WebShell 语言脚本运行时）。
type Runner interface {
	Call(ctx context.Context, card *model.Card, req Request) (*Outcome, error)
}

// Service 是脚本数据库业务入口（无状态，可并发使用）。
// 高层方言/元数据逻辑与执行器无关，Runner 决定 SQL 最终在哪执行。
type Service struct {
	runner Runner
}

// New 创建走 WebShell 脚本运行时的 Service（run 不能为 nil）。
func New(run ExecFunc) *Service { return NewWithRunner(&scriptRunner{run: run}) }

// NewWithRunner 创建使用自定义执行器的 Service。
func NewWithRunner(r Runner) *Service { return &Service{runner: r} }

// Call 让 Service 本身可充当 Runner（便于组合回退链）。
func (s *Service) Call(ctx context.Context, card *model.Card, req Request) (*Outcome, error) {
	if card == nil {
		return nil, errors.New("卡片为空")
	}
	if s == nil || s.runner == nil {
		return nil, errors.New("数据库执行器未初始化")
	}
	return s.runner.Call(ctx, card, req)
}

// Request 是底层执行器收到的执行参数；字符串在 payload 里以 base64（ASP 为 VBScript
// 字面量）传递，避免引号/换行/字符集破坏脚本源码。
type Request struct {
	Action   string // test / query / exec
	Type     string // mysql / postgresql / sqlserver / oracle / sqlite
	Host     string
	Port     int
	Database string
	Username string
	Password string
	Sid      bool
	SQL      string
	MaxRows  int
}

type Outcome struct {
	Success     bool        `json:"success"`
	Message     string      `json:"message"`
	Columns     []string    `json:"columns"`
	Rows        [][]*string `json:"rows"`
	RowCount    int         `json:"rowCount"`
	UpdateCount int64       `json:"updateCount"`
	IsResultSet bool        `json:"isResultSet"`
	Truncated   bool        `json:"truncated"`
	Version     string      `json:"version"`
	Driver      string      `json:"driver"`
}

// ---- 高层操作 ----

// Test 在目标脚本运行时测试连接。
func (s *Service) Test(ctx context.Context, card *model.Card, cfg dbwork.Config) dbwork.TestResult {
	typ := dbwork.NormalizeType(cfg.Type)
	req := requestOf("test", cfg)
	req.SQL = dbwork.RemoteTestSQL(typ)
	out, err := s.Call(ctx, card, req)
	if err != nil {
		return dbwork.TestResult{Success: false, Message: "连接失败: " + err.Error()}
	}
	if !out.Success {
		return dbwork.TestResult{Success: false, Message: "连接失败: " + firstNonEmpty(out.Message, "目标脚本运行时返回失败")}
	}
	res := dbwork.TestResult{
		Success: true,
		Product: dbwork.ProductName(typ),
		Version: firstLine(out.Version, 200),
		URL:     displayURL(cfg, typ),
		Driver:  firstNonEmpty(out.Driver, "WebShell 脚本运行时"),
	}
	res.Message = "连接成功：" + res.Product
	if res.Driver != "" {
		res.Message += "（" + res.Driver + "）"
	}
	if res.Version != "" {
		res.Message += " " + res.Version
	}
	return res
}

// Databases 列出库/用户。
func (s *Service) Databases(ctx context.Context, card *model.Card, cfg dbwork.Config) ([]string, error) {
	typ := dbwork.NormalizeType(cfg.Type)
	if typ == "sqlite" {
		if strings.TrimSpace(cfg.Database) == "" {
			return nil, errors.New("SQLite 需要填写目标机文件路径")
		}
		return []string{cfg.Database}, nil
	}
	sqlText, err := dbwork.RemoteDatabasesSQL(typ)
	if err != nil {
		return nil, err
	}
	out, err := s.query(ctx, card, cfg, sqlText, 0)
	if err != nil {
		return nil, fmt.Errorf("查询库列表失败: %w", err)
	}
	var dbs []string
	for _, row := range out.Rows {
		if v := cellAt(row, 0); v != nil && strings.TrimSpace(*v) != "" {
			dbs = append(dbs, *v)
		}
	}
	if dbs == nil {
		dbs = []string{}
	}
	return dbs, nil
}

// Tables 列出表/视图。
func (s *Service) Tables(ctx context.Context, card *model.Card, cfg dbwork.Config, database, schema string) ([]dbwork.Table, error) {
	typ := dbwork.NormalizeType(cfg.Type)
	sqlText := dbwork.RemoteTablesSQL(typ, cfg, database, schema)
	out, err := s.query(ctx, card, cfg, sqlText, 0)
	if err != nil {
		return nil, fmt.Errorf("查询表列表失败: %w", err)
	}
	var list []dbwork.Table
	for _, row := range out.Rows {
		t := dbwork.Table{}
		if v := cellAt(row, 0); v != nil {
			t.Name = *v
		}
		if v := cellAt(row, 1); v != nil {
			t.Schema = *v
		}
		if v := cellAt(row, 2); v != nil {
			t.Catalog = *v
		}
		if v := cellAt(row, 3); v != nil {
			t.Type = *v
		}
		if typ == "mysql" && strings.EqualFold(t.Type, "BASE TABLE") {
			t.Type = "TABLE"
		}
		if t.Name != "" {
			list = append(list, t)
		}
	}
	if list == nil {
		list = []dbwork.Table{}
	}
	return list, nil
}

// Columns 列出列结构。
func (s *Service) Columns(ctx context.Context, card *model.Card, cfg dbwork.Config, database, schema, table string) ([]dbwork.Column, error) {
	if strings.TrimSpace(table) == "" {
		return nil, errors.New("缺少 table 参数")
	}
	typ := dbwork.NormalizeType(cfg.Type)
	sqlText := dbwork.RemoteColumnsSQL(typ, cfg, database, schema, table)
	out, err := s.query(ctx, card, cfg, sqlText, 0)
	if err != nil {
		return nil, fmt.Errorf("查询列结构失败: %w", err)
	}
	return columnsOf(typ, out), nil
}

// TableDesign 返回列结构 + 建表 DDL。
func (s *Service) TableDesign(ctx context.Context, card *model.Card, cfg dbwork.Config, database, schema, table string) ([]dbwork.Column, string, error) {
	cols, err := s.Columns(ctx, card, cfg, database, schema, table)
	if err != nil {
		return nil, "", err
	}
	if sqlText, ok := dbwork.RemoteDDLQuery(dbwork.NormalizeType(cfg.Type), database, schema, table); ok {
		if out, qerr := s.query(ctx, card, cfg, sqlText, 0); qerr == nil && len(out.Rows) > 0 {
			row := out.Rows[0]
			var ddl string
			// MySQL SHOW CREATE TABLE：第 2 列为 DDL；SQLite：第 1 列为 sql。
			if len(row) > 1 && cellAt(row, 1) != nil {
				ddl = *cellAt(row, 1)
			} else if cellAt(row, 0) != nil {
				ddl = *cellAt(row, 0)
			}
			ddl = strings.TrimSpace(ddl)
			if ddl != "" {
				if strings.EqualFold(dbwork.NormalizeType(cfg.Type), "sqlite") && !strings.HasSuffix(ddl, ";") {
					ddl += ";"
				}
				return cols, ddl, nil
			}
		}
	}
	return cols, dbwork.BuildDDL(cfg.Type, table, cols), nil
}

// TableData 分页浏览表数据。
func (s *Service) TableData(ctx context.Context, card *model.Card, cfg dbwork.Config, database, schema, table string, limit, offset int, orderBy, orderDir, filter string) dbwork.DataResult {
	typ := dbwork.NormalizeType(cfg.Type)
	if limit <= 0 {
		limit = 100
	}
	if limit > 5000 {
		limit = 5000
	}
	if offset < 0 {
		offset = 0
	}
	res := dbwork.DataResult{Offset: offset, Limit: limit}
	if strings.TrimSpace(table) == "" {
		res.Message = "缺少 table 参数"
		return res
	}

	// 主键用于分页排序与单元格编辑；取不到就按无主键处理，不影响浏览。
	cols, colsErr := s.Columns(ctx, card, cfg, database, schema, table)
	if strings.TrimSpace(orderBy) == "" && colsErr == nil {
		for _, c := range cols {
			if c.Key == "PK" {
				orderBy = c.Name
				break
			}
		}
	}
	sqlText := dbwork.RemoteTableDataSQL(typ, database, schema, table, limit, offset, orderBy, orderDir, filter)
	res.SQL = sqlText
	out, err := s.query(ctx, card, cfg, sqlText, limit)
	if err != nil {
		res.Message = "查询失败: " + err.Error()
		return res
	}
	res.Success = true
	res.ResultSet = dbwork.ResultSet{
		Columns:   nonNilStrings(out.Columns),
		Rows:      out.Rows,
		RowCount:  len(out.Rows),
		Truncated: out.Truncated,
	}
	if colsErr == nil {
		for _, c := range cols {
			if c.Key == "PK" {
				res.PrimaryKeys = append(res.PrimaryKeys, c.Name)
			}
		}
	}
	if res.PrimaryKeys == nil {
		res.PrimaryKeys = []string{}
	}
	return res
}

// Count 统计行数；失败返回 -1（对齐 dbwork）。
func (s *Service) Count(ctx context.Context, card *model.Card, cfg dbwork.Config, database, schema, table, filter string) int64 {
	if strings.TrimSpace(table) == "" {
		return -1
	}
	sqlText := dbwork.RemoteCountSQL(dbwork.NormalizeType(cfg.Type), database, schema, table, filter)
	out, err := s.query(ctx, card, cfg, sqlText, 1)
	if err != nil || len(out.Rows) == 0 {
		return -1
	}
	v := cellAt(out.Rows[0], 0)
	if v == nil {
		return -1
	}
	n, err := strconv.ParseInt(strings.TrimSpace(*v), 10, 64)
	if err != nil {
		return -1
	}
	return n
}

// UpdateCell 按主键更新一个单元格。
func (s *Service) UpdateCell(ctx context.Context, card *model.Card, cfg dbwork.Config, database, schema, table string,
	pkColumns []string, pkValues []*string, column string, value *string) (int64, error) {
	sqlText, err := dbwork.RemoteUpdateCellSQL(dbwork.NormalizeType(cfg.Type), database, schema, table,
		pkColumns, pkValues, column, value)
	if err != nil {
		return 0, err
	}
	out, err := s.exec(ctx, card, cfg, sqlText)
	if err != nil {
		return 0, err
	}
	return out.UpdateCount, nil
}

// Query 执行自由 SQL。
func (s *Service) Query(ctx context.Context, card *model.Card, cfg dbwork.Config, sqlText string, maxRows int) (res dbwork.QueryResult) {
	start := time.Now()
	defer func() { res.ElapsedMs = time.Since(start).Milliseconds() }()

	if strings.TrimSpace(sqlText) == "" {
		res.Message = "SQL 为空"
		return
	}
	if maxRows <= 0 {
		maxRows = 5000
	}
	if maxRows > 1_000_000 {
		maxRows = 1_000_000
	}
	if dbwork.IsUpdateKeyword(sqlText) {
		out, err := s.exec(ctx, card, cfg, sqlText)
		if err != nil {
			res.Message = "执行失败: " + err.Error()
			return
		}
		res.Success = true
		res.UpdateCount = out.UpdateCount
		res.Message = fmt.Sprintf("执行成功，影响 %d 行", out.UpdateCount)
		return
	}
	out, err := s.query(ctx, card, cfg, sqlText, maxRows)
	if err != nil {
		res.Message = "执行失败: " + err.Error()
		return
	}
	if !out.IsResultSet {
		res.Success = true
		res.UpdateCount = out.UpdateCount
		res.Message = fmt.Sprintf("执行成功，影响 %d 行", out.UpdateCount)
		return
	}
	res.Success = true
	res.IsResultSet = true
	res.Columns = nonNilStrings(out.Columns)
	res.Rows = out.Rows
	res.RowCount = len(out.Rows)
	res.Truncated = out.Truncated
	return
}

// ---- 执行与解析 ----

func (s *Service) query(ctx context.Context, card *model.Card, cfg dbwork.Config, sqlText string, maxRows int) (*Outcome, error) {
	req := requestOf("query", cfg)
	req.SQL = sqlText
	req.MaxRows = maxRows
	return s.Call(ctx, card, req)
}

func (s *Service) exec(ctx context.Context, card *model.Card, cfg dbwork.Config, sqlText string) (*Outcome, error) {
	req := requestOf("exec", cfg)
	req.SQL = sqlText
	return s.Call(ctx, card, req)
}

func requestOf(action string, cfg dbwork.Config) Request {
	typ := dbwork.NormalizeType(cfg.Type)
	port := cfg.Port
	if port <= 0 {
		port = dbwork.DefaultPort(typ)
	}
	return Request{
		Action:   action,
		Type:     typ,
		Host:     strings.TrimSpace(cfg.Host),
		Port:     port,
		Database: strings.TrimSpace(cfg.Database),
		Username: cfg.Username,
		Password: cfg.Password,
		Sid:      cfg.Sid,
	}
}

// scriptRunner 通过 WebShell 语言运行时执行 SQL（payload 生成 + 往返 + 解析）。
type scriptRunner struct {
	run ExecFunc
}

func (r *scriptRunner) Call(ctx context.Context, card *model.Card, req Request) (*Outcome, error) {
	if card == nil {
		return nil, errors.New("卡片为空")
	}
	if r.run == nil {
		return nil, errors.New("数据库脚本执行器未注入")
	}
	payload, err := payloadFor(card, req)
	if err != nil {
		slog.Warn("dbscript: payload 生成失败", "card", card.Name, "shell", card.Type,
			"action", req.Action, "dbType", req.Type, "err", err)
		return nil, err
	}
	target := describeTarget(req)
	slog.Debug("dbscript: 开始执行", "card", card.Name, "shell", card.Type, "action", req.Action,
		"dbType", req.Type, "target", target, "maxRows", req.MaxRows,
		"sql", clip(req.SQL, 300), "payloadBytes", len(payload))
	start := time.Now()
	timeout := defaultTimeout
	if deadline, ok := ctx.Deadline(); ok {
		remain := time.Until(deadline)
		if remain <= 0 {
			slog.Warn("dbscript: 调用前已超时", "card", card.Name, "action", req.Action, "target", target)
			return nil, context.DeadlineExceeded
		}
		if remain < timeout {
			timeout = remain
		}
	}
	resp := r.run(ctx, card, payload, timeout)
	elapsed := time.Since(start)
	if resp == nil {
		slog.Warn("dbscript: WebShell 返回空响应", "card", card.Name, "action", req.Action,
			"target", target, "elapsed", elapsed)
		return nil, errors.New("空响应")
	}
	if resp.Err != nil && resp.Status != 404 {
		slog.Warn("dbscript: WebShell 执行失败", "card", card.Name, "action", req.Action,
			"target", target, "elapsed", elapsed, "status", resp.Status, "err", resp.Err)
		return nil, resp.Err
	}
	if resp.Status != 0 && !resp.OK && resp.Status != 404 {
		err := fmt.Errorf("HTTP %d: %s", resp.Status, clip(resp.Body, 240))
		slog.Warn("dbscript: WebShell HTTP 异常", "card", card.Name, "action", req.Action,
			"target", target, "elapsed", elapsed, "status", resp.Status, "body", clip(resp.Body, 240))
		return nil, err
	}
	out, err := ParseOutcome(resp.RawBody)
	if err != nil {
		slog.Warn("dbscript: 响应解析失败", "card", card.Name, "action", req.Action,
			"target", target, "elapsed", elapsed, "err", err, "body", clip(resp.RawBody, 300))
		return nil, err
	}
	if out.Success {
		slog.Debug("dbscript: 执行成功", "card", card.Name, "action", req.Action,
			"target", target, "elapsed", elapsed, "driver", out.Driver, "version", out.Version,
			"rows", out.RowCount, "updateCount", out.UpdateCount, "truncated", out.Truncated)
	} else {
		slog.Warn("dbscript: 目标脚本执行失败", "card", card.Name, "action", req.Action,
			"target", target, "elapsed", elapsed, "message", out.Message, "driver", out.Driver)
	}
	return out, nil
}

// describeTarget 生成日志用的目标描述（不含任何凭据）。
func describeTarget(req Request) string {
	if strings.EqualFold(req.Type, "sqlite") {
		return "file:" + req.Database
	}
	out := net.JoinHostPort(req.Host, strconv.Itoa(req.Port))
	if req.Database != "" {
		out += "/" + req.Database
	}
	return out
}

// ParseOutcome 从脚本/组件输出中提取标记内的 JSON（base64 或原始 JSON）。
func ParseOutcome(body string) (*Outcome, error) {
	start := strings.Index(body, beginMarker)
	if start < 0 {
		return nil, fmt.Errorf("未找到数据库响应标记: %s", clip(strings.TrimSpace(body), 300))
	}
	rest := body[start+len(beginMarker):]
	end := strings.Index(rest, endMarker)
	if end < 0 {
		return nil, fmt.Errorf("数据库响应标记不完整: %s", clip(body, 300))
	}
	raw := strings.TrimSpace(rest[:end])
	if raw == "" {
		return nil, errors.New("数据库响应为空")
	}
	data := []byte(raw)
	if !strings.HasPrefix(raw, "{") {
		clean := make([]byte, 0, len(raw))
		for i := 0; i < len(raw); i++ {
			switch raw[i] {
			case ' ', '\t', '\r', '\n':
				continue
			default:
				clean = append(clean, raw[i])
			}
		}
		decoded, err := base64.StdEncoding.DecodeString(string(clean))
		if err != nil {
			return nil, fmt.Errorf("数据库响应 base64 解码失败: %w", err)
		}
		data = decoded
	}
	var out Outcome
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("数据库响应 JSON 解析失败: %w（%s）", err, clip(string(data), 300))
	}
	return &out, nil
}

// ---- 结果映射 ----

func columnsOf(typ string, out *Outcome) []dbwork.Column {
	if out == nil {
		return []dbwork.Column{}
	}
	cols := out.Columns
	if len(out.Rows) > 0 && len(out.Rows[0]) > len(cols) {
		for i := len(cols); i < len(out.Rows[0]); i++ {
			cols = append(cols, fmt.Sprintf("col%d", i+1))
		}
	}

	// SQLite PRAGMA table_info：cid,name,type,notnull,dflt_value,pk
	if typ == "sqlite" || idxOf(cols, "cid") >= 0 {
		nameI := idxOf(cols, "name")
		typeI := idxOf(cols, "type")
		notNullI := idxOf(cols, "notnull")
		defI := idxOf(cols, "dflt_value", "default")
		pkI := idxOf(cols, "pk")
		var list []dbwork.Column
		for _, row := range out.Rows {
			c := dbwork.Column{}
			if nameI >= 0 {
				c.Name = strAt(row, nameI)
			}
			if typeI >= 0 {
				c.Type = strAt(row, typeI)
			}
			if notNullI >= 0 {
				c.Nullable = strAt(row, notNullI) == "0"
			}
			if pkI >= 0 {
				if v := strAt(row, pkI); v != "" && v != "0" {
					c.Key = "PK"
				}
			}
			if defI >= 0 {
				if v := cellAt(row, defI); v != nil {
					val := *v
					c.Default = &val
				}
			}
			if c.Name != "" {
				list = append(list, c)
			}
		}
		if list == nil {
			list = []dbwork.Column{}
		}
		return list
	}

	nameI := idxOf(cols, "column_name", "name")
	typeI := idxOf(cols, "data_type", "type")
	sizeI := idxOf(cols, "size", "sz", "length")
	nullI := idxOf(cols, "is_nullable", "nullable")
	keyI := idxOf(cols, "column_key", "ck", "key", "pk")
	defI := idxOf(cols, "column_default", "data_default", "default", "dflt_value")
	var list []dbwork.Column
	for _, row := range out.Rows {
		c := dbwork.Column{}
		if nameI >= 0 {
			c.Name = strAt(row, nameI)
		}
		if typeI >= 0 {
			c.Type = strAt(row, typeI)
		}
		if sizeI >= 0 {
			c.Size = parseSize(strAt(row, sizeI))
		}
		if nullI >= 0 {
			c.Nullable = truthy(strAt(row, nullI))
		}
		if keyI >= 0 {
			c.Key = normalizeKey(strAt(row, keyI))
		}
		if defI >= 0 {
			if v := cellAt(row, defI); v != nil {
				val := *v
				c.Default = &val
			}
		}
		if c.Name != "" {
			list = append(list, c)
		}
	}
	if list == nil {
		list = []dbwork.Column{}
	}
	return list
}

func idxOf(cols []string, names ...string) int {
	for i, c := range cols {
		cc := strings.TrimSpace(c)
		for _, n := range names {
			if strings.EqualFold(cc, n) {
				return i
			}
		}
	}
	return -1
}

func cellAt(row []*string, i int) *string {
	if i < 0 || i >= len(row) {
		return nil
	}
	return row[i]
}

func strAt(row []*string, i int) string {
	if v := cellAt(row, i); v != nil {
		return strings.TrimSpace(*v)
	}
	return ""
}

func parseSize(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return int64(f)
	}
	return 0
}

func truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "yes", "y", "true", "1":
		return true
	}
	return false
}

func normalizeKey(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "PK", "PRI", "PRIMARY KEY", "1", "TRUE":
		return "PK"
	}
	return ""
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func displayURL(cfg dbwork.Config, typ string) string {
	if typ == "sqlite" {
		return "sqlite:" + strings.TrimSpace(cfg.Database)
	}
	port := cfg.Port
	if port <= 0 {
		port = dbwork.DefaultPort(typ)
	}
	host := strings.TrimSpace(cfg.Host)
	db := strings.TrimSpace(cfg.Database)
	out := typ + "://" + host + ":" + strconv.Itoa(port)
	if db != "" {
		out += "/" + db
	}
	return out
}

func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if max > 0 && len(s) > max {
		s = s[:max] + "…"
	}
	return s
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if n > 0 && len(s) > n {
		return s[:n] + "…"
	}
	return s
}
