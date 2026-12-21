// db.go 是 Stage 6 的"数据库工作台"接口（对等 Java web DatabaseController 的 /api/db/*）。
//
// 连接配置存本地库（store.db_connections）；真实连接/元数据/查询一律交给
// 目标机的脚本运行时执行（engine/dbscript：PHP/JSP/ASP/ASPX），Aspartame 进程不直连数据库、也不上传组件。
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"aspartame/internal/engine/dbwork"
	"aspartame/internal/model"
	"aspartame/internal/store"
)

const (
	dbMetaTimeout  = 10 * time.Second // 元数据/测试连接
	dbQueryTimeout = 30 * time.Second // 数据浏览/自由 SQL
)

// dbRequest 是数据库端点统一的请求体（对等 Java request Map）。
type dbRequest struct {
	Config   dbwork.Config `json:"config"`
	Database string        `json:"database"`
	Schema   string        `json:"schema"`
	Table    string        `json:"table"`
	Limit    int           `json:"limit"`
	Offset   int           `json:"offset"`
	OrderBy  string        `json:"orderBy"`
	OrderDir string        `json:"orderDir"`
	Filter   string        `json:"filter"`
	SQL      string        `json:"sql"`
	MaxRows  int           `json:"maxRows"`
	// 单元格更新（DB1）：主键定位 + 新值（null=写 SQL NULL）
	Column    string    `json:"column"`
	PkColumns []string  `json:"pkColumns"`
	PkValues  []*string `json:"pkValues"`
	Value     *string   `json:"value"`

	// card 是 prepareDBRequest 解析出来的卡片（非 JSON 字段）。
	// 数据库操作必须带卡片，交由该 WebShell 的脚本运行时执行。
	card *model.Card
}

func (s *Server) dbReady(w http.ResponseWriter) bool {
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "no_store", "数据层未初始化")
		return false
	}
	if s.engine == nil {
		writeError(w, http.StatusServiceUnavailable, "no_engine", "引擎未初始化")
		return false
	}
	return true
}

func decodeDBRequest(w http.ResponseWriter, r *http.Request) (*dbRequest, bool) {
	var req dbRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return nil, false
	}
	return &req, true
}

// prepareDBRequest 解析并加载请求里的 Card：
//   - 空：直接报错（数据库操作一律由目标服务器执行，Aspartame 不直连数据库）；
//   - 非空：加载卡片，后续所有数据库操作都交给该 WebShell 的脚本运行时执行。
//
// 失败时直接写 200 + success:false（与数据库端点原有错误风格一致）。
func (s *Server) prepareDBRequest(w http.ResponseWriter, r *http.Request, req *dbRequest) bool {
	name := strings.TrimSpace(req.Config.Card)
	if name == "" {
		slog.Debug("db: 未选择 WebShell 卡片", "dbType", req.Config.Type, "host", req.Config.Host,
			"port", req.Config.Port, "database", req.Config.Database)
		writeJSON(w, http.StatusOK, map[string]any{
			"success": false,
			"message": "请先在左侧选择 WebShell 连接卡片：数据库操作一律由目标服务器执行",
		})
		return false
	}
	if s.store == nil || s.engine == nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "数据层或引擎未初始化，无法通过 WebShell 脚本连接数据库"})
		return false
	}
	card, err := s.store.GetCardByName(r.Context(), name)
	if err != nil {
		msg := err.Error()
		if errors.Is(err, store.ErrNotFound) {
			msg = "卡片不存在: " + name
		}
		slog.Warn("db: 卡片加载失败", "card", name, "err", msg)
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": msg})
		return false
	}
	slog.Debug("db: 经 WebShell 脚本运行时", "card", card.Name, "shell", card.Type,
		"dbType", req.Config.Type, "host", req.Config.Host, "port", req.Config.Port)
	req.card = card
	return true
}

// ---- 连接配置 CRUD（对等 Java /api/db/connections）----

func (s *Server) handleDBConnections(w http.ResponseWriter, r *http.Request) {
	if !s.dbReady(w) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		// 连接按 WebShell 卡片隔离；未选择卡片时不返回任何连接。
		card := strings.TrimSpace(r.URL.Query().Get("card"))
		if card == "" {
			writeJSON(w, http.StatusOK, []model.DBConnection{})
			return
		}
		list, err := s.store.ListDBConnections(r.Context(), card)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "db_error", err.Error())
			return
		}
		if list == nil {
			list = []model.DBConnection{}
		}
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		var c model.DBConnection
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&c); err != nil {
			writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
			return
		}
		c.Card = strings.TrimSpace(c.Card)
		if c.Card == "" {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "请先选择 WebShell 连接卡片"})
			return
		}
		if strings.TrimSpace(c.Name) == "" || strings.TrimSpace(c.Type) == "" {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "缺少 name/type 参数"})
			return
		}
		id, err := s.store.SaveDBConnection(r.Context(), c)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "id": id, "message": "已保存"})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 GET/POST")
	}
}

func (s *Server) handleDBConnectionByID(w http.ResponseWriter, r *http.Request) {
	if !s.dbReady(w) {
		return
	}
	idStr := strings.TrimPrefix(r.URL.Path, "/api/db/connections/")
	id, err := strconv.ParseInt(strings.TrimSpace(idStr), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "bad_id", "无效的连接 id: "+idStr)
		return
	}
	switch r.Method {
	case http.MethodPut:
		var c model.DBConnection
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&c); err != nil {
			writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
			return
		}
		c.ID = id
		c.Card = strings.TrimSpace(c.Card)
		if c.Card == "" {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "请先选择 WebShell 连接卡片"})
			return
		}
		if err := s.store.UpdateDBConnection(r.Context(), c); err != nil {
			msg := err.Error()
			if errors.Is(err, store.ErrNotFound) {
				msg = "连接不存在或不属于当前 WebShell"
			}
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": msg})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "已更新"})
	case http.MethodDelete:
		card := strings.TrimSpace(r.URL.Query().Get("card"))
		if card == "" {
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "请先选择 WebShell 连接卡片"})
			return
		}
		if err := s.store.DeleteDBConnectionByID(r.Context(), id, card); err != nil {
			msg := err.Error()
			if errors.Is(err, store.ErrNotFound) {
				msg = "连接不存在或不属于当前 WebShell"
			}
			writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": msg})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "已删除"})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 PUT/DELETE")
	}
}

// ---- 连接测试 / 库 / 表 / 结构 / 数据 / SQL ----

func (s *Server) handleDBTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 POST")
		return
	}
	if !s.dbReady(w) {
		return
	}
	req, ok := decodeDBRequest(w, r)
	if !ok {
		return
	}
	if !s.prepareDBRequest(w, r, req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), dbMetaTimeout)
	defer cancel()
	res := s.dbFor(req).Test(ctx, req.Config)
	if res.Success {
		slog.Debug("db: 连接测试成功", "dbType", req.Config.Type, "host", req.Config.Host,
			"port", req.Config.Port, "database", req.Config.Database, "card", req.Config.Card,
			"driver", res.Driver, "version", res.Version)
	} else {
		slog.Warn("db: 连接测试失败", "dbType", req.Config.Type, "host", req.Config.Host,
			"port", req.Config.Port, "database", req.Config.Database, "card", req.Config.Card,
			"message", res.Message)
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDBDatabases(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 POST")
		return
	}
	if !s.dbReady(w) {
		return
	}
	req, ok := decodeDBRequest(w, r)
	if !ok {
		return
	}
	if !s.prepareDBRequest(w, r, req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), dbMetaTimeout)
	defer cancel()
	dbs, err := s.dbFor(req).Databases(ctx, req.Config)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error(), "databases": []string{}})
		return
	}
	if dbs == nil {
		dbs = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "databases": dbs})
}

func (s *Server) handleDBTables(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 POST")
		return
	}
	if !s.dbReady(w) {
		return
	}
	req, ok := decodeDBRequest(w, r)
	if !ok {
		return
	}
	if !s.prepareDBRequest(w, r, req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), dbMetaTimeout)
	defer cancel()
	tables, err := s.dbFor(req).Tables(ctx, req.Config, req.Database, req.Schema)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"success": false, "message": err.Error(), "tables": []string{}, "detail": []any{},
		})
		return
	}
	names := make([]string, 0, len(tables))
	for _, t := range tables {
		names = append(names, t.Name)
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "tables": names, "detail": tables})
}

func (s *Server) handleDBTableDesign(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 POST")
		return
	}
	if !s.dbReady(w) {
		return
	}
	req, ok := decodeDBRequest(w, r)
	if !ok {
		return
	}
	if !s.prepareDBRequest(w, r, req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), dbMetaTimeout)
	defer cancel()
	cols, ddl, err := s.dbFor(req).TableDesign(ctx, req.Config, req.Database, req.Schema, req.Table)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error(), "columns": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "columns": cols, "ddl": ddl})
}

func (s *Server) handleDBTableData(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 POST")
		return
	}
	if !s.dbReady(w) {
		return
	}
	req, ok := decodeDBRequest(w, r)
	if !ok {
		return
	}
	if !s.prepareDBRequest(w, r, req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), dbQueryTimeout)
	defer cancel()
	res := s.dbFor(req).TableData(ctx, req.Config,
		req.Database, req.Schema, req.Table, req.Limit, req.Offset, req.OrderBy, req.OrderDir, req.Filter)
	if res.Success {
		slog.Debug("db: 表数据查询成功", "card", req.Config.Card, "dbType", req.Config.Type,
			"database", req.Database, "schema", req.Schema, "table", req.Table,
			"limit", req.Limit, "offset", req.Offset, "rows", res.RowCount, "truncated", res.Truncated)
	} else {
		slog.Warn("db: 表数据查询失败", "card", req.Config.Card, "dbType", req.Config.Type,
			"database", req.Database, "schema", req.Schema, "table", req.Table,
			"limit", req.Limit, "offset", req.Offset, "message", res.Message, "sql", clipText(res.SQL, 300))
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDBTableCount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 POST")
		return
	}
	if !s.dbReady(w) {
		return
	}
	req, ok := decodeDBRequest(w, r)
	if !ok {
		return
	}
	if !s.prepareDBRequest(w, r, req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), dbQueryTimeout)
	defer cancel()
	n := s.dbFor(req).Count(ctx, req.Config, req.Database, req.Schema, req.Table, req.Filter)
	writeJSON(w, http.StatusOK, map[string]any{"success": n >= 0, "count": n})
}

// handleDBTableUpdate 按主键更新一个单元格（DB1；对等 Java TableDataTab.commitEdit）。
func (s *Server) handleDBTableUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 POST")
		return
	}
	if !s.dbReady(w) {
		return
	}
	req, ok := decodeDBRequest(w, r)
	if !ok {
		return
	}
	if !s.prepareDBRequest(w, r, req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), dbQueryTimeout)
	defer cancel()
	n, err := s.dbFor(req).UpdateCell(ctx, req.Config, req.Database, req.Schema, req.Table,
		req.PkColumns, req.PkValues, req.Column, req.Value)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": err.Error()})
		return
	}
	msg := fmt.Sprintf("已保存 %s (影响 %d 行)", req.Column, n)
	success := n > 0
	if !success {
		msg = "未找到匹配的行，修改未生效"
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": success, "affected": n, "message": msg})
}

func (s *Server) handleDBQuery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 POST")
		return
	}
	if !s.dbReady(w) {
		return
	}
	req, ok := decodeDBRequest(w, r)
	if !ok {
		return
	}
	if !s.prepareDBRequest(w, r, req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), dbQueryTimeout)
	defer cancel()
	res := s.dbFor(req).Query(ctx, req.Config, req.SQL, req.MaxRows)
	if res.Success {
		slog.Debug("db: SQL 执行完成", "card", req.Config.Card, "dbType", req.Config.Type,
			"elapsedMs", res.ElapsedMs, "isResultSet", res.IsResultSet, "rowCount", res.RowCount,
			"updateCount", res.UpdateCount, "truncated", res.Truncated, "sql", clipText(req.SQL, 300))
	} else {
		slog.Warn("db: SQL 执行失败", "card", req.Config.Card, "dbType", req.Config.Type,
			"elapsedMs", res.ElapsedMs, "message", res.Message, "sql", clipText(req.SQL, 300))
	}
	writeJSON(w, http.StatusOK, res)
}
