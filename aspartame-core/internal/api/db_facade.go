package api

import (
	"context"
	"errors"

	"aspartame/internal/engine/dbscript"
	"aspartame/internal/engine/dbwork"
	"aspartame/internal/model"
)

// dbFacade 把数据库操作统一交给目标机执行：必须有 WebShell 卡片，
// 由目标服务器的语言运行时（PHP PDO/mysqli、JSP JDBC、ASP ADODB、ASPX ADO.NET）
// 发起连接；Aspartame 进程本身不直连数据库，也不向目标上传组件。
type dbFacade struct {
	remote *dbscript.Service
	card   *model.Card
}

var errDBNoCard = errors.New("请先在左侧选择 WebShell 连接卡片：数据库操作一律由目标服务器执行")

func (s *Server) dbFor(req *dbRequest) *dbFacade {
	return &dbFacade{remote: s.engine.DBScript(), card: req.card}
}

func (f *dbFacade) Test(ctx context.Context, cfg dbwork.Config) dbwork.TestResult {
	if f.card == nil {
		return dbwork.TestResult{Message: errDBNoCard.Error()}
	}
	return f.remote.Test(ctx, f.card, cfg)
}

func (f *dbFacade) Databases(ctx context.Context, cfg dbwork.Config) ([]string, error) {
	if f.card == nil {
		return nil, errDBNoCard
	}
	return f.remote.Databases(ctx, f.card, cfg)
}

func (f *dbFacade) Tables(ctx context.Context, cfg dbwork.Config, database, schema string) ([]dbwork.Table, error) {
	if f.card == nil {
		return nil, errDBNoCard
	}
	return f.remote.Tables(ctx, f.card, cfg, database, schema)
}

func (f *dbFacade) TableDesign(ctx context.Context, cfg dbwork.Config, database, schema, table string) ([]dbwork.Column, string, error) {
	if f.card == nil {
		return nil, "", errDBNoCard
	}
	return f.remote.TableDesign(ctx, f.card, cfg, database, schema, table)
}

func (f *dbFacade) TableData(ctx context.Context, cfg dbwork.Config, database, schema, table string, limit, offset int, orderBy, orderDir, filter string) dbwork.DataResult {
	if f.card == nil {
		return dbwork.DataResult{Message: errDBNoCard.Error()}
	}
	return f.remote.TableData(ctx, f.card, cfg, database, schema, table, limit, offset, orderBy, orderDir, filter)
}

func (f *dbFacade) Count(ctx context.Context, cfg dbwork.Config, database, schema, table, filter string) int64 {
	if f.card == nil {
		return -1
	}
	return f.remote.Count(ctx, f.card, cfg, database, schema, table, filter)
}

func (f *dbFacade) UpdateCell(ctx context.Context, cfg dbwork.Config, database, schema, table string,
	pkColumns []string, pkValues []*string, column string, value *string) (int64, error) {
	if f.card == nil {
		return 0, errDBNoCard
	}
	return f.remote.UpdateCell(ctx, f.card, cfg, database, schema, table, pkColumns, pkValues, column, value)
}

func (f *dbFacade) Query(ctx context.Context, cfg dbwork.Config, sqlText string, maxRows int) dbwork.QueryResult {
	if f.card == nil {
		return dbwork.QueryResult{Message: errDBNoCard.Error()}
	}
	return f.remote.Query(ctx, f.card, cfg, sqlText, maxRows)
}
