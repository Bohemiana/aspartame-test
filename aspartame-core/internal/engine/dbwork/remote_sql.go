package dbwork

import (
	"fmt"
	"strings"
)

// 本文件是「脚本运行时数据库」的 SQL 构造器。
//
// 设计变化（2026-10-26）：数据库工作台不再由 Go 进程经 agent/TCP 代理直连目标库，
// 而是把 SQL 交给 WebShell 所在语言的运行时执行（PHP PDO/mysqli、JSP JDBC、
// ASP ADODB、ASPX ADO.NET）。脚本协议只负责“执行一条 SQL 并回传结果集”，
// 方言差异（库/表/列/DDL/分页）仍在 Go 侧统一构造，避免四种语言各写一套元数据逻辑。
//
// 这里所有函数返回的都是「已内联字面量」的 SQL：脚本端不做参数绑定，
// 因此字符串必须按方言转义；标识符统一走 quoteIdent。

// NormalizeType 导出类型归一化（脚本数据库层复用）。
func NormalizeType(t string) string { return normalizeType(t) }

// ProductName 导出产品名（测试连接结果展示）。
func ProductName(t string) string { return productName(normalizeType(t)) }

// DefaultPort 导出默认端口。
func DefaultPort(t string) int { return defaultPort(normalizeType(t)) }

// IsUpdateKeyword 导出“是否更新类语句”判断。
func IsUpdateKeyword(sqlText string) bool { return isUpdateKeyword(sqlText) }

// RemoteTestSQL 返回各数据库的版本查询（脚本端测试连接时 best-effort 执行）。
func RemoteTestSQL(typ string) string {
	switch normalizeType(typ) {
	case "postgresql":
		return "SELECT version()"
	case "sqlserver":
		return "SELECT @@VERSION"
	case "oracle":
		return "SELECT banner FROM v$version WHERE ROWNUM = 1"
	case "sqlite":
		return "SELECT sqlite_version()"
	default:
		return "SELECT VERSION()"
	}
}

// RemoteDatabasesSQL 返回库/用户列表查询；SQLite 由调用方直接返回文件路径。
func RemoteDatabasesSQL(typ string) (string, error) {
	switch normalizeType(typ) {
	case "mysql":
		return "SHOW DATABASES", nil
	case "postgresql":
		return "SELECT datname FROM pg_database WHERE datistemplate = false ORDER BY datname", nil
	case "sqlserver":
		return "SELECT name FROM sys.databases ORDER BY name", nil
	case "oracle":
		return "SELECT username FROM all_users WHERE oracle_maintained = 'N' ORDER BY username", nil
	case "sqlite":
		return "", fmt.Errorf("SQLite 没有库列表")
	}
	return "", fmt.Errorf("该类型不支持库列表: %s", typ)
}

// RemoteTablesSQL 返回表/视图列表查询（列顺序固定：name, schema, catalog, type）。
func RemoteTablesSQL(typ string, cfg Config, database, schema string) string {
	typ = normalizeType(typ)
	switch typ {
	case "mysql":
		where := "DATABASE()"
		if strings.TrimSpace(database) != "" {
			where = remoteLiteral(typ, database)
		}
		return `SELECT TABLE_NAME, TABLE_SCHEMA, TABLE_CATALOG, TABLE_TYPE
			FROM information_schema.TABLES
			WHERE TABLE_SCHEMA = ` + where + `
			  AND TABLE_TYPE IN ('BASE TABLE','VIEW') ORDER BY TABLE_NAME`
	case "postgresql":
		base := `SELECT table_name, table_schema, table_catalog, table_type
			FROM information_schema.tables
			WHERE table_type IN ('BASE TABLE','VIEW')`
		if strings.TrimSpace(schema) != "" {
			base += " AND table_schema = " + remoteLiteral(typ, schema)
		} else {
			base += " AND table_schema NOT IN ('pg_catalog','information_schema')"
		}
		return base + " ORDER BY table_name"
	case "sqlserver":
		base := `SELECT TABLE_NAME, TABLE_SCHEMA, TABLE_CATALOG, TABLE_TYPE
			FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_TYPE IN ('BASE TABLE','VIEW')`
		if strings.TrimSpace(database) != "" {
			base += " AND TABLE_CATALOG = " + remoteLiteral(typ, database)
		}
		if strings.TrimSpace(schema) != "" {
			base += " AND TABLE_SCHEMA = " + remoteLiteral(typ, schema)
		}
		return base + " ORDER BY TABLE_NAME"
	case "oracle":
		sch := strings.TrimSpace(schema)
		if sch == "" {
			sch = strings.ToUpper(cfg.Username)
		}
		lit := remoteLiteral(typ, sch)
		return `SELECT table_name, owner, NULL, 'TABLE' FROM all_tables WHERE owner = ` + lit + `
			UNION ALL
			SELECT view_name, owner, NULL, 'VIEW' FROM all_views WHERE owner = ` + lit + `
			ORDER BY 1`
	default: // sqlite
		return `SELECT name, NULL, NULL, CASE type WHEN 'view' THEN 'VIEW' ELSE 'TABLE' END
			FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%'
			ORDER BY name`
	}
}

// RemoteColumnsSQL 返回列结构查询。除 SQLite 的 PRAGMA 外，列名统一为
// COLUMN_NAME / DATA_TYPE / SIZE / IS_NULLABLE / COLUMN_DEFAULT / COLUMN_KEY。
func RemoteColumnsSQL(typ string, cfg Config, database, schema, table string) string {
	typ = normalizeType(typ)
	tableLit := remoteLiteral(typ, table)
	switch typ {
	case "mysql":
		return `SELECT COLUMN_NAME, UPPER(DATA_TYPE) AS DATA_TYPE,
				COALESCE(CHARACTER_MAXIMUM_LENGTH, NUMERIC_PRECISION, 0) AS SIZE,
				IS_NULLABLE, COLUMN_KEY, COLUMN_DEFAULT
			FROM information_schema.COLUMNS
			WHERE TABLE_SCHEMA = COALESCE(NULLIF(` + remoteLiteral(typ, database) + `, ''), DATABASE())
			  AND TABLE_NAME = ` + tableLit + `
			ORDER BY ORDINAL_POSITION`
	case "postgresql":
		sch := strings.TrimSpace(schema)
		if sch == "" {
			sch = "public"
		}
		return `SELECT c.column_name AS COLUMN_NAME, c.data_type AS DATA_TYPE,
				COALESCE(c.character_maximum_length, c.numeric_precision, 0) AS SIZE,
				c.is_nullable AS IS_NULLABLE, c.column_default AS COLUMN_DEFAULT,
				CASE WHEN EXISTS (
					SELECT 1 FROM information_schema.table_constraints tc
					JOIN information_schema.key_column_usage k
					  ON k.constraint_name = tc.constraint_name
					 AND k.table_schema = tc.table_schema AND k.table_name = tc.table_name
					WHERE tc.constraint_type = 'PRIMARY KEY'
					  AND tc.table_schema = c.table_schema AND tc.table_name = c.table_name
					  AND k.column_name = c.column_name
				) THEN 'PK' ELSE '' END AS COLUMN_KEY
			FROM information_schema.columns c
			WHERE c.table_schema = ` + remoteLiteral(typ, sch) + ` AND c.table_name = ` + tableLit + `
			ORDER BY c.ordinal_position`
	case "sqlserver":
		base := `SELECT c.COLUMN_NAME, c.DATA_TYPE,
				COALESCE(c.CHARACTER_MAXIMUM_LENGTH, c.NUMERIC_PRECISION, 0) AS SIZE,
				c.IS_NULLABLE, c.COLUMN_DEFAULT,
				CASE WHEN EXISTS (
					SELECT 1 FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS tc
					JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE k
					  ON k.CONSTRAINT_NAME = tc.CONSTRAINT_NAME AND k.TABLE_SCHEMA = tc.TABLE_SCHEMA
					WHERE tc.CONSTRAINT_TYPE = 'PRIMARY KEY'
					  AND k.TABLE_NAME = c.TABLE_NAME AND k.TABLE_SCHEMA = c.TABLE_SCHEMA
					  AND k.COLUMN_NAME = c.COLUMN_NAME
				) THEN 'PK' ELSE '' END AS COLUMN_KEY
			FROM INFORMATION_SCHEMA.COLUMNS c WHERE c.TABLE_NAME = ` + tableLit
		if strings.TrimSpace(database) != "" {
			base += " AND c.TABLE_CATALOG = " + remoteLiteral(typ, database)
		}
		if strings.TrimSpace(schema) != "" {
			base += " AND c.TABLE_SCHEMA = " + remoteLiteral(typ, schema)
		}
		return base + " ORDER BY c.ORDINAL_POSITION"
	case "oracle":
		sch := strings.TrimSpace(schema)
		if sch == "" {
			sch = strings.ToUpper(cfg.Username)
		}
		return `SELECT c.column_name AS COLUMN_NAME, c.data_type AS DATA_TYPE,
				c.data_length AS SIZE, c.nullable AS IS_NULLABLE,
				c.data_default AS COLUMN_DEFAULT,
				CASE WHEN EXISTS (
					SELECT 1 FROM all_constraints co
					JOIN all_cons_columns cc ON co.owner = cc.owner AND co.constraint_name = cc.constraint_name
					WHERE co.constraint_type = 'P' AND co.owner = c.owner
					  AND co.table_name = c.table_name AND cc.column_name = c.column_name
				) THEN 'PK' ELSE '' END AS COLUMN_KEY
			FROM all_tab_columns c WHERE c.owner = ` + remoteLiteral(typ, sch) + ` AND c.table_name = ` + tableLit + `
			ORDER BY c.column_id`
	default: // sqlite: PRAGMA 不能参数化，表名经 quoteIdent 转义后内联
		return "PRAGMA table_info(" + quoteIdent(typ, table) + ")"
	}
}

// RemoteDDLQuery 返回真实建表语句查询（仅 MySQL/SQLite）；ok=false 表示走通用拼接。
func RemoteDDLQuery(typ, database, schema, table string) (sqlText string, ok bool) {
	typ = normalizeType(typ)
	switch typ {
	case "mysql":
		return "SHOW CREATE TABLE " + qualified(typ, database, schema, table), true
	case "sqlite":
		return "SELECT sql FROM sqlite_master WHERE type='table' AND name=" + remoteLiteral(typ, table), true
	default:
		return "", false
	}
}

// RemoteTableDataSQL 返回分页浏览 SQL（orderBy 由调用方按主键兜底）。
func RemoteTableDataSQL(typ string, database, schema, table string, limit, offset int, orderBy, orderDir, filter string) string {
	typ = normalizeType(typ)
	base := "SELECT * FROM " + qualified(typ, database, schema, table)
	if f := strings.TrimSpace(filter); f != "" {
		base += " WHERE (" + f + ")"
	}
	dir := "ASC"
	if strings.EqualFold(orderDir, "desc") {
		dir = "DESC"
	}
	if strings.TrimSpace(orderBy) != "" {
		base += " ORDER BY " + quoteIdent(typ, orderBy) + " " + dir
	} else if typ == "sqlserver" {
		base += " ORDER BY (SELECT NULL)"
	}
	if typ == "sqlserver" || typ == "oracle" {
		base += fmt.Sprintf(" OFFSET %d ROWS FETCH NEXT %d ROWS ONLY", offset, limit)
	} else {
		base += fmt.Sprintf(" LIMIT %d OFFSET %d", limit, offset)
	}
	return base
}

// RemoteCountSQL 返回 COUNT(*) 查询。
func RemoteCountSQL(typ string, database, schema, table, filter string) string {
	typ = normalizeType(typ)
	q := "SELECT COUNT(*) FROM " + qualified(typ, database, schema, table)
	if f := strings.TrimSpace(filter); f != "" {
		q += " WHERE (" + f + ")"
	}
	return q
}

// RemoteUpdateCellSQL 返回按主键更新单元格的 SQL。
func RemoteUpdateCellSQL(typ string, database, schema, table string, pkColumns []string, pkValues []*string, column string, value *string) (string, error) {
	typ = normalizeType(typ)
	if strings.TrimSpace(table) == "" {
		return "", fmt.Errorf("缺少 table 参数")
	}
	if strings.TrimSpace(column) == "" {
		return "", fmt.Errorf("缺少 column 参数")
	}
	if len(pkColumns) == 0 {
		return "", fmt.Errorf("该表未定义主键，无法安全编辑单元格，请改用 SQL 语句更新")
	}
	where := make([]string, 0, len(pkColumns))
	for i, pk := range pkColumns {
		var v *string
		if i < len(pkValues) {
			v = pkValues[i]
		}
		where = append(where, quoteIdent(typ, pk)+" = "+remoteLiteralPtr(typ, v))
	}
	return "UPDATE " + qualified(typ, database, schema, table) +
		" SET " + quoteIdent(typ, column) + " = " + remoteLiteralPtr(typ, value) +
		" WHERE " + strings.Join(where, " AND "), nil
}

// remoteLiteralPtr 按方言把可空字符串写成 SQL 字面量。
func remoteLiteralPtr(typ string, v *string) string {
	if v == nil {
		return "NULL"
	}
	if strings.EqualFold(strings.TrimSpace(*v), "NULL") {
		return "NULL"
	}
	if numericRe.MatchString(strings.TrimSpace(*v)) {
		return strings.TrimSpace(*v)
	}
	return remoteLiteral(typ, *v)
}

// remoteLiteral 按方言转义字符串字面量。
//
// MySQL 默认把反斜杠当转义符，必须同时处理 \ 和 '；其它方言按标准 SQL
// 把单引号翻倍。SQL Server/Oracle 使用 N” 保留 Unicode。
func remoteLiteral(typ, s string) string {
	switch normalizeType(typ) {
	case "mysql":
		r := strings.NewReplacer(
			`\`, `\\`,
			`'`, `\'`,
			"\x00", `\0`,
			"\n", `\n`,
			"\r", `\r`,
			"\x1a", `\Z`,
		)
		return "'" + r.Replace(s) + "'"
	case "sqlserver", "oracle":
		return "N'" + strings.ReplaceAll(s, "'", "''") + "'"
	default:
		return "'" + strings.ReplaceAll(s, "'", "''") + "'"
	}
}
