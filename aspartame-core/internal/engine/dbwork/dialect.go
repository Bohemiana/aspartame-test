package dbwork

import (
	"regexp"
	"strings"
)

// normalizeType 归一类型名（mysql/postgresql/sqlserver/oracle/sqlite）。
func normalizeType(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "postgres", "postgresql", "pg":
		return "postgresql"
	case "sql server", "sqlserver", "mssql", "sqlsrv":
		return "sqlserver"
	case "oracle", "ora":
		return "oracle"
	case "sqlite", "sqlite3":
		return "sqlite"
	default:
		return "mysql"
	}
}

// defaultPort 对等 Java defaultPort。
func defaultPort(typ string) int {
	switch typ {
	case "postgresql":
		return 5432
	case "sqlserver":
		return 1433
	case "oracle":
		return 1521
	default:
		return 3306
	}
}

func productName(typ string) string {
	switch typ {
	case "postgresql":
		return "PostgreSQL"
	case "sqlserver":
		return "Microsoft SQL Server"
	case "oracle":
		return "Oracle"
	case "sqlite":
		return "SQLite"
	default:
		return "MySQL"
	}
}

// quoteIdent 对等 Java quote：MySQL 反引号，其余双引号（内部引号翻倍）。
func quoteIdent(typ, ident string) string {
	if typ == "mysql" {
		return "`" + strings.ReplaceAll(ident, "`", "``") + "`"
	}
	return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"`
}

// qualified 对等 Java qualified：schema 优先；Oracle/SQLite 不带 db 前缀。
func qualified(typ, database, schema, table string) string {
	q := quoteIdent(typ, table)
	if schema != "" {
		return quoteIdent(typ, schema) + "." + q
	}
	if database != "" && typ != "oracle" && typ != "sqlite" {
		return quoteIdent(typ, database) + "." + q
	}
	return q
}

// isUpdateKeyword 判断自由 SQL 是否为"更新类"（走 Exec 取影响行数）。
func isUpdateKeyword(sqlText string) bool {
	kw := strings.ToUpper(firstKeyword(sqlText))
	switch kw {
	case "INSERT", "UPDATE", "DELETE", "REPLACE", "MERGE", "CREATE", "DROP", "ALTER",
		"TRUNCATE", "GRANT", "REVOKE", "COMMENT", "SET", "BEGIN", "START", "COMMIT",
		"ROLLBACK", "SAVEPOINT", "USE", "VACUUM", "ATTACH", "DETACH", "REINDEX", "CALL":
		return true
	}
	return false
}

// firstKeyword 取 SQL 的首个单词（跳过注释/空白/括号）。
func firstKeyword(sqlText string) string {
	s := strings.TrimSpace(sqlText)
	for {
		switch {
		case strings.HasPrefix(s, "--"):
			if i := strings.IndexByte(s, '\n'); i >= 0 {
				s = strings.TrimSpace(s[i+1:])
				continue
			}
			return ""
		case strings.HasPrefix(s, "/*"):
			if i := strings.Index(s, "*/"); i >= 0 {
				s = strings.TrimSpace(s[i+2:])
				continue
			}
			return ""
		}
		break
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '(' {
			return s[:i]
		}
	}
	return s
}

// numericRe 判定绑字面量（对齐 Java isNumeric 的常用范围：整数/小数/科学计数）。
var numericRe = regexp.MustCompile(`^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$`)
