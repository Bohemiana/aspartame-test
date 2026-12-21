// Package dbwork 是数据库工作台的方言层：类型归一化与各方言 SQL 构造。
//
// 数据库连接一律由目标服务器发起（经 WebShell 语言运行时：PHP PDO/mysqli、
// JSP JDBC、ASP ADODB、ASPX ADO.NET），Aspartame 进程本身不直连任何数据库。
package dbwork

// Config 是前端传来的连接配置（对等 Java config Map）。
type Config struct {
	Type     string `json:"type"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Database string `json:"database"`
	Username string `json:"username"`
	Password string `json:"password"`
	// Sid 为 true 时按 Oracle SID 连接（DB24：等价 Java thin @host:port:SID），否则按服务名。
	Sid bool `json:"sid,omitempty"`
	// Card 是执行数据库操作的 WebShell 卡片名；API 层必填，不参与保存。
	Card string `json:"card,omitempty"`
}

// TestResult 是连接测试结果。
type TestResult struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	Product string `json:"product,omitempty"`
	Version string `json:"version,omitempty"`
	URL     string `json:"url,omitempty"`
	Driver  string `json:"driver,omitempty"`
}

// Table 是一张表/视图（对等 Java listTables 的明细项）。
type Table struct {
	Name    string `json:"name"`
	Schema  string `json:"schema,omitempty"`
	Catalog string `json:"catalog,omitempty"`
	Type    string `json:"type,omitempty"`
}

// Column 是一列的结构信息（对等 Java listColumns）。
type Column struct {
	Name     string  `json:"name"`
	Type     string  `json:"type"`
	Size     int64   `json:"size"`
	Nullable bool    `json:"nullable"`
	Key      string  `json:"key"`
	Default  *string `json:"default"`
}

// ResultSet 是查询结果（列 + 行；NULL 保真为 null）。
type ResultSet struct {
	Columns   []string    `json:"columns"`
	Rows      [][]*string `json:"rows"`
	RowCount  int         `json:"rowCount"`
	Truncated bool        `json:"truncated,omitempty"`
}

// DataResult 是 table-data 的结果（对等 Java 返回体）。
type DataResult struct {
	Success bool `json:"success"`
	ResultSet
	// PrimaryKeys 是主键列名（DB1 起返回；无主键为空数组——UI 据此禁用单元格编辑）。
	PrimaryKeys []string `json:"primaryKeys"`
	SQL         string   `json:"sql,omitempty"`
	Offset      int      `json:"offset"`
	Limit       int      `json:"limit"`
	Message     string   `json:"message,omitempty"`
}

// QueryResult 是自由 SQL 的结果（对等 Java 返回体）。
type QueryResult struct {
	Success     bool        `json:"success"`
	IsResultSet bool        `json:"isResultSet"`
	Columns     []string    `json:"columns,omitempty"`
	Rows        [][]*string `json:"rows,omitempty"`
	RowCount    int         `json:"rowCount,omitempty"`
	UpdateCount int64       `json:"updateCount,omitempty"`
	Truncated   bool        `json:"truncated,omitempty"`
	Message     string      `json:"message,omitempty"`
	ElapsedMs   int64       `json:"elapsedMs"`
}
