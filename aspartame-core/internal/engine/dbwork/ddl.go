package dbwork

import (
	"fmt"
	"strings"
)

// BuildDDL 依据列信息生成通用建表 DDL（对等 Java buildDdl；仅供参考/复制）。
func BuildDDL(typ, table string, cols []Column) string {
	typ = normalizeType(typ)
	var b strings.Builder
	b.WriteString("CREATE TABLE " + quoteIdent(typ, table) + " (\n")
	var pk []string
	for i, c := range cols {
		b.WriteString("  " + quoteIdent(typ, c.Name) + " " + c.Type)
		if c.Size > 0 && c.Key != "PK" {
			t := strings.ToUpper(c.Type)
			if strings.Contains(t, "CHAR") { // CHAR / VARCHAR / NCHAR / NVARCHAR2…
				b.WriteString(fmt.Sprintf("(%d)", c.Size))
			}
		}
		if !c.Nullable {
			b.WriteString(" NOT NULL")
		}
		if c.Key == "PK" {
			pk = append(pk, quoteIdent(typ, c.Name))
		}
		if i < len(cols)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	if len(pk) > 0 {
		b.WriteString("  , PRIMARY KEY (" + strings.Join(pk, ", ") + ")\n")
	}
	b.WriteString(");")
	return b.String()
}
