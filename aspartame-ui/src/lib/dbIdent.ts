/** 数据库标识符引用（与后端 dbwork.qualified 同口径）。 */

/** MySQL 反引号、其余双引号。 */
export function quoteIdent(name: string, dbType: string | undefined): string {
  return dbType === 'mysql' ? `\`${name.replace(/`/g, '``')}\`` : `"${name.replace(/"/g, '""')}"`
}

/** schema 优先；oracle/sqlite 不带库前缀。 */
export function qualifiedName(
  dbType: string | undefined,
  database: string,
  schema: string,
  table: string,
): string {
  const tbl = quoteIdent(table, dbType)
  if (schema) return `${quoteIdent(schema, dbType)}.${tbl}`
  if (database && dbType !== 'oracle' && dbType !== 'sqlite') return `${quoteIdent(database, dbType)}.${tbl}`
  return tbl
}
