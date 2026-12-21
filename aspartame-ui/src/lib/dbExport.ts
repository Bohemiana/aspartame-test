/** 数据库结果导出：CSV / JSON / SQL + 剪贴板 TSV。落盘走本机服务，不触发浏览器下载面板。 */
import { saveTextLocally } from './saveLocal'
import { quoteIdent } from './dbIdent'

export type ExportFormat = 'csv' | 'json' | 'sql'

export function toCsv(columns: string[], rows: (string | null)[][]): string {
  const esc = (v: string | null) => {
    const s = v ?? ''
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
  }
  const lines = [columns.map(esc).join(',')]
  for (const r of rows) lines.push(r.map(esc).join(','))
  return '\ufeff' + lines.join('\r\n') // BOM：Excel 直接打开不乱码
}

export function toJsonRows(columns: string[], rows: (string | null)[][]): string {
  const out = rows.map((r) => {
    const obj: Record<string, string | null> = {}
    columns.forEach((c, i) => (obj[c] = r[i] ?? null))
    return obj
  })
  return JSON.stringify(out, null, 2)
}

export function sqlValue(v: string | null): string {
  if (v === null) return 'NULL'
  if (/^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$/.test(v.trim())) return v.trim()
  return "'" + v.replace(/'/g, "''") + "'"
}

export function toSqlInsert(
  table: string,
  columns: string[],
  rows: (string | null)[][],
  dbType: string | undefined,
): string {
  const cols = columns.map((c) => quoteIdent(c, dbType)).join(', ')
  return rows
    .map((r) => `INSERT INTO ${quoteIdent(table, dbType)} (${cols}) VALUES (${r.map(sqlValue).join(', ')});`)
    .join('\n')
}

export function saveCsv(name: string, columns: string[], rows: (string | null)[][]): Promise<void> {
  return saveTextLocally(name, toCsv(columns, rows))
}

export function exportPayload(
  format: ExportFormat,
  table: string,
  columns: string[],
  rows: (string | null)[][],
  dbType: string | undefined,
): Promise<void> {
  const stamp = Date.now()
  if (format === 'json') {
    return saveTextLocally(`${table}-${stamp}.json`, toJsonRows(columns, rows))
  }
  if (format === 'sql') {
    return saveTextLocally(`${table}-${stamp}.sql`, toSqlInsert(table, columns, rows, dbType))
  }
  return saveCsv(`${table}-${stamp}.csv`, columns, rows)
}

/** 结果表复制为 TSV（表头 + 行）。 */
export function rowsToTsv(columns: string[], rows: (string | null)[][]): string {
  return [columns.join('\t'), ...rows.map((r) => r.map((v) => v ?? '').join('\t'))].join('\n')
}
