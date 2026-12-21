import type { DbColumn, DbDataResult, DbQueryResult } from '../../../lib/types'

export type TabKind = 'sql' | 'data' | 'design'

export interface DbTab {
  id: number
  kind: TabKind
  title: string
  database: string
  table: string
}

export interface SqlState {
  text: string
  result: DbQueryResult | null
  history: string[]
  /** DB15：执行日志（时间戳 + 结果/耗时，对齐 Java SqlQueryTab 的日志页签）。 */
  log: string[]
}

export interface DataState {
  loading: boolean
  offset: number
  limit: number
  orderBy: string
  orderDir: 'asc' | 'desc'
  count: number
  err: string
  result: DbDataResult | null
  filter: string
}

export interface DesignState {
  loading: boolean
  err: string
  columns: DbColumn[]
  ddl: string
}
