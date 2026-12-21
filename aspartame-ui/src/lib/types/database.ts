// 类型定义：database 领域（由原 lib/types.ts 按领域拆分）。

export interface DbConfig {
  type: string
  host: string
  port: number
  database: string
  username: string
  password: string
  /** DB24：Oracle 按 SID 连接（false = 服务名）。 */
  sid?: boolean
  /** 当前 WebShell 卡片名：网络数据库经它建立隧道，127.0.0.1 按目标机解析。 */
  card?: string
}

export interface DbConnection extends DbConfig {
  id: number
  name: string
  /** 所属 WebShell 卡片名：连接按卡片隔离。 */
  card: string
}

export interface DbTestResult {
  success: boolean
  message: string
  product?: string
  version?: string
  url?: string
  driver?: string
}

export interface DbTable {
  name: string
  schema?: string
  catalog?: string
  type?: string
}

export interface DbColumn {
  name: string
  type: string
  size: number
  nullable: boolean
  key: string
  default: string | null
}

export interface DbGrid {
  columns: string[]
  rows: (string | null)[][]
  rowCount: number
}

export interface DbDataResult extends DbGrid {
  success: boolean
  /** 主键列名（DB1 起返回）；为空 = 无主键、不能写回。 */
  primaryKeys?: string[]
  truncated?: boolean
  sql?: string
  offset?: number
  limit?: number
  message?: string
}

/** POST /api/db/table-update 的响应（DB1）。 */
export interface DbCellUpdateResult {
  success: boolean
  affected: number
  message: string
}

export interface DbQueryResult {
  success: boolean
  isResultSet: boolean
  columns?: string[]
  rows?: (string | null)[][]
  rowCount?: number
  updateCount?: number
  truncated?: boolean
  message?: string
  elapsedMs?: number
}

export interface DbTablesResult {
  success: boolean
  tables: string[]
  detail: DbTable[]
  message?: string
}

export interface DbDesignResult {
  success: boolean
  columns: DbColumn[]
  ddl: string
  message?: string
}

// ---- Stage 7：系统信息 / 内网 / 安全 ----
