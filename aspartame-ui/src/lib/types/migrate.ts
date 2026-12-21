// 类型定义：migrate 领域（由原 lib/types.ts 按领域拆分）。

export interface MigrateCardPreview {
  name: string
  url: string
  type: string
  group?: string
  os?: string
  lastOnlineTime?: string
}

export interface MigrateSource {
  path: string
  kind: string
  size: number
  modTime: string
  tables: Record<string, number>
  cards: MigrateCardPreview[]
  cardTotal: number
  recognized: boolean
}

export interface MigrateSourcesResult {
  dataDir: string
  dbPath: string
  migrated: boolean
  marker: string
  sources: MigrateSource[]
}

export interface MigrateSummary {
  time: string
  source: string
  backup: string
  counts: Record<string, number>
  scanned: Record<string, number>
}

export interface MigrateImportResult {
  success: boolean
  summary?: MigrateSummary
  message?: string
}
