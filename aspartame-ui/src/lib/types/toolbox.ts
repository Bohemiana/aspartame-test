// 类型定义：toolbox 领域（由原 lib/types.ts 按领域拆分）。

export interface ToolItem {
  id: string
  name: string
  path: string
  remoteName?: string
  /** 工具分组（用户自定义，空 = 未分组）。 */
  group?: string
  /** 适用目标系统：linux / windows / 空=通用。 */
  os?: string
  selected: boolean
  exists?: boolean
  size?: number
  sizeText?: string
  error?: string
}

export interface ToolCatalogResult {
  success: boolean
  tools: ToolItem[]
  groups: string[]
  dirLinux: string
  dirWindows: string
  message?: string
}

export interface ToolImportResult {
  success: boolean
  message?: string
  path?: string
  name?: string
  size?: number
  sizeText?: string
}

export interface ToolUploadResult {
  success: boolean
  message: string
  id?: string
  name?: string
  remotePath?: string
  size?: number
  sizeText?: string
  elapsedMs?: number
  dir?: string
}

/** 工具箱成功上传到目标的文件记录（服务端持久化，用于「已上传」状态与一键清理）。 */
export interface ToolUploadRecord {
  id: string
  name: string
  remotePath: string
  dir: string
  size?: number
  uploadedAt?: string
}

export interface ToolUploadsResult {
  success: boolean
  uploads: ToolUploadRecord[]
  message?: string
}

export interface ToolCleanupResult {
  success: boolean
  message: string
  deleted: number
  failed: number
  failures?: string[]
  uploads?: ToolUploadRecord[]
}

// ---- Stage 8：反弹 Shell ----
