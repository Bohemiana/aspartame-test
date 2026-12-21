// 类型定义：file 领域（由原 lib/types.ts 按领域拆分）。

export interface FileEntry {
  name: string
  dir: boolean
  size: number
  mtime: string
  perms?: string
  owner?: string
  group?: string
  symlink?: boolean
}

export interface FileList {
  path: string
  entries: FileEntry[]
  total: number
}

/** 目录树节点（GET /api/tree；懒加载，hasChildren 恒为展开提示）。 */
export interface TreeDirNode {
  name: string
  path: string
  hasChildren: boolean
  children: TreeDirNode[]
}

export interface TreeResult {
  success: boolean
  tree: TreeDirNode[]
  resolvedPath: string
  message?: string
}

export interface WorkspaceResult {
  success: boolean
  workspace: string
  message?: string
}

export interface FileContentResult {
  success: boolean
  content: string
  encoding: string
  size: number
  message?: string
}

/** HEX 预读（bytes 为 base64）。 */
export interface FileBytesResult {
  success: boolean
  size: number
  truncated: boolean
  bytes: string
  message?: string
}

export interface FileStatResult {
  success: boolean
  raw: string
  fields: Record<string, string>
  hashed?: boolean
  size?: string
  mtime?: string
  permissions?: string
  owner?: string
  group?: string
  name?: string
  path?: string
  message?: string
}

export interface SearchResult {
  success: boolean
  hits: string[]
  message: string
}

export interface UploadResult {
  success: boolean
  message: string
  size: number
}

export interface DiskInfoItem {
  device: string
  size?: string
  used?: string
  free?: string
  percent?: string
  mount?: string
}

export interface DiskResult {
  success: boolean
  disks: DiskInfoItem[]
  raw: string
  message?: string
}
