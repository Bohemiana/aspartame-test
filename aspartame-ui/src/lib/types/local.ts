/** 本机文件系统（自绘文件选择器 + 导出落盘）。 */
export interface LocalRoot {
  name: string
  path: string
  kind: string
}

export interface LocalEntry {
  name: string
  path: string
  dir: boolean
  size?: number
  modTime?: number
}

export interface LocalRootsResult {
  success: boolean
  roots: LocalRoot[]
}

export interface LocalListResult {
  success: boolean
  message?: string
  path?: string
  parent?: string
  entries?: LocalEntry[]
}

export interface LocalSaveResult {
  success: boolean
  message?: string
  path?: string
  size?: number
}
