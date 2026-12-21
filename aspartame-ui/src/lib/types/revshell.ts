// 类型定义：revshell 领域（由原 lib/types.ts 按领域拆分）。

export interface RevShellMethods {
  success: boolean
  linux: string[]
  windows: string[]
  /** RB10：逐方法说明（与名称同序）。 */
  linuxDescriptions?: string[]
  windowsDescriptions?: string[]
}

export type RevShellCategory = 'normal' | 'msf' | 'cs' | 'obfuscated'

export interface RevShellRequest {
  name: string
  category: RevShellCategory
  /** CS raw Shellcode（.bin）的本机文件路径（桌面端本机文件选择器传入） */
  csShellcodePath?: string
  /** 拖拽导入时浏览器拿不到本机路径，改传文件 Base64 */
  csShellcodeB64?: string
  csShellcodeName?: string
  /** CS Shellcode 加载方式（ps-*、exe-inject、inproc-*） */
  csLoader?: string
  ip?: string
  port?: string
  os?: 'linux' | 'windows'
  method?: string
  type?: string
  methodName?: string
  methodIndex?: number
}

export interface RevShellGenerateResult {
  success: boolean
  command?: string
  message?: string
  osDetected?: string
  interpreter?: string
  /** CS Shellcode：目标临时路径 */
  remotePath?: string
  /** CS Shellcode：本地文件名 */
  shellcodeName?: string
  /** CS Shellcode：字节数 */
  shellcodeSize?: number
  /** CS Shellcode：实际使用的加载方式 */
  loader?: string
  background?: boolean
}

export interface RevShellExecuteResult {
  success: boolean
  message: string
  sentPayload?: string
  sentCommand?: string
  interpreter?: string
  deliveryState?: 'responded' | 'failed' | 'unknown'
  rawResponse?: string
  statusCode?: number
  osDetected?: string
  category?: string
  method?: string
  background?: boolean
  remotePath?: string
  shellcodeName?: string
  shellcodeSize?: number
  loader?: string
}

export interface RevShellTestAllAttempt {
  loader?: string
  success: boolean
  skipped?: boolean
  message: string
  deliveryState?: string
  elapsedMs?: number
  interpreter?: string
  remotePath?: string
}

export interface RevShellTestAllResult {
  success: boolean
  message?: string
  loader?: string
  attempts?: RevShellTestAllAttempt[]
}

export interface RevShellHistoryEntry {
  ip: string
  port: string
  type: string
  /** RB9：上次使用的具体手法（普通=bash/powershell，混淆=方法名）。 */
  method?: string
  lastUsed?: string
}

export interface RevShellHistory {
  success: boolean
  entries: RevShellHistoryEntry[]
  last: RevShellHistoryEntry | null
}

// ---- Stage 8：PHP disable_functions 绕过 ----
