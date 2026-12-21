// 类型定义：security 领域（由原 lib/types.ts 按领域拆分）。

export interface AVInfoItem {
  name: string
  processes: string[]
  url: string
}

export interface AVDetectResult {
  success: boolean
  detected: AVInfoItem[]
  message: string
}

export interface ProcessItem {
  name: string
  displayName: string
  displayNameEn: string
  pid: string
  category?: string
  tag: 'red' | 'yellow' | 'blue' | 'none' | string
  isAV: boolean
  antivirusName: string
}

export interface ProcessListResult {
  success: boolean
  processes: ProcessItem[]
  raw: string
  message?: string
}

export interface NetstatSection {
  title: string
  output: string
}

export interface NetstatResult {
  success: boolean
  /** 兼容旧调用方：全部分段拼成的文本（Java TextArea 口径）。 */
  output: string
  /** TS2：分段结果，UI 按段渲染。 */
  sections?: NetstatSection[]
  message?: string
}

// ---- 关闭杀软（lsass 注入强杀杀软进程，AVKiller 思路）----

export interface AVKillRunning {
  name: string
  processes: string[]
  pids: number[]
}

export interface AVKillProbeResult {
  success: boolean
  windows: boolean
  tool: string
  toolSize: number
  user: string
  isSystem: boolean
  running: AVKillRunning[]
  defaults: string[]
  dirs: string[]
  message?: string
}

export interface AVKillStartResult {
  success: boolean
  message: string
  pid?: number
  names?: string[]
  running?: AVKillRunning[]
  dir?: string
  exe?: string
  bat?: string
  log?: string
  output?: string
  env?: string
}

export interface AVKillStatusResult {
  success: boolean
  ready: boolean
  pid: number
  alive: boolean
  killed: boolean
  error?: string
  log?: string
  message?: string
}

export interface AVKillStopResult {
  success: boolean
  message: string
  output?: string
  cleaned?: string[]
}

// ---- Windows 域环境信息收集（9 层）----
