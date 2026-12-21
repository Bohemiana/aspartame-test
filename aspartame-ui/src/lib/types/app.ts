// 类型定义：app 领域（由原 lib/types.ts 按领域拆分）。

export interface Process {
  pid: number
  name: string
  user: string
  cpu: string
  mem: string
}

/** GET /api/info：Aspartame 进程与宿主机器的真实信息（不是远端 shell 的系统信息）。 */
export interface AppInfo {
  version: string
  commit: string
  date: string
  go: string
  os: string
  arch: string
  pid: number
  uptimeSec: number
  startedAt: string
  dataDir: string
  dbPath: string
  dbBytes: number
  goroutines: number
  memAllocBytes: number
  memSysBytes: number
  numCpu: number
  hostname: string
  user: string
  ips: string[]
  /** Linux 服务版：启动参数开启的本机终端（只读能力位）。 */
  localTerminal?: boolean
  /** 桌面壳：可驱动原生窗口（前端显示最小化/最大化/关闭按钮）。 */
  desktopWindow?: boolean
}

/** GET /api/update/check 返回（自动更新）。 */
export interface UpdateCheckResult {
  success: boolean
  configured: boolean
  updateUrl?: string
  currentVersion: string
  available: boolean
  latestVersion?: string
  notes?: string
  releasedAt?: string
  assetKey?: string
  assetUrl?: string
  assetSize?: number
  canSelfUpdate: boolean
  reason?: string
  message?: string
  checkedAt?: string
}

export interface Health {
  ok: boolean
  service: string
  version?: string
  uptimeSec: number
  time: string
}

export interface VersionInfo {
  service: string
  version: string
  commit: string
  date: string
  go: string
  os: string
  arch: string
}

/** GET/POST /api/note：右上角全局 Markdown 笔记（单篇，存 app_kv）。 */
export interface NoteResult {
  success: boolean
  markdown?: string
  updatedAt?: string
  message?: string
}
