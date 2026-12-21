// 类型定义：potato 领域（由原 lib/types.ts 按领域拆分）。

export interface PotatoEnv {
  windows: boolean
  os?: string
  arch?: string
  user?: string
  isSystem: boolean
  impersonate: boolean
  assignPrimary: boolean
  build: number
  productName?: string
  systemRoot?: string
  tempDir?: string
  iis: boolean
  appPool?: string
  appCmd: boolean
  spooler: boolean
  dotNet4: boolean
  dotNetRelease?: number
  alwaysInstallElevated?: boolean
  recommended?: string[]
  messages?: string[]
}

export interface PotatoToolInfo {
  id: string
  name: string
  description: string
  source: string
  license: string
  needsSpooler: boolean
  needsRedirector: boolean
  needsCLSID: boolean
  needsDotNet: boolean
  bundled: boolean
  minBuild: number
  maxBuild: number
  exe: string
  available: boolean
  size?: number
  recommended: boolean
}

export interface PotatoProbeResult {
  success: boolean
  message?: string
  env: PotatoEnv
  tools: PotatoToolInfo[]
  webRoot?: string
}

export type PotatoStage =
  | 'queued'
  | 'detecting'
  | 'uploading'
  | 'running'
  | 'verifying'
  | 'persisting'
  | 'creating'
  | 'done'
  | 'failed'

export interface PotatoJobResult {
  success: boolean
  jobId: string
  stage: PotatoStage | string
  message?: string
  tool?: string
  output?: string
  whoami?: string
  windows?: boolean
  os?: string
  arch?: string
  build?: number
  user?: string
  isSystem?: boolean
  impersonate?: boolean
  assignPrimary?: boolean
  appPool?: string
  originalIdentity?: string
  originalUser?: string
  persisted?: boolean
  newCard?: string
  newURL?: string
  newPath?: string
  newPassword?: string
  warning?: string
  remoteTool?: string
  batPath?: string
  elapsedSec?: number
  /** 任务上传使用的传输 id（前端可据此画实时进度条）。 */
  transferId?: string
}

export interface PotatoUploadResult {
  success: boolean
  message?: string
  tool?: string
  name?: string
  path?: string
  size?: number
  sha256?: string
}

export interface PotatoExecResult {
  success: boolean
  message?: string
  whoami?: string
  output?: string
  toolOutput?: string
  error?: string
}

/** 提权后的持续命令会话（复用终端 cwd / 历史）。 */
export interface PotatoConsoleResult {
  success: boolean
  session?: string
  cwd?: string
  user?: string
  elevated?: boolean
  output?: string
  message?: string
  error?: string
}

export interface PotatoRestoreResult {
  success: boolean
  message?: string
  whoami?: string
  output?: string
}

// ---- 配置类提权（AlwaysInstallElevated / 服务 ACL 滥用）----

export interface PotatoAieResult {
  success: boolean
  message?: string
  whoami?: string
  output?: string
  windows?: boolean
  alwaysInstallElevated?: boolean
}

export interface PotatoServiceCandidate {
  name: string
  state: string
  startMode: string
  account: string
  binPath: string
  canChange: boolean
  canStart: boolean
  canStop: boolean
  blocked: boolean
  blockReason?: string
  recommended: boolean
}

export interface PotatoServiceScanResult {
  success: boolean
  message?: string
  userSid?: string
  services: PotatoServiceCandidate[]
  output?: string
}

export interface PotatoServiceRunResult {
  success: boolean
  message?: string
  whoami?: string
  output?: string
  service?: string
  originalBinPath?: string
  restored?: boolean
}

/** Potato/AIE 提权上下文里直接执行 mimikatz 的结果。 */
export interface PotatoMimikatzResult {
  success: boolean
  message?: string
  whoami?: string
  parsed?: number
  added?: number
  source?: string
  via?: 'current' | 'potato' | 'aie' | string
  /** 是否复用了「凭据提取」页预上传的 mimikatz。 */
  reusedUpload?: boolean
  output?: string
}

// ---- 常用工具包（本机路径 → 目标端一键上传）----
