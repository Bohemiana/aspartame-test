// 类型定义：privesc 领域（由原 lib/types.ts 按领域拆分）。

export interface PrivescProbeResult {
  success: boolean
  os: string
  arch: string
  windows: boolean
  asset: string
  liteAsset?: string
  remoteDir: string
  /** 本机 PEASS 目录（用户可把提前下载的脚本放这里）。 */
  assetDir?: string
  /** 当前目标对应的本机脚本绝对路径。 */
  assetPath?: string
  local?: boolean
  localSize?: number
  /** Windows：轻量脚本（winPEAS.bat）是否存在。 */
  localLite?: boolean
  liteSize?: number
  /** Windows：完整 exe 是否存在。 */
  localExe?: boolean
  exeSize?: number
  message?: string
}

export type PrivescStage =
  | 'queued'
  | 'detecting'
  | 'downloading'
  | 'uploading'
  | 'starting'
  | 'running'
  | 'done'
  | 'failed'

export interface PrivescAssetUploadResult {
  success: boolean
  message?: string
  name?: string
  path?: string
  size?: number
  sizeText?: string
  assetDir?: string
}

export interface PrivescJobResult {
  success: boolean
  jobId: string
  stage: PrivescStage | string
  message?: string
  os?: string
  arch?: string
  windows?: boolean
  asset?: string
  cached?: boolean
  local?: boolean
  version?: string
  warning?: string
  remoteDir?: string
  remotePath?: string
  bytes?: number
  size?: number
  output?: string
  /** 本次 output 在服务端实时缓冲中的起始下标；与服务端缓冲长度一致时可直接追加，否则整体替换。 */
  outputBase?: number
  /** 实时缓冲代次：播种/截断/完成时会自增，变化时前端应整体替换。 */
  outputEpoch?: number
  /** 运行中距上次输出增长的秒数（用于“可能处于静默扫描阶段”提示）。 */
  idleSec?: number
  truncated?: boolean
  exitCode?: string
  /** 运行中实时回显的尾部输出（不是最终完整结果）。 */
  live?: boolean
  elapsedSec?: number
  /** 任务上传使用的传输 id（前端可据此画实时进度条）。 */
  transferId?: string
}

// ---- Windows Potato 家族提权 ----
