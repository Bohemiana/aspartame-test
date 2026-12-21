// 类型定义：agent 领域（由原 lib/types.ts 按领域拆分）。

export interface AgentGenerateResult {
  success: boolean
  message?: string
  filename?: string
  agentUrl?: string
  aesKeyBase64?: string
  ivBase64?: string
  hmacKeyBase64?: string
  sha256?: string
  source?: string
  lang?: string
}

export interface AgentUploadResult extends AgentGenerateResult {
  remotePath?: string
}

export interface AgentHandshakeResult {
  success: boolean
  reachable?: boolean
  stateful?: boolean
  fast?: boolean
  maxChannels?: number
  impl?: string
  raw?: string
  detail?: string
  message?: string
}

export interface AgentTunnelStartResult {
  success: boolean
  message?: string
  localPort?: number
  stateful?: boolean
  impl?: string
}

export interface AgentTunnelInfo {
  url: string
  running: boolean
  localPort: number
  stateful: boolean
  impl: string
  activeChannels: number
  totalRequests: number
  totalBytes: number
  uptimeMs: number
  lang: string
}

/** 最近连接 / 上传过的 Agent 代理：保留重连所需的 URL、密钥与启动参数。 */
export interface RecentAgentProxy {
  url: string
  aesKeyBase64: string
  ivBase64: string
  hmacKeyBase64: string
  /** 隔离标签：产生该条目的 WebShell 卡片名；空 = 外面生成的全局条目。 */
  cardName?: string
  sourceName: string
  lang: string
  port: number
  maxChannels: number
  mode: string
  savedAt?: string
}

export interface AgentLogsResult {
  lines: string[]
}

// ---- Stage 9：迁移向导 ----
