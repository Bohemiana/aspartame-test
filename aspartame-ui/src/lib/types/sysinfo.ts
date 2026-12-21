// 类型定义：sysinfo 领域（由原 lib/types.ts 按领域拆分）。

export interface SysInfoResult {
  success: boolean
  info: string
  infoHtml?: string
  message?: string
}

export interface EgressItem {
  target: string
  kind: string
  reachable: boolean
  method?: string
  ip?: string
  detail?: string
}

export interface ProbeResult {
  success: boolean
  reachable: boolean
  message: string
  /** 逐目标明细（新版出网探测）。 */
  items?: EgressItem[]
  /** 目标机实际可用的探测手段（stream_socket_client / curl / ping ...）。 */
  caps?: string
}

/** POST /api/egress-test：连通性 + DNS 打包在同一次目标端请求里。 */
export interface EgressResult {
  success: boolean
  ping?: ProbeResult
  dns?: ProbeResult
  message?: string
}

export interface ScanHost {
  ip: string
  ttl: number | null
  os: string
  deviceType: string
}

export interface ScanResult {
  success: boolean
  hosts: ScanHost[]
  message: string
}

export interface SegmentInfo {
  network: string
  netmask: string
  cidr: string
  gateway: string
  source: string
  full: string
}

export interface SegmentsResult {
  success: boolean
  segments: SegmentInfo[]
  message: string
}

export interface OpenPortsResult {
  success: boolean
  ip: string
  openPorts: number[]
  message: string
}
