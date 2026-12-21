// 凭据收集 / 敏感文件扫描 / 态势 / 漏洞 / 域枚举 / 截屏 类型。
export interface Credential {
  id: string
  source: string
  protocol: string
  user: string
  secret: string
  secretType: string
  host?: string
  detail?: string
  at?: string
}

export interface CollectCredsResult {
  success: boolean
  windows?: boolean
  found?: number
  added?: number
  warnings?: string[]
  message?: string
}

export interface CredListResult {
  success: boolean
  credentials: Credential[]
  message?: string
}

export interface ScanHit {
  path: string
  rule: string
  line: number
  snippet: string
}

export interface CollectScanResult {
  success: boolean
  windows?: boolean
  candidates?: number
  scanned?: number
  hits?: ScanHit[]
  credsAdded?: number
  warnings?: string[]
  message?: string
}

export interface SitrepSection {
  name: string
  out: string
}

export interface CollectSitrepResult {
  success: boolean
  sections?: SitrepSection[]
  warnings?: string[]
  message?: string
}

export interface VulnFinding {
  id: string
  title: string
  severity: string
  detail: string
  advice: string
}

/** Exchange/ADCS 单请求指纹；只读探测，不包含利用结果。 */
export interface AttackSurfaceExchange {
  url: string
  status: number
  server?: string
  product?: string
  version?: string
  findings?: VulnFinding[]
  evidence?: string[]
}

export interface AttackSurfaceADCS {
  url: string
  status: number
  server?: string
  webEnrollment: boolean
  ntlm: boolean
  detail?: string
  findings?: VulnFinding[]
  evidence?: string[]
}

export interface AttackSurfaceCA {
  name?: string
  host?: string
  url: string
}

export interface AttackSurfaceDiscoveryResult {
  success: boolean
  message?: string
  exchangeUrl?: string
  adcsUrl?: string
  exchangeCandidates?: string[]
  adcsCandidates?: string[]
  cas?: AttackSurfaceCA[]
  warnings?: string[]
}

export interface AttackSurfaceResult {
  success: boolean
  message?: string
  exchange?: AttackSurfaceExchange | null
  adcs?: AttackSurfaceADCS | null
  warnings?: string[]
}

export interface CollectVulnResult {
  success: boolean
  windows?: boolean
  findings?: VulnFinding[]
  warnings?: string[]
  message?: string
}

export interface KRBResult {
  domain?: string
  spnUsers?: string[]
  asrepUsers?: string[]
  note?: string
}

export interface CollectKerberosResult {
  success: boolean
  result?: KRBResult
  warnings?: string[]
  message?: string
}

export interface CollectScreenResult {
  success: boolean
  kind?: 'screenshot' | 'clipboard'
  image?: string
  text?: string
  message?: string
}

/** 「凭据提取」页预上传的 mimikatz 记录（服务端持久化，按卡片）。 */
export interface MimikatzUploadRecord {
  remotePath: string
  dir: string
  size?: number
  /** bundled = 主程序内置；tool = 常用工具导入 */
  source?: string
  arch?: string
  uploadedAt?: string
}

export interface MimikatzUploadStatusResult {
  success: boolean
  upload?: MimikatzUploadRecord | null
  exists?: boolean
  checked?: boolean
  message?: string
}

export interface MimikatzUploadResult extends MimikatzUploadStatusResult {
  source?: string
}

export interface MimikatzUploadDeleteResult {
  success: boolean
  message?: string
  deleted?: boolean
}

export interface CollectClearResult {
  success: boolean
  message?: string
}

export interface ReuseProbeItem {
  host: string
  method: string
  ok: boolean
  output: string
}

export interface ReuseProbeResult {
  success: boolean
  windows?: boolean
  items?: ReuseProbeItem[]
  message?: string
}

export interface LateralExecResult {
  success: boolean
  windows?: boolean
  output?: string
  message?: string
}
