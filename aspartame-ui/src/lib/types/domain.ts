// 类型定义：domain 领域（由原 lib/types.ts 按领域拆分）。

import type {
  AttackSurfaceADCS,
  AttackSurfaceDiscoveryResult,
  AttackSurfaceExchange,
  VulnFinding,
} from './collect'

export interface DomainItem {
  key: string
  title: string
  command: string
  output: string
  success: boolean
  message?: string
}

export interface DomainSection {
  key: string
  title: string
  goal?: string
  items: DomainItem[]
  output: string
  hints?: string[]
  tools?: string[]
  warnings?: string[]
}

export interface DomainResult {
  success: boolean
  windows: boolean
  domain?: string
  sections: DomainSection[]
  message?: string
}

// ---- 域攻击 / 一键利用域漏洞 ----

export interface DomainControllerInfo {
  name: string
  dns?: string
  os?: string
  version?: string
  ip?: string
}

export interface CertificateAuthorityInfo {
  name?: string
  host?: string
}

export interface CertificateTemplateInfo {
  name: string
  nameFlag?: string
  enrollFlag?: string
  raSignature?: string
  schema?: string
  eku?: string
}

export interface DelegPath {
  technique: string
  principal: string
  path: string
}

export interface ZeroLogonResult {
  dc?: string
  status: 'vulnerable' | 'patched' | 'unknown' | 'unavailable'
  code?: number
  detail?: string
}

/** 外部工具交接：只生成命令模板，不在目标端执行。 */
export interface AttackHandoff {
  technique: string
  tool: string
  reference?: string
  commands?: string[]
  preconditions?: string[]
  risk?: string
}

export interface DomainAttackResult {
  success: boolean
  domain?: string
  domainJoined?: boolean
  domainSID?: string
  domainLevel?: number
  domainControllers?: DomainControllerInfo[]
  maq: number
  unconstrained?: string[]
  constrained?: string[]
  protocolTransition?: string[]
  rbcd?: string[]
  enterpriseCAs?: string[]
  cas?: CertificateAuthorityInfo[]
  machineTemplate?: CertificateTemplateInfo | null
  delegPaths?: DelegPath[]
  zeroLogon?: ZeroLogonResult
  discovery?: AttackSurfaceDiscoveryResult
  exchange?: AttackSurfaceExchange
  adcs?: AttackSurfaceADCS
  techniques?: TechniqueResult[]
  handoffs?: AttackHandoff[]
  findings?: VulnFinding[]
  warnings?: string[]
  cacheHits?: string[]
  message?: string
}

export type TechniqueStatus = 'confirmed' | 'possible' | 'unknown' | 'none'

export interface TechniqueResult {
  id: string
  name: string
  status: TechniqueStatus
  summary?: string
  evidence?: string[]
  reference?: string
}

export interface ZeroLogonVerifyResult {
  success: boolean
  zeroLogon?: ZeroLogonResult
  warnings?: string[]
  message?: string
}

// ---- 提权信息收集（PEASS-ng）----
