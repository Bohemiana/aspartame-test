// 类型定义：sync 领域（由原 lib/types.ts 按领域拆分）。

/** 同步密钥配置（GET 默认掩码）。 */
export interface SyncKeyInfo {
  enabled: boolean
  keyId: string
  key: string
  webUrl: string
  /** 本机作为平台对外可访问的地址（仅服务端有值）；复制配置时用它。 */
  platformUrl?: string
  /** server = Linux 服务端（平台）；desktop = Win/Mac 客户端。 */
  role?: 'server' | 'desktop'
}

/** 同步动作（ping/push/pull 与导入共用）的响应。 */
export interface SyncActionResult {
  success: boolean
  message: string
  count?: number
  added?: number
  updated?: number
  failed?: number
  errors?: string[]
}
