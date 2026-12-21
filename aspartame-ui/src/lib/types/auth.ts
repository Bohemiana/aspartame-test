// 类型定义：auth 领域（由原 lib/types.ts 按领域拆分）。

import type { SimpleResult } from './common'

/** settings 表（GET/POST /api/settings；键与 Java loadSettings 一致；POST 均为可选部分更新）。 */
export interface SettingsData {
  proxy_enabled?: boolean
  proxy_host?: string
  proxy_port?: string
  proxy_username?: string
  proxy_password?: string
  zoom_scale?: number
  dark_mode?: boolean
  ping_targets?: string
  dns_targets?: string
  language?: string
  splash_enabled?: boolean
  splash_image_path?: string
}

/** POST /api/settings/splash-image：启动画面图片导入结果（path 为落盘后的绝对路径）。 */
export interface SplashUploadResult extends SimpleResult {
  path: string
}

// ---- 服务版强制登录（master-plan §8.11）----

/** GET /api/auth/status：登录模式与当前会话状态；桌面/回环模式 required=false。 */
export interface AuthStatus {
  required: boolean
  authed: boolean
  ttlHours: number
  passwordSet: boolean
}

/** POST /api/auth/login 的响应。 */
export interface AuthLoginResult extends SimpleResult {
  ttlHours: number
}

/** POST /api/auth/password 的响应。 */
export interface AuthPasswordResult extends SimpleResult {
  ttlHours: number
}

/** GET /api/audit：Linux 服务版的只读登录 / 平台同步记录。 */
export interface AuditEvent {
  id: number
  time: string
  kind: string
  ip: string
  userAgent?: string
  detail?: string
}

export interface AuditStatus {
  linux: boolean
  loginMode: boolean
  currentIp: string
  serverTime: string
  logins: AuditEvent[]
  syncs: AuditEvent[]
  immutable: boolean
  description: string
}
