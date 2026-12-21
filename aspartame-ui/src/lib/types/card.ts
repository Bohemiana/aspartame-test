// 类型定义：card 领域（由原 lib/types.ts 按领域拆分）。

export interface Connection {
  id: number
  name: string
  url: string
  type: string
  /** 加密器 / 协议（ECDH、MAGIC、MAGIC_XOR、XOR…）。 */
  encryptor?: string
  group: string
  status: 'online' | 'offline' | 'checking'
  latencyMs: number
  lastSeen: string
  /** SH4：测活细节（选中后 GET /api/test 刷新；os 来自探测，version 为探测信息串第 4 段）。 */
  os?: string
  serverInfo?: string
  version?: string
  createTime?: string
  /** 备注（对齐 Java ShellItemCard 的 📝 行）。 */
  remark?: string
}

/** 服务端卡片（GET /api/shells；字段对齐 aspartame-web 的 convertToShellList + Go 补充字段）。 */
export interface ShellCard {
  id: number
  name: string
  url: string
  password: string
  type: string
  remark: string
  os: string
  lastOnlineTime: string
  aspartameVersion: string
  charset: string
  encryptor: string
  group: string
  customHeader: string
  createTime: string
  useProxy: boolean
  proxyHost: string
  proxyPort: string
  proxyUsername: string
  proxyPassword: string
  proxyTemplateName: string
  rsaKeyId: string
  hmacKeyBase64: string
  magicPrimeHex: string
  magicRootHex: string
  magicRootPath: string
  webshellDir: string
  /** 用户在文件管理中手动指定的目录；为 true 时自动探测不得覆盖 webshellDir。 */
  webshellDirManual?: boolean
  agentUrl: string
  agentAesKeyBase64: string
  agentIvBase64: string
  agentHmacKeyBase64: string
  agentLang: string
  bypassMethod?: string
  bypassFiles?: string
  bypassTrigger?: string
  alive: boolean
}

/** GET /api/encryptors：各语言协议清单（ECDH/MAGIC 为隧道伪条目）。 */
export interface EncryptorList {
  success: boolean
  languages: Record<string, string[]>
}

/** proxy_templates 表的一行。 */
export interface ProxyTemplate {
  id: number
  name: string
  host: string
  port: string
  username: string
  password: string
  enabled: boolean
}

/** RSA 密钥摘要（列表项）。 */
export interface RSAKeyBrief {
  name: string
  createTime: string
}

/** GET /api/test 的响应。 */
export interface TestResult {
  success: boolean
  message: string
  os?: string
  serverInfo?: string
  lastOnlineTime?: string
  /** SH4：探测信息串第 4 段（对齐 Java ShellItemCard.updateVersion(parts[3])）。 */
  version?: string
}
