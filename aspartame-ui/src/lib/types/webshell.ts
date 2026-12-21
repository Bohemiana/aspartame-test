// 类型定义：webshell 领域（由原 lib/types.ts 按领域拆分）。

export interface WebshellCombination {
  lang: string
  langDisplay: string
  encrypt: string
  encryptDisplay: string
  ext: string
}

export interface WebshellOptionsResult {
  success: boolean
  combinations: WebshellCombination[]
}

export interface WebshellGenerateResult {
  success: boolean
  message?: string
  code?: string
  lang?: string
  langDisplay?: string
  encrypt?: string
  encryptDisplay?: string
  ext?: string
  filename?: string
  hmacKeyBase64?: string
  /** MAGIC v2：客户端一次性 DH 需要的素数（hex）与 ASP 链根/副文件路径。 */
  magicPrimeHex?: string
  magicRootHex?: string
  magicRootPath?: string
  /** EVAL 的一行部署命令（Linux echo / Windows echo+certutil）。 */
  deployLinux?: string
  deployWindows?: string
  deployPathLinux?: string
  deployPathWindows?: string
}

export interface WebshellUploadResult {
  success: boolean
  message?: string
  remotePath?: string
  remoteDir?: string
  verified?: boolean
  url?: string
  filename?: string
  size?: number
  hmacKeyBase64?: string
  magicPrimeHex?: string
  magicRootHex?: string
  magicRootPath?: string
  lang?: string
  encrypt?: string
  encryptDisplay?: string
}

export interface WebshellConnectResult {
  success: boolean
  message?: string
  created?: boolean
  os?: string
  lastOnlineTime?: string
}

// ---- Stage 8：Agent 隧道（SOCKS5）----
