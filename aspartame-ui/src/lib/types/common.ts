// 类型定义：common 领域（由原 lib/types.ts 按领域拆分）。

/** Java 版风格的 {"success":true,"message":"…"} 响应。 */
export interface SimpleResult {
  success: boolean
  message: string
}

/** 批量删除的逐项结果（POST /api/fs/batch-delete）。 */
export interface BatchDeleteResult {
  success: boolean
  results: { path: string; success: boolean; message: string }[]
}

export type TabKey =
  | 'files'
  | 'terminal'
  | 'database'
  | 'sysinfo'
  | 'intranet'
  | 'sec-av'
  | 'sec-avkill'
  | 'sec-process'
  | 'sec-netstat'
  | 'sec-bypass'
  | 'privesc'
  | 'potato'
  | 'toolbox'
  | 'collect'
  | 'creds'
  | 'revshell'
  | 'domain'
  | 'attack'
  | 'webshell'
  | 'webupload'
  | 'agent'
  | 'proxy'
  | 'toolbox-out'
