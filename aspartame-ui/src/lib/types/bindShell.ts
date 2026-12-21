// 类型定义：bindShell 领域（由原 lib/types.ts 按领域拆分）。

/** Bind Shell 框架：计划/会话模型（执行端默认未启用，不会启动监听）。 */
export interface BindShellPlan {
  card: string
  host: string
  port: number
  exe: string
  command: string
  note?: string
}

export interface BindShellWarning {
  code: string
  message: string
}

export interface BindShellPlanned extends BindShellPlan {
  warnings: BindShellWarning[]
  createdAt: string
  enabled: boolean
}

export interface BindShellSession {
  id: string
  card: string
  host: string
  port: number
  exe: string
  command: string
  status: string
  createdAt: string
}

export interface BindShellResult {
  success: boolean
  enabled: boolean
  message?: string
  planned?: BindShellPlanned
  sessions?: BindShellSession[]
  session?: BindShellSession
}
