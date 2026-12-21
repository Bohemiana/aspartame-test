// 类型定义：transfer 领域（由原 lib/types.ts 按领域拆分）。

/**
 * 一次文件传输的实时状态（后端 internal/api/transfers.go 的 transferInfo）。
 * 速率/剩余时间由服务端算：本机 ↔ 目标端那一程浏览器看不见，只有引擎知道真实字节数。
 */
export interface TransferInfo {
  id: string
  kind: 'upload' | 'download'
  card?: string
  path?: string
  name: string
  /** browser 浏览器→本机 / transfer 本机↔目标 / merge 目标端合并 / verify 校验大小 / done / failed */
  stage: string
  state: 'active' | 'done' | 'failed' | 'canceled'
  done: number
  total: number
  /** 浏览器→本机 那一程（仅 multipart 上传有） */
  recv?: number
  recvTotal?: number
  /** 当前阶段速率（字节/秒） */
  rate: number
  /** 按当前速率推算的剩余秒数；0 = 无法推算 */
  etaSec: number
  /** 距上一次进度上报的毫秒数（仅 active 时）：大于 4s 左右显示“等待目标响应” */
  idleMs?: number
  error?: string
  createdMs: number
  updatedMs: number
}

export interface TransfersResult {
  success: boolean
  transfers: TransferInfo[]
}
