// 类型定义：bypass 领域（由原 lib/types.ts 按领域拆分）。

export interface BypassMethod {
  id: string
  label: string
  category: string
  requiresPrimitive?: string
  versionHint?: string
  note?: string
  available?: boolean
  reason?: string
  needsSO?: boolean
  needsExtension?: boolean
}

export interface BypassCreateResult {
  success: boolean
  message: string
  name?: string
  url?: string
  method?: string
  files?: string
  trigger?: string
  newURL?: string
}

export interface BypassBatchItem {
  id: string
  label: string
  needsSO: boolean
  needsExtension?: boolean
  success: boolean
  elapsedMs: number
  output?: string
  error?: string
}

export interface BypassBatchResult {
  success: boolean
  message?: string
  results: BypassBatchItem[]
  passed: number
}

export interface BypassAsset {
  name: string
  path: string
  size: number
}

export interface BypassAssetsResult {
  success: boolean
  assets: BypassAsset[]
}

export interface BypassPrepareResult {
  success: boolean
  message: string
  name?: string
  path?: string
  size?: number
}

export interface BypassMethodsResult {
  success: boolean
  methods: BypassMethod[]
}

export interface BypassProbeResult {
  success: boolean
  message?: string
  raw?: string
  disabledFunctions?: string
  openBasedir?: string
  version?: string
  os?: string
  extensions?: string
  extensionsList?: string[]
  markers?: Record<string, string>
  workingPrimitives?: string[]
  availableMethods?: BypassMethod[]
  methods?: BypassMethod[]
  /** RB14：基线实际执行函数。 */
  execFunction?: string
  directFunctions?: string[]
  /** 终端最近一次自动绕过成功的手法（进程内存缓存）。 */
  autoBypassMethod?: string
}

export interface BypassExecResult {
  success: boolean
  message?: string
  result?: string
  method?: string
  payload?: string
  /** RB13：结果为空（已尝试回退直接执行）。 */
  empty?: boolean
  /** RB13：实际回退使用的手法。 */
  fallback?: string
}

export interface BypassCompleteResult {
  success: boolean
  message?: string
  method?: string
  candidates?: string[]
}

// ---- Stage 8：Webshell 生成器 ----
