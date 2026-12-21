import { ref } from 'vue'

/** 自绘本地文件选择器（替代 <input type="file">，不触发浏览器原生文件框）。 */
export interface LocalPickOptions {
  title?: string
  /** 允许的扩展名（小写、含点，如 ['.exe', '.so']）；空表示不过滤。 */
  accept?: string[]
  /** 允许多选（文件管理批量上传）。 */
  multiple?: boolean
}

export interface LocalPickRequest extends LocalPickOptions {
  resolve: (paths: string[] | null) => void
}

export const localPickRequest = ref<LocalPickRequest | null>(null)

export function pickLocalFiles(opts: LocalPickOptions = {}): Promise<string[] | null> {
  // 上一个未处理的选择按取消收尾，避免 Promise 悬挂。
  localPickRequest.value?.resolve(null)
  return new Promise((resolve) => {
    localPickRequest.value = { ...opts, resolve }
  })
}

export function pickLocalFile(opts: LocalPickOptions = {}): Promise<string | null> {
  return pickLocalFiles(opts).then((paths) => (paths && paths[0]) || null)
}

export function resolveLocalPick(paths: string[] | null): void {
  const req = localPickRequest.value
  localPickRequest.value = null
  req?.resolve(paths)
}
