import { ref } from 'vue'

export type ToastKind = 'ok' | 'err' | 'info'

export interface ToastItem {
  id: number
  kind: ToastKind
  title: string
  desc?: string
  ttl: number
  /** 业务分组标记（如 connect）：同组提示可整体清除，避免旧提示与新状态并存。 */
  tag?: string
}

const items = ref<ToastItem[]>([])
let seq = 1

export function dismissToast(id: number): void {
  items.value = items.value.filter((t) => t.id !== id)
}

/** 清掉某一业务组的全部提示（例如开始新连接时清掉上一次的“连接失败”）。 */
export function dismissToastsByTag(tag: string): void {
  items.value = items.value.filter((t) => t.tag !== tag)
}

function push(kind: ToastKind, title: string, desc?: string, ttl = 3200, tag?: string): number {
  const id = seq++
  items.value = [...items.value.slice(-3), { id, kind, title, desc, ttl, tag }]
  window.setTimeout(() => dismissToast(id), ttl)
  return id
}

export function useToast() {
  return {
    items,
    // 产品要求：成功/完成类操作不再右下角弹窗，完成状态放在页面内展示。
    // 保留 ok 方法签名，避免各调用点大改；错误与警告（err/info）仍然弹出。
    ok: (_title: string, _desc?: string, _ttl = 3200) => 0,
    // 需要显式成功胶囊的场景（如手动测试连接）用 success。
    success: (title: string, desc?: string, ttl = 3200, tag?: string) => push('ok', title, desc, ttl, tag),
    err: (title: string, desc?: string, ttl = 4600, tag?: string) => push('err', title, desc, ttl, tag),
    info: (title: string, desc?: string, ttl = 3200, tag?: string) => push('info', title, desc, ttl, tag),
  }
}
