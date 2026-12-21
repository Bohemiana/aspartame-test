/**
 * 「已保存文件」浮层的数据源：保存成功不再弹 toast，
 * 而是进入右下角卡片面板（对齐传输明细面板的样式），可直接打开文件/所在目录。
 */
import { computed, ref } from 'vue'

import { useToast } from '../composables/useToast'
import { api } from './api'
import { t } from './i18n'

export interface SavedFile {
  id: number
  name: string
  path: string
  size?: number
  at: number
}

const MAX_ITEMS = 8

const items = ref<SavedFile[]>([])
export const savedFiles = computed(() => items.value)
export const savedPanelOpen = ref(false)
let seq = 1

function baseName(p: string): string {
  return p.split(/[\\/]/).pop() || p
}

/** 记录一次保存/下载结果并展开浮层；同一路径只保留一条（置顶）。 */
export function addSavedFile(file: { path: string; name?: string; size?: number }): void {
  if (!file.path) return
  const existing = items.value.find((x) => x.path === file.path)
  const item: SavedFile = existing ?? {
    id: seq++,
    name: file.name || baseName(file.path),
    path: file.path,
    size: file.size,
    at: Date.now(),
  }
  // 重复保存同一路径时刷新大小与时间。
  item.name = file.name || item.name
  if (file.size !== undefined) item.size = file.size
  item.at = Date.now()
  items.value = [item, ...items.value.filter((x) => x.id !== item.id)].slice(0, MAX_ITEMS)
  savedPanelOpen.value = true
}

export function dismissSaved(id: number): void {
  items.value = items.value.filter((x) => x.id !== id)
  if (!items.value.length) savedPanelOpen.value = false
}

export function clearSaved(): void {
  items.value = []
  savedPanelOpen.value = false
}

const toast = useToast()

/** 打开所在目录并选中文件。 */
export async function revealSavedFile(item: SavedFile): Promise<void> {
  try {
    const r = await api.revealLocalFile(item.path)
    if (!r.success) throw new Error(r.message || t('common.failed'))
  } catch (e) {
    toast.err(t('saved.revealFail'), e instanceof Error ? e.message : String(e))
  }
}
