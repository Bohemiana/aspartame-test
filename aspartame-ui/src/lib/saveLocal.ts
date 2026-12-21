/**
 * 导出落盘：生成的文本 / 目标文件一律交给本机服务保存，
 * 不再用 <a download> / 浏览器下载面板。结果进入「已保存文件」浮层。
 */
import { useToast } from '../composables/useToast'
import { api } from './api'
import { t } from './i18n'
import { addSavedFile } from './savedFiles'

const toast = useToast()

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

/** 保存一段文本到本机导出目录，成功后进入「已保存文件」浮层。 */
export async function saveTextLocally(name: string, content: string): Promise<void> {
  try {
    const r = await api.saveLocalText(name, content)
    if (!r.success || !r.path) throw new Error(r.message || t('common.failed'))
    addSavedFile({ path: r.path, size: r.size })
  } catch (e) {
    toast.err(t('local.saveFailed'), errText(e))
  }
}

/** 把目标端文件下载到本机导出目录（进度由传输托盘展示，完成后进入已保存浮层）。 */
export async function saveRemoteLocally(card: string, path: string, transferId?: string): Promise<void> {
  try {
    const r = await api.saveRemoteDownload(card, path, transferId)
    if (!r.success || !r.path) throw new Error(r.message || t('common.failed'))
    addSavedFile({ path: r.path, size: r.size })
  } catch (e) {
    toast.err(t('local.saveFailed'), errText(e))
  }
}
