import { api } from '../lib/api'
import { t } from '../lib/i18n'
import { loadConnections, revealCreatedCard } from '../store'
import { useToast } from './useToast'

/**
 * 全局 Ctrl+V 粘贴导入卡片（SH5，对齐 Java `MainController.installPasteShortcut`）：
 *  - 焦点在输入控件 / 对话框内 → 放行浏览器原生粘贴（对齐 Java `isTextInputFocused` 早退）；
 *  - 其余位置：剪贴板像卡片 JSON → `POST /api/shells/import`（按 name upsert）→
 *    Toast「导入完成 · 新增 X，更新 Y」+ 刷新列表；
 *  - 不像卡片 → 提示「剪贴板里未识别到卡片内容」并吞掉事件（对齐 Java `e.consume()`）。
 */

/** 粗判剪贴板文本是否卡片 JSON（三形态：magic 包 / {shells:[]} 包 / 裸数组 / 单对象）。 */
export function looksLikeCards(text: string): boolean {
  const s = text.trim()
  if (!s.startsWith('{') && !s.startsWith('[')) return false
  let data: unknown
  try {
    data = JSON.parse(s)
  } catch {
    return false
  }
  const isCard = (o: unknown): boolean =>
    !!o &&
    typeof o === 'object' &&
    typeof (o as Record<string, unknown>).name === 'string' &&
    typeof (o as Record<string, unknown>).url === 'string'
  if (Array.isArray(data)) return data.length > 0 && data.every(isCard)
  if (data && typeof data === 'object') {
    const o = data as Record<string, unknown>
    if (Array.isArray(o.shells)) return o.shells.every(isCard)
    if (o.magic === 'ASPARTAME-CARD') return true
    return isCard(o)
  }
  return false
}

/** 焦点是否在可编辑控件内（输入框/多行框/富文本）。 */
function inTextInput(): boolean {
  const el = document.activeElement as HTMLElement | null
  if (!el) return false
  if (el.isContentEditable) return true
  return !!el.closest('input, textarea, [contenteditable="true"]')
}

/** 挂上全局 paste 监听（AppShell setup 调用一次）。 */
export function useGlobalPaste(): void {
  const toast = useToast()
  window.addEventListener('paste', (e: ClipboardEvent) => {
    // 输入框 / 对话框：放行原生粘贴（不 preventDefault，也不提示）
    if (inTextInput() || document.querySelector('[role="dialog"]')) return
    const text = e.clipboardData?.getData('text') ?? ''
    e.preventDefault() // 对齐 Java：非输入区一律吞掉事件
    if (!text || !looksLikeCards(text)) {
      toast.err(t('paste.notRecognized'))
      return
    }
    void api
      .importShells(text)
      .then(async (r) => {
        if (!r.success) {
          toast.err(t('paste.failed'), r.message)
          return
        }
        toast.ok(
          t('paste.imported'),
          t('paste.importedBody', { added: r.added ?? 0, updated: r.updated ?? 0 }),
        )
        await loadConnections()
        if ((r.added ?? 0) > 0) revealCreatedCard()
      })
      .catch((err) => toast.err(t('paste.failed'), String(err)))
  })
}
