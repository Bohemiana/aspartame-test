import { onBeforeUnmount, onMounted } from 'vue'

/**
 * 极简全局快捷键。
 * 组合形如 'mod+k'（mod = Cmd/Ctrl）、'mod+shift+p'、'escape'
 */
export function useHotkey(combo: string, handler: (e: KeyboardEvent) => void): void {
  const parts = combo.toLowerCase().split('+')
  const key = parts[parts.length - 1] ?? ''
  const needMod = parts.includes('mod')
  const needShift = parts.includes('shift')

  const onKey = (e: KeyboardEvent) => {
    const mod = e.metaKey || e.ctrlKey
    if (needMod !== mod) return
    if (needShift && !e.shiftKey) return
    if (!needShift && e.shiftKey && key.length === 1) return
    if (e.key.toLowerCase() !== key) return
    e.preventDefault()
    handler(e)
  }

  onMounted(() => window.addEventListener('keydown', onKey))
  onBeforeUnmount(() => window.removeEventListener('keydown', onKey))
}
