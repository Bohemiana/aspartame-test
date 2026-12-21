import { onMounted, watch } from 'vue'

import { selectedCard, tab } from '../store'
import type { TabKey } from '../lib/types'

/**
 * 面板自动执行（GL7；对齐 Java 面板的 `autoRunCheck()`）：
 * Java 侧——详情窗口打开即跑系统信息；点内网/杀软/进程/网络连接子页时自动执行对应检测。
 * Go 侧——面板经 KeepAlive 常驻，等价的触发点是：面板激活 或 选中卡片/子页变化。
 *
 * 语义：当前面板处于激活状态且「选中卡片 (+可选子页键)」组合变化（含首次挂载）时，
 * 自动跑一次；失败静默——面板自身的加载态/重试按钮不变。
 * `key` 用于同一面板内的子页（如安全页 av/process/netstat，切换子页各自触发）。
 */
export function useAutoRun(myTab: TabKey, run: () => void | Promise<void>, key?: () => string): void {
  let ranFor = ''

  function combo(): string {
    const n = selectedCard.value?.name ?? ''
    if (!n) return ''
    return key ? `${n}|${key()}` : n
  }

  function maybeRun(): void {
    const k = combo()
    if (tab.value !== myTab || !k || k === ranFor) return
    ranFor = k
    void run()
  }

  onMounted(maybeRun)
  watch(combo, maybeRun)
  watch(tab, maybeRun)
}
