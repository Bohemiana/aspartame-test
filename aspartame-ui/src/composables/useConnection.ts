import { dismissToastsByTag, useToast } from './useToast'
import { noteCardOpened } from './useCardMeta'
import { api } from '../lib/api'
import { t } from '../lib/i18n'
import type { Connection, TabKey, TestResult } from '../lib/types'
import { cards, connectingCard, online, openSession } from '../store'

/**
 * 建立连接（测活）的超时：默认 10 秒。刚部署的 ASP.NET 页面首次访问要现场
 * 编译（2 核目标约 2~6 秒），5 秒会误报"上传成功但连接失败"。
 */
export const CONNECT_TIMEOUT_MS = 10_000

/**
 * 连接反馈延迟：300ms 内完成的连接不显示加载遮罩（避免闪烁），
 * 超过这个值就在界面上明确显示“正在连接…”，让用户知道双击已被响应。
 * 300ms 取自常见的人机交互阈值（≈0.3s 内无反馈会被误认为没点中）。
 */
export const CONNECT_FEEDBACK_DELAY_MS = 300

/** 测活结果同时写回真实卡片：上传表等模块用 card.alive 判断目标是否在线。 */
function syncCardAlive(name: string, alive: boolean): void {
  const card = cards.value.find((x) => x.name === name)
  if (card) card.alive = alive
}

/**
 * 探测一张卡片并把结果写回 Connection（状态 / 延迟 / OS / 版本 / 最后在线）。
 * 不弹 Toast，调用方决定怎么提示。
 */
export async function probeConnection(
  c: Connection,
  timeoutMs = CONNECT_TIMEOUT_MS,
): Promise<TestResult> {
  if (!online.value) {
    return { success: false, message: t('sidebar.toast.offlineTestBody') }
  }
  c.status = 'checking'
  const t0 = performance.now()
  try {
    const r = await api.testShell(c.name, timeoutMs)
    c.latencyMs = Math.max(1, Math.round(performance.now() - t0))
    if (r.success) {
      c.status = 'online'
      c.os = r.os || c.os
      c.serverInfo = r.serverInfo || c.serverInfo
      c.version = r.version || c.version
      c.lastSeen = r.lastOnlineTime || t('sidebar.justNow')
      syncCardAlive(c.name, true)
    } else {
      c.status = 'offline'
      syncCardAlive(c.name, false)
    }
    return r
  } catch (e) {
    c.status = 'offline'
    syncCardAlive(c.name, false)
    const timedOut =
      (e instanceof DOMException && e.name === 'AbortError') ||
      (e instanceof Error && e.name === 'AbortError')
    return {
      success: false,
      message: timedOut
        ? t('connect.timeout', { s: Math.round(timeoutMs / 1000) })
        : e instanceof Error
          ? e.message
          : String(e),
    }
  }
}

// 同一张卡片的连接请求合并：双击会先触发 click 再触发 dblclick，
// 不合并会打两次测活、弹两次 Toast。
const connectFlights = new Map<number, Promise<boolean>>()

/**
 * 连接卡片：选中 → 切到目标页 → 5 秒测活。
 * 只有真正连接成功才弹成功提示；失败弹失败提示（5 秒消失）。
 * 切换选中卡片本身不再弹「已切换连接」。
 */
export function useConnect() {
  const toast = useToast()

  function connect(c: Connection, target?: TabKey, timeoutMs?: number): Promise<boolean> {
    const running = connectFlights.get(c.id)
    if (running) return running

    const p = (async () => {
      // 离线演示模式没有真实服务可测，直接打开演示会话。
      if (!online.value) {
        openSession(c.id, target)
        noteCardOpened(c.name)
        return true
      }

      // 先测活，成功后才打开右侧工作区；失败只在右下角弹 Toast，
      // 不创建会话、不切换页面（用户仍停留在卡片列表/当前会话）。
      // 超过 300ms 才显示“正在连接”浮条：快连接不闪烁，慢连接不“点了没反应”。
      // 开始新一次连接时先清掉上一次的“连接失败”，避免旧提示与新状态同时出现。
      dismissToastsByTag('connect')
      const feedback = window.setTimeout(() => {
        connectingCard.value = { id: c.id, name: c.name }
      }, CONNECT_FEEDBACK_DELAY_MS)
      try {
        const r = await probeConnection(c, timeoutMs)
        if (!r.success) {
          // 先撤掉“正在连接”再弹失败提示，两者严格同步。
          window.clearTimeout(feedback)
          if (connectingCard.value?.id === c.id) connectingCard.value = null
          toast.err(t('connect.failed'), r.message || c.name, 5000, 'connect')
          return false
        }

        openSession(c.id, target)
        noteCardOpened(c.name)
        toast.ok(
          t('connect.ok'),
          [c.name, r.os || c.os, r.serverInfo].filter(Boolean).join(' · '),
          5000,
        )
        return true
      } finally {
        window.clearTimeout(feedback)
        if (connectingCard.value?.id === c.id) connectingCard.value = null
      }
    })().finally(() => connectFlights.delete(c.id))

    connectFlights.set(c.id, p)
    return p
  }

  return { connect }
}
