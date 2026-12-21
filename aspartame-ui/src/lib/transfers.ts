/**
 * 传输进度：全局单例状态 + 轮询。
 *
 * 字节数与速率由服务端算（aspartame-core/internal/api/transfers.go）：真正慢的是
 * 本机 ↔ 目标端那一程，浏览器根本看不见；服务端还顺带记录了"浏览器 → 本机"这一程。
 * 这里只负责取数据、缓存成响应式状态，以及在有活跃传输时把轮询加密。
 */
import { computed, ref } from 'vue'

import { api } from './api'
import { t } from './i18n'
import type { TransferInfo } from './types'

/** 托盘面板是否展开（状态栏的芯片切换）。 */
export const trayOpen = ref(false)

/** 与后端 transferIDRe（^[A-Za-z0-9_-]{1,64}$）保持一致。 */
function newTransferId(prefix: 'up' | 'down' | 'save'): string {
  const uuid = globalThis.crypto?.randomUUID?.()
  const rnd = uuid ? uuid.replace(/-/g, '').slice(0, 12) : Math.random().toString(36).slice(2, 14)
  return `${prefix}-${rnd}`
}

const records = ref<TransferInfo[]>([])
const staleSince = ref(0)

let timer = 0
let fastUntil = 0
let inFlight = false
let failStreak = 0

// 300ms 对上传进度没有明显帮助，却会让一次几秒的上传固定多出几十个
// /api/transfers 请求；500ms 足够跟手，活跃传输仍按这个间隔轮询。
const FAST_MS = 500
const IDLE_MS = 10_000
const DOWN_MS = 15_000
const MAX_DOWN_MS = 30_000

const map = computed<Record<string, TransferInfo>>(() => {
  const out: Record<string, TransferInfo> = {}
  for (const r of records.value) out[r.id] = r
  return out
})

/** 取某一次传输的最新状态；服务端 90s 后会回收已结束记录，之后返回 undefined。 */
export function transferById(id?: string | null): TransferInfo | undefined {
  if (!id) return undefined
  return map.value[id]
}

const activeTransfers = computed(() => records.value.filter((r) => r.state === 'active'))

export const recentTransfers = computed(() => records.value)

/** 状态栏汇总：上/下行各自的条数与合计速率。 */
export const transferSummary = computed(() => {
  let up = 0
  let down = 0
  let upRate = 0
  let downRate = 0
  for (const r of activeTransfers.value) {
    if (r.kind === 'download') {
      down++
      downRate += r.rate
    } else {
      up++
      upRate += r.rate
    }
  }
  return { up, down, count: up + down, upRate, downRate }
})

/**
 * 进度外推：服务端按分块推进进度（慢盘时一个分块要十几秒），两次更新之间
 * 按服务端给的平均速率平滑前进（最多外推 5 秒），并保证显示值单调不回退，
 * 进度条和速率不再出现"长时间不动 → 猛跳一段"的抖动。
 */
const shownDone = new Map<string, number>()

function smoothDone(r: TransferInfo, done: number, total: number): number {
  if (r.state !== 'active' || total <= 0) {
    shownDone.delete(r.id)
    return done
  }
  const idle = Math.min(5000, Math.max(0, r.idleMs ?? 0))
  let v = done + (r.rate > 0 ? (r.rate * idle) / 1000 : 0)
  if (v > total) v = total
  const prev = shownDone.get(r.id) ?? 0
  if (v < prev && prev <= total) v = prev
  shownDone.set(r.id, v)
  return Math.floor(v)
}

/** 当前阶段已传/总量（浏览器那一程单独计数，切到目标端就归位到 done/total）。 */
export function transferBytes(r: TransferInfo): { done: number; total: number } {
  if (r.stage === 'browser') {
    const total = r.recvTotal ?? 0
    return { done: smoothDone(r, r.recv ?? 0, total), total }
  }
  return { done: smoothDone(r, r.done, r.total), total: r.total }
}

/** 当前阶段的进度百分比（0-100）；总长未知时返回 -1（界面显示"未知"）。 */
export function transferPct(r: TransferInfo): number {
  if (r.state === 'done') return 100
  const { done, total } = transferBytes(r)
  if (!total) return -1
  return Math.min(100, Math.round((done / total) * 100))
}

/**
 * 进度条该走多满。未知总长时用一条矮而慢的脉冲条（约 12%→38%），
 * 而不是永远 0%——0% 看起来像没开始。
 */
export function transferBarWidth(r: TransferInfo): number {
  const pct = transferPct(r)
  if (pct >= 0) return pct
  if (r.state !== 'active') return 0
  const phase = ((Date.now() / 2400) % 1) * 26
  return 12 + Math.round(phase)
}

/** 发起一次本地动作后调用：短时间内加密轮询，进度条才不会慢半拍。 */
function nudgeTransfers(windowMs = 3_000): void {
  fastUntil = Math.max(fastUntil, Date.now() + windowMs)
  void refresh()
}

/** 登记一次上传/下载并返回 id：调用方把 id 传给 api，同时用它查进度。 */
export function beginTransfer(prefix: 'up' | 'down' | 'save'): string {
  const id = newTransferId(prefix)
  nudgeTransfers()
  return id
}

/** 阶段文案：说清"此刻字节在往哪走"，否则 100% 之后还在转会像卡死。 */
export function stageText(r: TransferInfo): string {
  if (r.state === 'failed') return t('tray.stage.failed')
  if (r.state === 'canceled') return t('tray.stage.canceled')
  if (r.state === 'done') return t('tray.stage.done')
  if (r.stage === 'browser') return t('tray.stage.browser')
  if (r.stage === 'merge') return t('tray.stage.merge')
  if (r.stage === 'verify') return t('tray.stage.verify')
  return r.kind === 'download' ? t('tray.stage.download') : t('tray.stage.upload')
}

export async function cancelTransfer(id: string): Promise<void> {
  try {
    await api.cancelTransfer(id)
  } finally {
    nudgeTransfers(3000)
  }
}

/** 清空已结束（完成/失败/取消）的传输记录：服务端删记录，本地立即消失。 */
export async function clearFinishedTransfers(): Promise<void> {
  try {
    await api.clearTransfers()
  } catch {
    // 旧版服务没有该端点：仅清本地，下一次轮询可能短暂回填，直到记录被 TTL 回收
  }
  records.value = records.value.filter((r) => r.state === 'active')
}

async function refresh(): Promise<void> {
  if (inFlight) return
  inFlight = true
  try {
    const res = await api.transfers()
    records.value = res.transfers ?? []
    staleSince.value = 0
    failStreak = 0
  } catch {
    // 服务不可达/登录失效：保留上一次的数字，别把进度条闪回空白。
    if (!staleSince.value) staleSince.value = Date.now()
    failStreak += 1
  } finally {
    inFlight = false
  }
}

function nextDelay(): number {
  if (Date.now() < fastUntil || activeTransfers.value.length) return FAST_MS
  if (!staleSince.value) return IDLE_MS
  // 失败后指数退避（15s → 30s 封顶），避免服务离线时一直打日志/发包
  return Math.min(MAX_DOWN_MS, DOWN_MS * 2 ** Math.max(0, failStreak - 1))
}

function schedule(): void {
  window.clearTimeout(timer)
  timer = window.setTimeout(async () => {
    // 页面隐藏时暂停轮询（后台标签页不再定时发包）；恢复可见时立即刷新一次
    if (document.visibilityState !== 'hidden') await refresh()
    schedule()
  }, nextDelay())
}

let started = false

/** 全局只启一次（AppShell 挂载时调用）。 */
export function startTransferPolling(): void {
  if (started) return
  started = true
  void refresh()
  schedule()
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') {
      void refresh()
      schedule()
    }
  })
}

