/** 人类可读的文件大小 */
export function formatBytes(bytes: number, digits = 1): string {
  if (bytes <= 0) return '—'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1)
  const v = bytes / 1024 ** i
  return `${v.toFixed(i === 0 ? 0 : digits)} ${units[i]}`
}

/** 千分位 */
export function formatNumber(n: number): string {
  return n.toLocaleString('zh-CN')
}

/** 传输速率（字节/秒）→ "1.2 MB/s"；无速率时给个明确的占位符而不是 0。 */
export function formatRate(bytesPerSec: number): string {
  if (bytesPerSec <= 0) return '—'
  return `${formatBytes(bytesPerSec)}/s`
}

/**
 * 秒 → 1:23 / 1:02:03（剩余时间用，数字形式与语言无关）。
 * 返回空串表示无法估算（总长未知或还没跑出速率）。
 */
export function formatClock(sec: number): string {
  if (!Number.isFinite(sec) || sec <= 0) return ''
  const h = Math.floor(sec / 3600)
  const m = Math.floor((sec % 3600) / 60)
  const s = Math.floor(sec % 60)
  const pad = (v: number): string => String(v).padStart(2, '0')
  return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${m}:${pad(s)}`
}

/** 已传/总量："12.3 MB / 40 MB"；总量未知时只写已传。 */
export function formatTransferBytes(done: number, total: number): string {
  const a = formatBytes(done)
  return total > 0 ? `${a} / ${formatBytes(total)}` : a
}

/** 相对时间（用于"最后活动"展示） */
export function relTime(iso: string): string {
  const t = new Date(iso).getTime()
  if (Number.isNaN(t)) return iso
  const diff = Date.now() - t
  if (diff < 60_000) return '刚刚'
  if (diff < 3_600_000) return `${Math.floor(diff / 60_000)} 分钟前`
  if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)} 小时前`
  return `${Math.floor(diff / 86_400_000)} 天前`
}

export function clamp(v: number, lo = 0, hi = 1): number {
  return Math.min(hi, Math.max(lo, v))
}

/** 秒 → 1天 2小时 3分 */
export function formatDuration(sec: number): string {
  const d = Math.floor(sec / 86400)
  const h = Math.floor((sec % 86400) / 3600)
  const m = Math.floor((sec % 3600) / 60)
  const parts: string[] = []
  if (d) parts.push(`${d} 天`)
  if (h) parts.push(`${h} 小时`)
  if (m && !d) parts.push(`${m} 分`)
  return parts.join(' ') || '刚刚启动'
}
