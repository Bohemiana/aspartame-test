/**
 * 卡片的本地元数据：收藏 + 打开次数（localStorage `asp.card-meta.v1`）。
 *
 * 用于侧栏默认分组：
 *  - 收藏（手动星标，优先于其它分组）；
 *  - 常用（打开次数 ≥ CARD_FREQUENT_OPENS）；
 *  - 最近（5 天内用过）；
 *  - 近半月（5 ~ 15 天内用过）；
 *  - 历史（超过 15 天未使用）。
 * 收藏优先；常用/时间分组只作用于「未分组」卡片，用户手动分组不会被自动覆盖。
 */
import { ref } from 'vue'

const KEY = 'asp.card-meta.v1'

/** 「最近」窗口：5 天以内。 */
export const CARD_RECENT_MS = 5 * 24 * 3600 * 1000
/** 「近半月」窗口：15 天以内；更久归入「历史」。 */
export const CARD_MID_MS = 15 * 24 * 3600 * 1000
/** 打开次数达到该值视为「常用」。 */
export const CARD_FREQUENT_OPENS = 3

interface CardMetaState {
  fav: string[]
  uses: Record<string, number>
}

function read(): CardMetaState {
  try {
    const raw = localStorage.getItem(KEY)
    const p = raw ? (JSON.parse(raw) as Partial<CardMetaState>) : null
    const fav = Array.isArray(p?.fav) ? p.fav.filter((x): x is string => typeof x === 'string') : []
    const uses: Record<string, number> = {}
    if (p?.uses && typeof p.uses === 'object') {
      for (const [k, v] of Object.entries(p.uses)) {
        if (typeof v === 'number' && Number.isFinite(v) && v > 0) uses[k] = v
      }
    }
    return { fav, uses }
  } catch {
    return { fav: [], uses: {} }
  }
}

const initial = read()

export const favoriteNames = ref<string[]>(initial.fav)
export const cardUses = ref<Record<string, number>>(initial.uses)

let saveTimer = 0
function persist(): void {
  window.clearTimeout(saveTimer)
  saveTimer = window.setTimeout(() => {
    try {
      localStorage.setItem(
        KEY,
        JSON.stringify({ fav: favoriteNames.value, uses: cardUses.value }),
      )
    } catch {
      /* localStorage 不可用（隐私模式）时忽略 */
    }
  }, 200)
}

export function isFavorite(name: string): boolean {
  return favoriteNames.value.includes(name)
}

/** 切换收藏；返回切换后是否为收藏态。 */
export function toggleFavorite(name: string): boolean {
  const has = isFavorite(name)
  favoriteNames.value = has
    ? favoriteNames.value.filter((n) => n !== name)
    : [...favoriteNames.value, name]
  persist()
  return !has
}

export function isFrequent(name: string): boolean {
  return (cardUses.value[name] ?? 0) >= CARD_FREQUENT_OPENS
}

/** 成功进入一次会话时调用：累计打开次数（驱动「常用」分组）。 */
export function noteCardOpened(name: string): void {
  cardUses.value = { ...cardUses.value, [name]: (cardUses.value[name] ?? 0) + 1 }
  persist()
}
