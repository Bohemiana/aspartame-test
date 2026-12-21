import { computed, ref } from 'vue'

import { t } from '../lib/i18n'
import { useToast } from './useToast'

/** 文件面板收藏（localStorage `asp.favs.<卡片名>`）。 */
export function useFileFavorites(cardName: () => string) {
  const toast = useToast()
  const favs = ref<string[]>([])
  const favKey = computed(() => `asp.favs.${cardName() || 'demo'}`)

  function loadFavs(): string[] {
    try {
      const raw = localStorage.getItem(favKey.value)
      const arr = raw ? (JSON.parse(raw) as unknown) : []
      return Array.isArray(arr) ? arr.filter((x): x is string => typeof x === 'string') : []
    } catch {
      return []
    }
  }

  function toggleFav(p: string): void {
    const has = favs.value.includes(p)
    favs.value = has ? favs.value.filter((x) => x !== p) : [...favs.value, p]
    localStorage.setItem(favKey.value, JSON.stringify(favs.value))
    toast.ok(has ? t('files.toast.favRemoved') : t('files.toast.favAdded'), p)
  }

  return { favs, favKey, loadFavs, toggleFav }
}
