import { ref, watch } from 'vue'

import { api } from '../lib/api'

export type ThemeMode = 'dark' | 'light'

/**
 * 主题：
 * - 默认暗色；localStorage 记忆（离线兜底）
 * - 支持 ?theme=light / ?theme=dark 覆盖（方便演示与截图）
 * - GL10/SH14：服务端 settings.dark_mode 优先——启动恢复 + 切换即落库
 */
const params = new URLSearchParams(window.location.search)
const fromQuery = params.get('theme')
const stored = localStorage.getItem('spike.theme')

const theme = ref<ThemeMode>(
  fromQuery === 'light' || fromQuery === 'dark'
    ? fromQuery
    : stored === 'light' || stored === 'dark'
      ? stored
      : 'dark',
)

// 服务端设置已恢复（避免恢复过程中把旧值又写回服务端）
let hydrated = false

watch(
  theme,
  (v) => {
    document.documentElement.classList.toggle('dark', v === 'dark')
    localStorage.setItem('spike.theme', v)
    // SH14：主题切换落库（服务端失败静默，仅本地生效）
    if (hydrated) void api.saveSettings({ dark_mode: v === 'dark' }).catch(() => {})
  },
  { immediate: true },
)

/** 启动恢复：服务端 settings.dark_mode 优先，localStorage 兜底（对齐 Java MainController 读 settings.dark_mode）。 */
export async function initTheme(): Promise<void> {
  try {
    const st = await api.settings()
    if (typeof st.dark_mode === 'boolean') {
      theme.value = st.dark_mode ? 'dark' : 'light'
    }
  } catch {
    /* 离线：保留本地缓存 */
  } finally {
    hydrated = true
  }
}

export function useTheme() {
  return {
    theme,
    toggle: () => {
      theme.value = theme.value === 'dark' ? 'light' : 'dark'
    },
  }
}
