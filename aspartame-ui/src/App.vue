<script setup lang="ts">
import { onMounted, ref } from 'vue'

import AppShell from './components/AppShell.vue'
import LoginView from './components/LoginView.vue'
import { initTheme } from './composables/useTheme'
import { api } from './lib/api'
import { initLocale, t } from './lib/i18n'
import { initZoom } from './lib/zoom'
import { authAuthed, authRequired } from './store'

/**
 * 根组件：先问一次登录态（master-plan §8.11）。
 * - 桌面/回环 serve：required=false → 直接进 AppShell（原行为不变）；
 * - serve 绑非回环 / --force-login：未登录 → 全屏登录页；登录成功后进 AppShell（各面板挂载时自行取数）。
 */

const checked = ref(false)

onMounted(async () => {
  void initLocale() // GL1：语言从服务端 settings.language 恢复（localStorage 兜底）
  void initZoom() // GL6：界面缩放从服务端 settings.zoom_scale 恢复（localStorage 兜底）
  void initTheme() // GL10/SH14：主题从服务端 settings.dark_mode 恢复（localStorage 兜底）
  try {
    const s = await api.authStatus()
    authRequired.value = s.required
    authAuthed.value = !s.required || s.authed
  } catch {
    // 服务未起（离线演示）：不拦
    authRequired.value = false
    authAuthed.value = true
  } finally {
    checked.value = true
  }
})
</script>

<template>
  <div v-if="!checked" class="grid h-screen place-items-center bg-app">
    <div class="flex items-center gap-2 text-[12.5px] text-ink-3">
      <span class="size-4 rounded-full border-2 border-current border-t-transparent anim-spin" />
      {{ t('app.connecting') }}
    </div>
  </div>
  <LoginView v-else-if="authRequired && !authAuthed" />
  <AppShell v-else />
</template>
