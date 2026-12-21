<script setup lang="ts">
import { Activity, ShieldCheck } from '@lucide/vue'
import { onBeforeUnmount, onMounted } from 'vue'

import { api } from '../lib/api'
import { t } from '../lib/i18n'
import { connections, online, onlineCount, selected, serverVersion } from '../store'
import ClockText from './ClockText.vue'
import SavedFilesChip from './SavedFilesChip.vue'
import TransferChip from './TransferChip.vue'

const HEALTH_MS = 15_000
let healthTimer = 0
let fails = 0
// 0 表示还没成功过：首次失败立即判离线；成功过一次后再失败才做防抖。
let lastOkAt = 0

/** 连续两次失败，或距上次成功已超过 30s 才判离线，避免一次抖动就闪断。 */
function markFail(): void {
  fails += 1
  if (fails >= 2 || Date.now() - lastOkAt > 30_000) online.value = false
}

async function pollHealth(): Promise<void> {
  const h = await api.health()
  if (h.ok) {
    fails = 0
    lastOkAt = Date.now()
    online.value = true
    // health 已带 version，省掉一次 /api/version 请求
    if (h.version && !serverVersion.value) serverVersion.value = h.version
  } else {
    markFail()
  }
}

function start(): void {
  if (healthTimer) return
  healthTimer = window.setInterval(() => {
    if (document.visibilityState !== 'hidden') void pollHealth()
  }, HEALTH_MS)
}

function stop(): void {
  window.clearInterval(healthTimer)
  healthTimer = 0
}

function onVisibility(): void {
  if (document.visibilityState === 'visible') {
    void pollHealth()
    start()
  } else {
    stop()
  }
}

onMounted(() => {
  void pollHealth()
  start()
  document.addEventListener('visibilitychange', onVisibility)
})

onBeforeUnmount(() => {
  stop()
  document.removeEventListener('visibilitychange', onVisibility)
})
</script>

<template>
  <footer
    class="flex h-6.5 shrink-0 items-center gap-3 border-t border-line bg-app px-3 text-[11px] text-ink-3"
  >
    <span class="flex items-center gap-1.5">
      <Activity class="size-3" />
      <span class="nums">{{ t('status.conns', { a: onlineCount, b: connections.length }) }}</span>
    </span>
    <span v-if="selected" class="flex items-center gap-1.5">
      <span class="size-1.5 rounded-full bg-accent/70" />
      {{ selected.name }}
      <span class="nums">{{ selected.latencyMs }}ms</span>
    </span>

    <TransferChip />
    <SavedFilesChip />

    <span class="flex-1" />

    <span class="flex items-center gap-1.5 rounded border border-line bg-surface px-1.5 py-px text-[10px]">
      <ShieldCheck class="size-2.5" />
      {{ online ? t('status.localDb') : t('status.noService') }}
    </span>
    <ClockText />
    <span class="text-ink-3">{{ serverVersion ? `v${serverVersion}` : t('status.offline') }}</span>
  </footer>
</template>
