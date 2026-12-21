<script setup lang="ts">
// 传输托盘：状态栏芯片（常显合计速率）+ 点开的明细面板。
// 面板默认收起，避免遮住右下角的 toast；要看明细时点芯片。
import { computed } from 'vue'
import { Activity } from '@lucide/vue'

import { formatRate } from '../lib/format'
import { t } from '../lib/i18n'
import { recentTransfers, transferSummary, trayOpen } from '../lib/transfers'

const summary = transferSummary

const finished = computed(() => recentTransfers.value.filter((r) => r.state !== 'active').length)
const visible = computed(() => summary.value.count > 0 || trayOpen.value || finished.value > 0)
const label = computed(() => {
  const { up, down, upRate, downRate } = summary.value
  if (up && down) return `${t('tray.up')}↑${formatRate(upRate)} ${t('tray.down')}↓${formatRate(downRate)}`
  if (up) return `↑ ${formatRate(upRate)}`
  if (down) return `↓ ${formatRate(downRate)}`
  return t('tray.idle')
})
</script>

<template>
  <button
    v-if="visible"
    class="flex items-center gap-1.5 rounded border px-1.5 py-px text-[10.5px] transition-colors"
    :class="
      summary.count
        ? 'border-accent/40 bg-accent/10 text-ink hover:bg-accent/20'
        : 'border-line bg-surface text-ink-3 hover:bg-hover hover:text-ink-2'
    "
    :title="t('tray.toggle')"
    @click="trayOpen = !trayOpen"
  >
    <Activity class="size-2.5" :class="summary.count ? 'anim-pulse-soft text-accent' : undefined" />
    <span v-if="summary.count" class="nums">{{ summary.count }}</span>
    <span class="nums">{{ label }}</span>
  </button>
</template>
