<script setup lang="ts">
// 一行式迷你进度条：塞进工具栏 / 表格行 / 抽屉底栏这类高度受限的位置。
// 完整明细（文件名、阶段、取消）在 TransferRow；这里只给百分比 + 速率 + 剩余时间。
import { computed } from 'vue'

import { formatClock, formatRate } from '../../lib/format'
import { t } from '../../lib/i18n'
import { transferBarWidth, transferPct } from '../../lib/transfers'
import type { TransferInfo } from '../../lib/types'

const props = withDefaults(defineProps<{ info: TransferInfo; barClass?: string }>(), {
  barClass: 'w-20',
})

const pctNum = computed(() => transferPct(props.info))
const width = computed(() => transferBarWidth(props.info))
const eta = computed(() => formatClock(props.info.etaSec))
const failed = computed(() => props.info.state === 'failed')
const waiting = computed(() => props.info.state === 'active' && (props.info.idleMs ?? 0) > 4000)
const rateLabel = computed(() => {
  if (props.info.rate > 0) return formatRate(props.info.rate)
  return props.info.state === 'active' ? '…' : '—'
})
const barTone = computed(() =>
  failed.value ? 'bg-danger' : props.info.state === 'done' ? 'bg-ok' : 'bg-accent',
)
</script>

<template>
  <div
    class="flex min-w-0 items-center gap-1.5 text-[10.5px] text-ink-3"
    :title="waiting ? t('tray.waitingTarget') : undefined"
  >
    <div class="h-1 shrink-0 overflow-hidden rounded-full bg-line" :class="barClass">
      <div
        class="h-full rounded-full transition-[width] duration-300 ease-out"
        :class="[barTone, waiting ? 'anim-pulse-soft' : '']"
        :style="{ width: `${width}%` }"
      />
    </div>
    <span v-if="pctNum >= 0" class="nums shrink-0">{{ pctNum }}%</span>
    <span class="nums shrink-0 text-ink-2">{{ rateLabel }}</span>
    <span v-if="eta && info.state === 'active'" class="nums shrink-0">-{{ eta }}</span>
  </div>
</template>
