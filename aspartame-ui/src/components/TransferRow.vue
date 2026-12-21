<script setup lang="ts">
// 一条传输的进度行：进度 + 实时速率 + 剩余时间 + 取消。
// 数字一律用服务端算好的（引擎才知道本机↔目标的真实字节），这里只做展示。
import { ArrowDown, ArrowUp, FolderOpen, RefreshCw, X } from '@lucide/vue'
import { computed } from 'vue'

import { formatClock, formatRate, formatTransferBytes } from '../lib/format'
import { cancelTransfer, stageText, transferBarWidth, transferBytes, transferPct } from '../lib/transfers'
import type { TransferInfo } from '../lib/types'
import { t } from '../lib/i18n'

const props = withDefaults(defineProps<{ info: TransferInfo; showCard?: boolean }>(), {
  showCard: true,
})
const emit = defineEmits<{ cancel: [id: string]; retry: [id: string]; reveal: [id: string] }>()

const bytes = computed(() => transferBytes(props.info))
const pct = computed(() => transferPct(props.info))
const width = computed(() => transferBarWidth(props.info))
const eta = computed(() => formatClock(props.info.etaSec))
const active = computed(() => props.info.state === 'active')
const failed = computed(() => props.info.state === 'failed')
const waiting = computed(() => active.value && (props.info.idleMs ?? 0) > 4000)
const rateLabel = computed(() => {
  if (props.info.rate > 0) return formatRate(props.info.rate)
  return active.value ? '…' : '—'
})
/** 只有失败的下载能重试：上传缺少原始 File，无法重新发起。 */
const canRetry = computed(() => failed.value && props.info.kind === 'download' && !!props.info.card && !!props.info.path)
const canReveal = computed(() => !active.value && !!props.info.card && !!props.info.path)

const barClass = computed(() => {
  if (failed.value) return 'bg-danger'
  if (props.info.state === 'canceled') return 'bg-ink-3'
  if (props.info.state === 'done') return 'bg-ok'
  return 'bg-accent'
})

async function onCancel(): Promise<void> {
  emit('cancel', props.info.id)
  await cancelTransfer(props.info.id)
}
</script>

<template>
  <div class="flex items-start gap-2 px-2 py-1.5">
    <component
      :is="info.kind === 'download' ? ArrowDown : ArrowUp"
      class="mt-1 size-3.5 shrink-0"
      :class="failed ? 'text-danger' : active ? 'text-accent' : info.state === 'done' ? 'text-ok' : 'text-ink-3'"
    />
    <div class="min-w-0 flex-1">
      <div class="flex items-baseline gap-1.5">
        <span class="truncate text-[11.5px]" :title="info.path || info.name">{{ info.name }}</span>
        <span v-if="showCard && info.card" class="max-w-[30%] truncate text-[10.5px] text-ink-3">
          {{ info.card }}
        </span>
        <span v-if="pct >= 0" class="nums ml-auto shrink-0 text-[10.5px] text-ink-2">{{ pct }}%</span>
      </div>

      <div class="mt-1 h-1.5 overflow-hidden rounded-full bg-line">
        <div
          class="h-full rounded-full transition-[width] duration-300 ease-out"
          :class="[barClass, waiting ? 'anim-pulse-soft' : '']"
          :style="{ width: `${width}%` }"
        />
      </div>

      <div class="mt-1 flex items-center gap-2 text-[10.5px] text-ink-3">
        <span :class="failed ? 'text-danger' : undefined">{{ stageText(info) }}</span>
        <span v-if="waiting" class="text-warn">{{ t('tray.waitingTarget') }}</span>
        <span class="nums">{{ formatTransferBytes(bytes.done, bytes.total) }}</span>
        <span v-if="active" class="nums text-ink-2">{{ rateLabel }}</span>
        <span v-if="active && eta" class="nums">-{{ eta }}</span>
      </div>
      <div v-if="info.error" class="mt-0.5 truncate text-[10.5px] text-danger" :title="info.error">
        {{ info.error }}
      </div>
    </div>

    <div class="mt-0.5 flex shrink-0 items-center gap-0.5">
      <button
        v-if="canRetry"
        class="grid size-5 place-items-center rounded text-ink-3 transition-colors hover:bg-hover hover:text-accent"
        :title="t('tray.retry')"
        @click="emit('retry', info.id)"
      >
        <RefreshCw class="size-3" />
      </button>
      <button
        v-if="canReveal"
        class="grid size-5 place-items-center rounded text-ink-3 transition-colors hover:bg-hover hover:text-ink"
        :title="t('tray.reveal')"
        @click="emit('reveal', info.id)"
      >
        <FolderOpen class="size-3" />
      </button>
      <button
        v-if="active"
        class="grid size-5 place-items-center rounded text-ink-3 transition-colors hover:bg-hover hover:text-ink"
        :title="t('tray.cancel')"
        @click="onCancel"
      >
        <X class="size-3" />
      </button>
    </div>
  </div>
</template>
