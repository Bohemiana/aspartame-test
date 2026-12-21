<script setup lang="ts">
import { computed } from 'vue'

import { cn } from '../../lib/cn'

const props = withDefaults(
  defineProps<{ tone?: 'muted' | 'ok' | 'warn' | 'danger' | 'info' | 'accent' }>(),
  { tone: 'muted' },
)

const toneClass = computed(
  () =>
    ({
      muted: 'border-line bg-hover text-ink-2',
      ok: 'border-ok/25 bg-ok/12 text-ok',
      warn: 'border-warn/25 bg-warn/12 text-warn',
      danger: 'border-danger/25 bg-danger/12 text-danger',
      info: 'border-info/25 bg-info/12 text-info',
      accent: 'border-accent/25 bg-accent-soft text-accent',
    })[props.tone],
)
</script>

<template>
  <span
    :class="
      cn(
        'inline-flex h-[18px] items-center gap-1 rounded-full border px-1.5 text-[10.5px] leading-none font-medium',
        toneClass,
      )
    "
  >
    <slot />
  </span>
</template>
