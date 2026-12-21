<script setup lang="ts">
import { computed } from 'vue'

import { cn } from '../../lib/cn'

const props = withDefaults(
  defineProps<{
    variant?: 'primary' | 'soft' | 'ghost' | 'danger' | 'outline'
    size?: 'sm' | 'md'
    disabled?: boolean
    loading?: boolean
  }>(),
  { variant: 'ghost', size: 'md' },
)

const classes = computed(() =>
  cn(
    'inline-flex items-center justify-center gap-1.5 rounded-md font-medium whitespace-nowrap',
    'transition-[background-color,color,border-color,transform] duration-100 ease-out',
    'active:scale-[0.97] disabled:pointer-events-none disabled:opacity-45',
    props.size === 'sm' ? 'h-6.5 px-2 text-[11.5px]' : 'h-7.5 px-2.5 text-[12.5px]',
    props.variant === 'primary' &&
      'bg-accent text-accent-ink shadow-[0_1px_2px_rgb(0_0_0/0.18)] hover:bg-accent-hover',
    props.variant === 'soft' && 'bg-active text-ink hover:bg-line',
    props.variant === 'ghost' && 'text-ink-2 hover:bg-hover hover:text-ink',
    props.variant === 'outline' && 'border border-line text-ink hover:bg-hover',
    props.variant === 'danger' && 'text-danger hover:bg-danger/12',
  ),
)
</script>

<template>
  <button :class="classes" :disabled="disabled || loading">
    <span v-if="loading" class="size-3.5 shrink-0 rounded-full border-2 border-current border-t-transparent anim-spin" />
    <slot />
  </button>
</template>
