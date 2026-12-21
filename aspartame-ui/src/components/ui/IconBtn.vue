<script setup lang="ts">
import { cn } from '../../lib/cn'

withDefaults(
  defineProps<{
    active?: boolean
    disabled?: boolean
    size?: 'sm' | 'md'
  }>(),
  { size: 'md' },
)
</script>

<template>
  <button
    :disabled="disabled"
    :class="
      cn(
        'grid shrink-0 place-items-center rounded-md text-ink-2',
        'transition-[background-color,color,transform] duration-100 ease-out',
        'hover:bg-hover hover:text-ink active:scale-[0.94]',
        'disabled:pointer-events-none disabled:opacity-40',
        active && 'bg-active text-ink',
        size === 'sm' ? 'size-6' : 'size-7.5',
      )
    "
  >
    <slot />
  </button>
</template>
