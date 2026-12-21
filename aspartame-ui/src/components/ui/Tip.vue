<script setup lang="ts">
import { TooltipContent, TooltipProvider, TooltipRoot, TooltipTrigger } from 'reka-ui'

withDefaults(
  defineProps<{
    label: string
    side?: 'top' | 'right' | 'bottom' | 'left'
  }>(),
  { side: 'bottom' },
)
</script>

<template>
  <TooltipProvider :delay-duration="340" :skip-delay-duration="120">
    <TooltipRoot>
      <TooltipTrigger as-child>
        <slot />
      </TooltipTrigger>
      <TooltipContent
        :side="side"
        :side-offset="7"
        class="z-50 max-w-[280px] rounded-md border border-line bg-elevated px-2 py-1 text-[11.5px] text-ink shadow-pop select-none"
        style="
          transition:
            opacity 110ms var(--ease-out-soft),
            transform 110ms var(--ease-out-soft);
        "
        :class="'opacity-0 data-[state=delayed-open]:opacity-100 data-[state=instant-open]:opacity-100'"
      >
        {{ label }}
      </TooltipContent>
    </TooltipRoot>
  </TooltipProvider>
</template>
