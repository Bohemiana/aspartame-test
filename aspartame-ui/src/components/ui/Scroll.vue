<script setup lang="ts">
import { ScrollAreaRoot, ScrollAreaScrollbar, ScrollAreaThumb, ScrollAreaViewport } from 'reka-ui'
import { useAttrs } from 'vue'

import { cn } from '../../lib/cn'

defineOptions({ inheritAttrs: false })
const attrs = useAttrs()
</script>

<template>
  <ScrollAreaRoot
    type="hover"
    :scroll-hide-delay="700"
    :class="cn('relative overflow-hidden', attrs.class as string)"
  >
    <ScrollAreaViewport class="size-full rounded-[inherit]">
      <slot />
    </ScrollAreaViewport>
    <ScrollAreaScrollbar
      orientation="vertical"
      class="flex w-2.5 touch-none select-none p-[3px] transition-opacity duration-150"
    >
      <ScrollAreaThumb class="relative flex-1 rounded-full bg-ink-3/35 hover:bg-ink-3/55" />
    </ScrollAreaScrollbar>
    <ScrollAreaScrollbar
      orientation="horizontal"
      class="flex h-2.5 touch-none select-none p-[3px] transition-opacity duration-150"
    >
      <ScrollAreaThumb class="relative flex-1 rounded-full bg-ink-3/35 hover:bg-ink-3/55" />
    </ScrollAreaScrollbar>
  </ScrollAreaRoot>
</template>
