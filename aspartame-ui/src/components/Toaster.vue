<script setup lang="ts">
import { AnimatePresence, motion } from 'motion-v'
import { CircleAlert, CircleCheck, Info, X } from '@lucide/vue'

import { dismissToast, useToast } from '../composables/useToast'
import { cn } from '../lib/cn'

const { items } = useToast()

const iconOf = { ok: CircleCheck, err: CircleAlert, info: Info } as const
const toneOf = {
  ok: 'text-ok',
  err: 'text-danger',
  info: 'text-info',
} as const
</script>

<template>
  <Teleport to="body">
    <div class="pointer-events-none fixed right-5 bottom-9 z-[100] flex w-[330px] flex-col gap-2">
      <AnimatePresence :initial="false">
        <motion.div
          v-for="t in items"
          :key="t.id"
          :initial="{ opacity: 0, y: 14, scale: 0.97 }"
          :animate="{ opacity: 1, y: 0, scale: 1 }"
          :exit="{ opacity: 0, x: 24, scale: 0.97 }"
          :transition="{ duration: 0.24, ease: [0.32, 0.72, 0, 1] }"
          class="pointer-events-auto relative overflow-hidden rounded-lg border border-line bg-elevated px-3 py-2.5 shadow-pop"
        >
          <div class="flex items-start gap-2.5">
            <component :is="iconOf[t.kind]" :class="cn('mt-px size-4 shrink-0', toneOf[t.kind])" />
            <div class="min-w-0 flex-1">
              <div class="text-[12.5px] leading-tight font-medium">{{ t.title }}</div>
              <div v-if="t.desc" class="mt-0.5 text-[11.5px] leading-snug text-ink-2">
                {{ t.desc }}
              </div>
            </div>
            <button
              class="-mt-0.5 -mr-1 grid size-5 shrink-0 place-items-center rounded text-ink-3 transition-colors hover:bg-hover hover:text-ink"
              @click="dismissToast(t.id)"
            >
              <X class="size-3" />
            </button>
          </div>
          <div
            class="toast-bar absolute bottom-0 left-0 h-[2px] bg-accent/50"
            :style="{ animationDuration: `${t.ttl}ms` }"
          />
        </motion.div>
      </AnimatePresence>
    </div>
  </Teleport>
</template>

<style>
@keyframes toast-bar {
  from {
    width: 100%;
  }
  to {
    width: 0%;
  }
}
.toast-bar {
  animation-name: toast-bar;
  animation-timing-function: linear;
  animation-fill-mode: forwards;
}
</style>
