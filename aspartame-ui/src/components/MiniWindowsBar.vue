<script setup lang="ts">
import { Maximize2, Minimize2, X } from '@lucide/vue'

import { miniWindows } from '../composables/useMiniWindow'
import { t } from '../lib/i18n'
</script>

<template>
  <div
    v-if="miniWindows.length"
    class="flex h-8 shrink-0 items-center gap-2 border-t border-line bg-app px-2.5"
  >
    <Minimize2 class="size-3.5 shrink-0 text-ink-3" />
    <span class="shrink-0 text-[10.5px] text-ink-3">{{ t('window.minimizedBar') }}</span>
    <div class="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto">
      <div
        v-for="w in miniWindows"
        :key="w.id"
        class="flex h-6 max-w-[260px] min-w-[130px] shrink-0 items-center gap-1.5 rounded-md border border-line bg-surface px-2 text-[11px] text-ink-2"
      >
        <component :is="w.icon" class="size-3 shrink-0 text-accent/80" />
        <button
          type="button"
          class="min-w-0 flex-1 truncate text-left font-medium transition-colors hover:text-ink"
          :title="w.title"
          @click="w.restore()"
        >
          {{ w.title }}
        </button>
        <button
          type="button"
          class="grid size-4 shrink-0 place-items-center rounded text-ink-3 transition-colors hover:bg-hover hover:text-ink"
          :title="t('window.maximise')"
          @click="w.restore()"
        >
          <Maximize2 class="size-3" />
        </button>
        <button
          type="button"
          class="grid size-4 shrink-0 place-items-center rounded text-ink-3 transition-colors hover:bg-danger/15 hover:text-danger"
          :title="t('window.close')"
          @click="w.close()"
        >
          <X class="size-3" />
        </button>
      </div>
    </div>
  </div>
</template>
