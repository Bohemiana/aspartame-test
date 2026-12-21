<script setup lang="ts">
/**
 * 「已保存文件」浮层：风格对齐传输明细面板。
 * 保存/下载完成后自动展开，文件名可直接点击用系统默认程序打开。
 */
import { Eraser, FileCheck2, FolderOpen, X } from '@lucide/vue'
import { AnimatePresence, motion } from 'motion-v'
import { computed } from 'vue'

import { t } from '../lib/i18n'
import { clearSaved, dismissSaved, revealSavedFile, savedFiles, savedPanelOpen } from '../lib/savedFiles'
import { trayOpen } from '../lib/transfers'

const visible = computed(() => savedPanelOpen.value && !trayOpen.value && savedFiles.value.length > 0)

function fmtSize(n?: number): string {
  if (!n || n <= 0) return ''
  const units = ['B', 'KB', 'MB', 'GB']
  let v = n
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v >= 10 || i === 0 ? Math.round(v) : v.toFixed(1)} ${units[i]}`
}

function timeLabel(at: number): string {
  const d = new Date(at)
  const p = (n: number) => String(n).padStart(2, '0')
  return `${p(d.getHours())}:${p(d.getMinutes())}`
}
</script>

<template>
  <Teleport to="body">
    <AnimatePresence :initial="false">
      <motion.div
        v-if="visible"
        :initial="{ opacity: 0, y: 12, scale: 0.98 }"
        :animate="{ opacity: 1, y: 0, scale: 1 }"
        :exit="{ opacity: 0, y: 10, scale: 0.98 }"
        :transition="{ duration: 0.2, ease: [0.32, 0.72, 0, 1] }"
        class="fixed right-5 bottom-9 z-[115] flex max-h-[46vh] w-[392px] flex-col overflow-hidden rounded-lg border border-line bg-elevated shadow-pop"
      >
        <div class="flex items-center gap-2 border-b border-line px-2.5 py-1.5 text-[11.5px]">
          <FileCheck2 class="size-3.5 text-ok" />
          <span class="font-medium">{{ t('saved.title') }}</span>
          <span class="nums text-[10.5px] text-ink-3">{{ savedFiles.length }}</span>
          <span class="flex-1" />
          <button
            class="flex items-center gap-1 rounded px-1.5 py-0.5 text-[10.5px] text-ink-3 transition-colors hover:bg-hover hover:text-ink"
            @click="clearSaved()"
          >
            <Eraser class="size-3" />{{ t('saved.clear') }}
          </button>
          <button
            class="grid size-5 place-items-center rounded text-ink-3 transition-colors hover:bg-hover hover:text-ink"
            :title="t('common.close')"
            @click="savedPanelOpen = false"
          >
            <X class="size-3" />
          </button>
        </div>

        <div class="min-h-0 flex-1 divide-y divide-line overflow-y-auto">
          <div
            v-for="f in savedFiles"
            :key="f.id"
            class="flex items-center gap-2 px-3 py-1.5"
            :title="f.path"
          >
            <FileCheck2 class="size-3.5 shrink-0 text-ok" />
            <span class="min-w-0 flex-1 truncate text-[12px] text-ink">{{ f.name }}</span>
            <span v-if="f.size" class="nums shrink-0 text-[10.5px] text-ink-3">{{ fmtSize(f.size) }}</span>
            <span class="nums shrink-0 text-[10.5px] text-ink-3">{{ timeLabel(f.at) }}</span>
            <div class="flex shrink-0 items-center gap-0.5">
              <button
                class="grid size-5 place-items-center rounded text-ink-3 transition-colors hover:bg-hover hover:text-ink"
                :title="t('saved.reveal')"
                @click="revealSavedFile(f)"
              >
                <FolderOpen class="size-3" />
              </button>
              <button
                class="grid size-5 place-items-center rounded text-ink-3 transition-colors hover:bg-hover hover:text-ink"
                :title="t('saved.remove')"
                @click="dismissSaved(f.id)"
              >
                <X class="size-3" />
              </button>
            </div>
          </div>
        </div>
      </motion.div>
    </AnimatePresence>
  </Teleport>
</template>
