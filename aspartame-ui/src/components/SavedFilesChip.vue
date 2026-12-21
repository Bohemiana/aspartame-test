<script setup lang="ts">
// 状态栏「已保存」芯片：点击展开/收起已保存文件浮层。
import { FileCheck2 } from '@lucide/vue'

import { t } from '../lib/i18n'
import { savedFiles, savedPanelOpen } from '../lib/savedFiles'
import { trayOpen } from '../lib/transfers'

function toggle(): void {
  savedPanelOpen.value = !savedPanelOpen.value
  if (savedPanelOpen.value) trayOpen.value = false
}
</script>

<template>
  <button
    v-if="savedFiles.length"
    class="flex items-center gap-1.5 rounded border px-1.5 py-px text-[10.5px] transition-colors"
    :class="
      savedPanelOpen
        ? 'border-ok/40 bg-ok/10 text-ink hover:bg-ok/20'
        : 'border-line bg-surface text-ink-3 hover:bg-hover hover:text-ink-2'
    "
    :title="t('saved.chipTip')"
    @click="toggle"
  >
    <FileCheck2 class="size-2.5" :class="savedPanelOpen ? 'text-ok' : undefined" />
    <span class="nums">{{ savedFiles.length }}</span>
    <span>{{ t('saved.chip') }}</span>
  </button>
</template>
