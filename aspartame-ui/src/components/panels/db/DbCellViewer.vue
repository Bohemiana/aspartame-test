<script setup lang="ts">
import { Copy, X } from '@lucide/vue'
import { DialogContent, DialogOverlay, DialogPortal, DialogRoot, DialogTitle, VisuallyHidden } from 'reka-ui'

import { t } from '../../../lib/i18n'
import Btn from '../../ui/Btn.vue'
import IconBtn from '../../ui/IconBtn.vue'

defineProps<{ title: string; value: string }>()

const emit = defineEmits<{ close: []; copy: [] }>()
</script>

<template>
  <!-- 单元格查看器（DB2：对齐 Java showCellDetail 的只读弹窗） -->
  <DialogRoot :open="true" @update:open="(v) => !v && emit('close')">
    <DialogPortal>
      <DialogOverlay class="dialog-overlay" />
      <DialogContent
        class="dialog-content top-1/2 left-1/2 flex max-h-[min(560px,calc(100vh-48px))] w-[560px] max-w-[calc(100vw-48px)] -translate-x-1/2 -translate-y-1/2 flex-col outline-none"
      >
        <div class="pop-in flex min-h-0 flex-col">
          <div class="flex items-center gap-2 border-b border-line px-5 pt-4 pb-3">
            <VisuallyHidden><DialogTitle>{{ title }}</DialogTitle></VisuallyHidden>
            <h2 class="min-w-0 flex-1 truncate font-mono text-[13px] font-medium">{{ title }}</h2>
            <IconBtn size="sm" :title="t('common.close')" @click="emit('close')"><X class="size-4" /></IconBtn>
          </div>
          <div class="min-h-0 flex-1 overflow-y-auto px-5 py-4">
            <textarea
              readonly
              :value="value"
              rows="8"
              spellcheck="false"
              class="w-full resize-y rounded-md border border-line bg-app p-3 font-mono text-[12px] leading-[1.6] text-ink outline-none"
            />
          </div>
          <div class="flex items-center gap-2 border-t border-line px-5 py-3">
            <Btn variant="outline" size="sm" @click="emit('copy')"><Copy class="size-3" />{{ t('common.copy') }}</Btn>
            <span class="flex-1" />
            <Btn variant="primary" size="sm" @click="emit('close')">{{ t('common.close') }}</Btn>
          </div>
        </div>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>
