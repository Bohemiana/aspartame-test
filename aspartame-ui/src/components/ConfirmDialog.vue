<script setup lang="ts">
import { AlertTriangle, X } from '@lucide/vue'
import {
  DialogContent,
  DialogOverlay,
  DialogPortal,
  DialogRoot,
  DialogTitle,
  VisuallyHidden,
} from 'reka-ui'

import { confirmRequest, resolveConfirm } from '../composables/useConfirm'
import { t } from '../lib/i18n'
import Btn from './ui/Btn.vue'
import IconBtn from './ui/IconBtn.vue'

// 必须走 reka-ui 的弹层栈：设置/卡片等模态对话框打开时，body 的 pointer-events
// 会被锁为 none（只有注册过的 DismissableLayer 才恢复），裸 Teleport 的按钮会全部点不动。
function onOpenChange(open: boolean): void {
  if (!open) resolveConfirm(false)
}
</script>

<template>
  <DialogRoot :open="!!confirmRequest" @update:open="onOpenChange">
    <DialogPortal>
      <DialogOverlay class="dialog-overlay" style="z-index: 200" />
      <DialogContent
        v-if="confirmRequest"
        class="dialog-content top-1/2 left-1/2 w-[380px] max-w-[calc(100vw-32px)] -translate-x-1/2 -translate-y-1/2 outline-none"
        style="z-index: 201"
        role="alertdialog"
      >
        <VisuallyHidden>
          <DialogTitle>{{ confirmRequest.title }}</DialogTitle>
        </VisuallyHidden>
        <div class="max-h-[calc(100dvh-2rem)] overflow-y-auto p-4">
          <div class="flex items-start gap-2.5">
            <AlertTriangle v-if="confirmRequest.danger" class="mt-0.5 size-4 shrink-0 text-danger" />
            <div class="min-w-0 flex-1">
              <div class="text-[13px] font-medium text-ink">{{ confirmRequest.title }}</div>
              <div class="mt-1.5 text-[12px] whitespace-pre-wrap [overflow-wrap:anywhere] text-ink-2">{{ confirmRequest.message }}</div>
            </div>
            <IconBtn size="sm" :title="t('common.close')" @click="resolveConfirm(false)"><X class="size-3.5" /></IconBtn>
          </div>
          <div class="mt-4 flex justify-end gap-2">
            <Btn variant="ghost" size="sm" @click="resolveConfirm(false)">{{ confirmRequest.cancelText }}</Btn>
            <Btn
              :variant="confirmRequest.danger ? 'danger' : 'primary'"
              size="sm"
              @click="resolveConfirm(true)"
            >
              {{ confirmRequest.okText }}
            </Btn>
          </div>
        </div>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>
