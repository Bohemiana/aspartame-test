<script setup lang="ts">
import { t } from '../../../lib/i18n'

defineProps<{
  open: boolean
  x: number
  y: number
  demo: boolean
  canPaste: boolean
  uploading: boolean
}>()

defineEmits<{
  paste: []
  newFile: []
  newFolder: []
  upload: []
  refresh: []
}>()
</script>

<template>
  <!-- 空白区右键菜单（FM3，对齐 Java createFileTableBlankContextMenu） -->
  <div
    v-if="open"
    class="fixed z-50 min-w-[210px] rounded-md border border-line bg-elevated py-1 text-[12px] shadow-pop"
    :style="{ left: `${x}px`, top: `${y}px` }"
    data-ctx-menu
    @click.stop
    @contextmenu.prevent
  >
    <button
      class="block w-full px-3 py-1.5 text-left hover:bg-hover disabled:opacity-40"
      :disabled="demo || !canPaste"
      @click="$emit('paste')"
    >
      {{ t('files.clipPaste') }}
    </button>
    <div class="my-1 h-px bg-line" />
    <button class="block w-full px-3 py-1.5 text-left hover:bg-hover disabled:opacity-40" :disabled="demo" @click="$emit('newFile')">
      {{ t('files.newFile') }}
    </button>
    <button class="block w-full px-3 py-1.5 text-left hover:bg-hover disabled:opacity-40" :disabled="demo" @click="$emit('newFolder')">
      {{ t('files.mkdir') }}
    </button>
    <button
      class="block w-full px-3 py-1.5 text-left hover:bg-hover disabled:opacity-40"
      :disabled="demo || uploading"
      @click="$emit('upload')"
    >
      {{ t('files.ctx.uploadHere') }}
    </button>
    <div class="my-1 h-px bg-line" />
    <button class="block w-full px-3 py-1.5 text-left hover:bg-hover disabled:opacity-40" @click="$emit('refresh')">
      {{ t('files.refresh') }}
    </button>
  </div>
</template>
