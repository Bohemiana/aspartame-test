<script setup lang="ts">
import {
  Archive,
  ClipboardPaste,
  Copy,
  Download,
  Eye,
  File,
  Folder,
  Info,
  Pencil,
  RefreshCw,
  Scissors,
  Trash2,
} from '@lucide/vue'
import {
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuPortal,
  ContextMenuRoot,
  ContextMenuSeparator,
  ContextMenuTrigger,
} from 'reka-ui'

import { formatBytes } from '../../../lib/format'
import { iconFor, iconSrcFor, rowTitle, toneFor } from '../../../lib/fileIcons'
import { t } from '../../../lib/i18n'
import type { FileEntry } from '../../../lib/types'

defineProps<{
  view: FileEntry[]
  rows: Array<{ index: number; start: number; key: string | number | bigint }>
  totalSize: number
  picked: Set<string>
  demo: boolean
  multi: boolean
  hasClipboard: boolean
  entriesCount: number
  filterActive: boolean
  grid: string
}>()

defineEmits<{
  rowClick: [e: MouseEvent, entry: FileEntry]
  rowDblClick: [entry: FileEntry]
  rowContext: [entry: FileEntry]
  open: [entry: FileEntry]
  hex: [entry: FileEntry]
  download: [entry: FileEntry]
  clipCopy: []
  clipCut: []
  paste: []
  rename: []
  copyPath: [name: string]
  zip: [entry: FileEntry]
  zipDl: [entry: FileEntry]
  stat: [entry: FileEntry]
  refresh: []
  delete: []
}>()
</script>

<template>
  <div v-if="view.length === 0" class="grid place-items-center py-16 text-[12px] text-ink-3">
    {{ entriesCount === 0 ? t('files.empty') : t('files.emptyFiltered') }}
  </div>
  <div class="relative w-full" :style="{ height: `${totalSize}px` }">
    <ContextMenuRoot v-for="row in rows" :key="String(row.key)">
      <ContextMenuTrigger as-child>
        <div
          :class="grid"
          class="absolute top-0 left-0 w-full cursor-default pr-4 pl-3.5 text-[12px] transition-colors hover:bg-hover"
          :style="{ height: '30px', transform: `translateY(${row.start}px)` }"
          data-file-row
          :data-picked="picked.has(view[row.index]?.name ?? '') ? '' : undefined"
          @click="view[row.index] && $emit('rowClick', $event, view[row.index]!)"
          @dblclick="view[row.index] && $emit('rowDblClick', view[row.index]!)"
          @contextmenu="view[row.index] && $emit('rowContext', view[row.index]!)"
        >
          <span class="flex min-w-0 items-center gap-2">
            <img
              v-if="iconSrcFor(view[row.index]!)"
              :src="iconSrcFor(view[row.index]!)"
              class="size-3.5 shrink-0"
              alt=""
              draggable="false"
            />
            <component
              v-else
              :is="iconFor(view[row.index]!)"
              class="size-3.5 shrink-0"
              :class="toneFor(view[row.index]!)"
            />
            <span class="truncate" :title="rowTitle(view[row.index])">{{ view[row.index]?.name }}</span>
            <span
              v-if="view[row.index]?.symlink"
              class="shrink-0 rounded border border-line px-1 text-[9.5px] leading-[14px] text-ink-3"
              >link</span
            >
          </span>
          <span class="nums text-right text-ink-3">
            {{ view[row.index]?.dir ? '—' : formatBytes(view[row.index]?.size ?? 0) }}
          </span>
          <span class="truncate font-mono text-[11px] text-ink-3">{{ view[row.index]?.perms || '—' }}</span>
          <span class="truncate text-ink-3">{{ view[row.index]?.owner || '—' }}</span>
          <span class="nums text-ink-3">{{ view[row.index]?.mtime }}</span>
        </div>
      </ContextMenuTrigger>

      <ContextMenuPortal>
        <ContextMenuContent class="menu-panel pop-in" :side-offset="2" align="start">
          <ContextMenuItem class="menu-item" :disabled="multi" @select="view[row.index] && $emit('open', view[row.index]!)">
            <Folder v-if="view[row.index]?.dir" class="size-3.5" />
            <File v-else class="size-3.5" />
            {{ view[row.index]?.dir ? t('files.enter') : t('files.edit') }}
          </ContextMenuItem>
          <ContextMenuItem
            v-if="!view[row.index]?.dir"
            class="menu-item"
            :disabled="multi"
            @select="view[row.index] && $emit('hex', view[row.index]!)"
          >
            <Eye class="size-3.5" /> {{ t('files.hexCtx') }}
          </ContextMenuItem>
          <ContextMenuItem
            class="menu-item"
            :disabled="view[row.index]?.dir || demo || multi"
            @select="view[row.index] && $emit('download', view[row.index]!)"
          >
            <Download class="size-3.5" /> {{ t('files.download') }}
          </ContextMenuItem>
          <ContextMenuItem class="menu-item" :disabled="demo || picked.size === 0" @select="$emit('clipCopy')">
            <Copy class="size-3.5" /> {{ t('files.clipCopy') }}
          </ContextMenuItem>
          <ContextMenuItem class="menu-item" :disabled="demo || picked.size === 0" @select="$emit('clipCut')">
            <Scissors class="size-3.5" /> {{ t('files.clipCut') }}
          </ContextMenuItem>
          <ContextMenuItem class="menu-item" :disabled="demo || !hasClipboard" @select="$emit('paste')">
            <ClipboardPaste class="size-3.5" /> {{ t('files.clipPaste') }}
          </ContextMenuItem>
          <ContextMenuSeparator class="menu-sep" />
          <ContextMenuItem class="menu-item" :disabled="demo || multi" @select="$emit('rename')">
            <Pencil class="size-3.5" /> {{ t('files.renameCtx') }}
          </ContextMenuItem>
          <ContextMenuItem
            class="menu-item"
            @select="$emit('copyPath', view[row.index]?.name ?? '')"
          >
            <Copy class="size-3.5" /> {{ t('files.copyPath') }}
          </ContextMenuItem>
          <ContextMenuItem
            class="menu-item"
            :disabled="demo || multi"
            @select="view[row.index] && $emit('zip', view[row.index]!)"
          >
            <Archive class="size-3.5" /> {{ t('files.zip') }}
          </ContextMenuItem>
          <ContextMenuItem
            class="menu-item"
            :disabled="demo || multi"
            @select="view[row.index] && $emit('zipDl', view[row.index]!)"
          >
            <Download class="size-3.5" /> {{ t('files.zipDl') }}
          </ContextMenuItem>
          <ContextMenuItem
            class="menu-item"
            :disabled="demo || multi"
            @select="view[row.index] && $emit('stat', view[row.index]!)"
          >
            <Info class="size-3.5" /> {{ t('files.statCtx') }}
          </ContextMenuItem>
          <!-- FM8：行右键补「刷新」（对齐 Java FilePanelComponents 的行菜单项） -->
          <ContextMenuItem class="menu-item" @select="$emit('refresh')">
            <RefreshCw class="size-3.5" /> {{ t('files.refresh') }}
          </ContextMenuItem>
          <ContextMenuSeparator class="menu-sep" />
          <ContextMenuItem class="menu-item danger" :disabled="demo" @select="$emit('delete')">
            <Trash2 class="size-3.5" /> {{ t('files.delete') }}
          </ContextMenuItem>
        </ContextMenuContent>
      </ContextMenuPortal>
    </ContextMenuRoot>
  </div>
</template>
