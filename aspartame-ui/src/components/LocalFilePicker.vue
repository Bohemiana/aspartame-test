<script setup lang="ts">
/**
 * 自绘本地文件选择器：列目录 / 最近入口 / 路径直达，
 * 选中的是本机绝对路径（由服务端读盘），全程不打开浏览器原生文件框。
 */
import { ArrowUp, File, Folder, HardDrive, Home, LoaderCircle, RefreshCw, X } from '@lucide/vue'
import { DialogContent, DialogOverlay, DialogPortal, DialogRoot, DialogTitle } from 'reka-ui'
import { computed, nextTick, ref, watch } from 'vue'

import { localPickRequest, resolveLocalPick } from '../composables/useLocalFilePicker'
import { api } from '../lib/api'
import { t } from '../lib/i18n'
import type { LocalEntry, LocalRoot } from '../lib/types'
import Btn from './ui/Btn.vue'
import IconBtn from './ui/IconBtn.vue'
import Scroll from './ui/Scroll.vue'

const path = ref('')
const parent = ref('')
const entries = ref<LocalEntry[]>([])
const roots = ref<LocalRoot[]>([])
const loading = ref(false)
const error = ref('')
const picked = ref(new Set<string>())
const pathInput = ref('')
const pathEl = ref<HTMLInputElement | null>(null)

const req = computed(() => localPickRequest.value)
const accept = computed(() => (req.value?.accept ?? []).map((e) => e.toLowerCase()))
const multiple = computed(() => !!req.value?.multiple)

/** 扩展名过滤：目录始终显示，文件按 accept 过滤（空 = 不过滤）。 */
const view = computed(() =>
  entries.value.filter((e) => e.dir || accept.value.length === 0 || accept.value.some((ext) => e.name.toLowerCase().endsWith(ext))),
)
const selected = computed(() => view.value.filter((e) => picked.value.has(e.path)))
const acceptHint = computed(() => (accept.value.length ? accept.value.join(' / ') : ''))

function rootLabel(root: LocalRoot): string {
  const key = `picker.root.${root.kind}`
  return t(key) === key ? root.name : t(key)
}

function fmtSize(n?: number): string {
  if (!n || n <= 0) return ''
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let v = n
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v >= 10 || i === 0 ? Math.round(v) : v.toFixed(1)} ${units[i]}`
}

let loadSeq = 0

async function load(dirPath?: string): Promise<void> {
  const seq = ++loadSeq
  loading.value = true
  error.value = ''
  try {
    const r = await api.localList(dirPath)
    if (seq !== loadSeq) return
    if (!r.success || !r.path) {
      error.value = r.message || t('picker.loadFail')
      return
    }
    path.value = r.path
    parent.value = r.parent || ''
    entries.value = r.entries ?? []
    pathInput.value = r.path
    picked.value = new Set()
  } catch (e) {
    if (seq !== loadSeq) return
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (seq === loadSeq) loading.value = false
  }
}

async function loadRoots(): Promise<void> {
  try {
    const r = await api.localRoots()
    if (r.success) roots.value = r.roots
  } catch {
    roots.value = []
  }
}

function enter(entry: LocalEntry): void {
  if (entry.dir) void load(entry.path)
}

function toggle(entry: LocalEntry): void {
  if (entry.dir) return
  const next = new Set(picked.value)
  if (next.has(entry.path)) next.delete(entry.path)
  else {
    if (!multiple.value) next.clear()
    next.add(entry.path)
  }
  picked.value = next
}

function onRowDblClick(entry: LocalEntry): void {
  if (entry.dir) {
    enter(entry)
    return
  }
  toggle(entry)
  if (!multiple.value && selected.value.length) confirm()
}

function goRoot(root: LocalRoot): void {
  void load(root.path)
}

function goUp(): void {
  if (parent.value) void load(parent.value)
}

function goPath(): void {
  const p = pathInput.value.trim()
  if (p) void load(p)
}

function confirm(): void {
  if (!selected.value.length) return
  resolveLocalPick(selected.value.map((e) => e.path))
}

function close(): void {
  resolveLocalPick(null)
}

watch(
  req,
  (r) => {
    if (!r) return
    picked.value = new Set()
    error.value = ''
    entries.value = []
    path.value = ''
    parent.value = ''
    pathInput.value = ''
    void loadRoots()
    void load()
    void nextTick(() => pathEl.value?.focus())
  },
  { immediate: true },
)

function rowClass(e: LocalEntry): string {
  if (e.dir) return 'text-ink hover:bg-hover'
  return picked.value.has(e.path) ? 'bg-accent/12 text-ink' : 'text-ink-2 hover:bg-hover'
}
</script>

<template>
  <DialogRoot :open="!!req" @update:open="(v: boolean) => !v && close()">
    <DialogPortal>
      <DialogOverlay class="dialog-overlay" style="z-index: 220" />
      <DialogContent
        v-if="req"
        class="dialog-content top-1/2 left-1/2 flex h-[min(560px,calc(100dvh-48px))] w-[min(720px,calc(100vw-40px))] -translate-x-1/2 -translate-y-1/2 flex-col outline-none"
        style="z-index: 221"
      >
        <div class="flex shrink-0 items-center gap-2 border-b border-line px-3 py-2">
          <Folder class="size-4 text-accent" />
          <DialogTitle class="text-[12.5px] font-medium text-ink">
            {{ req.title || t('picker.title') }}
          </DialogTitle>
          <span v-if="acceptHint" class="text-[10.5px] text-ink-3">· {{ acceptHint }}</span>
          <span class="flex-1" />
          <Btn variant="ghost" size="sm" :disabled="loading" @click="load(path)">
            <RefreshCw class="size-3" />{{ t('common.refresh') }}
          </Btn>
          <IconBtn size="sm" :title="t('common.close')" @click="close"><X class="size-4" /></IconBtn>
        </div>

        <div class="flex min-h-0 flex-1">
          <div class="flex w-36 shrink-0 flex-col border-r border-line bg-app/60 p-1.5">
            <button
              v-for="r in roots"
              :key="r.kind + r.path"
              type="button"
              class="flex items-center gap-1.5 rounded px-2 py-1.5 text-left text-[11.5px] text-ink-2 transition-colors hover:bg-hover hover:text-ink"
              :class="path === r.path ? 'bg-active text-ink' : ''"
              @click="goRoot(r)"
            >
              <HardDrive v-if="r.kind === 'drive' || r.kind === 'root'" class="size-3 shrink-0" />
              <Home v-else-if="r.kind === 'home'" class="size-3 shrink-0" />
              <Folder v-else class="size-3 shrink-0" />
              <span class="truncate">{{ rootLabel(r) }}</span>
            </button>
          </div>

          <div class="flex min-w-0 flex-1 flex-col">
            <div class="flex shrink-0 items-center gap-1.5 border-b border-line px-2 py-1.5">
              <Btn variant="ghost" size="sm" :disabled="!parent || loading" @click="goUp">
                <ArrowUp class="size-3" />
              </Btn>
              <input
                ref="pathEl"
                v-model="pathInput"
                class="h-6.5 min-w-0 flex-1 rounded border border-line bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-ink-3 focus:border-accent/50"
                :placeholder="t('picker.pathPlaceholder')"
                spellcheck="false"
                @keydown.enter.prevent="goPath"
              />
            </div>

            <Scroll class="min-h-0 flex-1">
              <div v-if="loading" class="flex items-center gap-2 px-3 py-4 text-[11.5px] text-ink-3">
                <LoaderCircle class="size-3.5 anim-spin" />{{ t('common.loading') }}
              </div>
              <div v-else-if="error" class="px-3 py-4 text-[11.5px] text-danger">{{ error }}</div>
              <div v-else-if="view.length === 0" class="px-3 py-4 text-[11.5px] text-ink-3">{{ t('picker.empty') }}</div>
              <template v-else>
                <button
                  v-for="entry in view"
                  :key="entry.path"
                  type="button"
                  class="flex w-full items-center gap-2 px-3 py-1.5 text-left text-[12px] transition-colors"
                  :class="rowClass(entry)"
                  @click="entry.dir ? enter(entry) : toggle(entry)"
                  @dblclick="onRowDblClick(entry)"
                >
                  <Folder v-if="entry.dir" class="size-3.5 shrink-0 text-warn" />
                  <File v-else class="size-3.5 shrink-0 text-ink-3" />
                  <span class="min-w-0 flex-1 truncate font-mono">{{ entry.name }}</span>
                  <span v-if="!entry.dir && entry.size" class="shrink-0 text-[10.5px] text-ink-3">{{ fmtSize(entry.size) }}</span>
                </button>
              </template>
            </Scroll>
          </div>
        </div>

        <div class="flex shrink-0 items-center gap-2 border-t border-line px-3 py-2">
          <span class="min-w-0 flex-1 truncate text-[10.5px] text-ink-3" :title="selected.map((e) => e.name).join(', ')">
            {{ selected.length ? t('picker.selected', { n: selected.length }) : t('picker.hint') }}
          </span>
          <Btn variant="ghost" size="sm" @click="close">{{ t('common.cancel') }}</Btn>
          <Btn variant="primary" size="sm" :disabled="!selected.length" @click="confirm">{{ t('common.confirm') }}</Btn>
        </div>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>
