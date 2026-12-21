<script setup lang="ts">
import { Bug, Download, Trash2 } from '@lucide/vue'
import { DialogContent, DialogOverlay, DialogPortal, DialogRoot, DialogTitle, VisuallyHidden } from 'reka-ui'
import { computed, ref, watch } from 'vue'

import { useDialogWindow } from '../composables/useMiniWindow'
import { useToast } from '../composables/useToast'
import { api, type MemshellRecord } from '../lib/api'
import { t } from '../lib/i18n'
import { saveTextLocally } from '../lib/saveLocal'
import type { ShellCard } from '../lib/types'
import { cardByName, refreshCreatedCard } from '../store'
import Btn from './ui/Btn.vue'
import WindowControls from './WindowControls.vue'

/**
 * 内存马（Filter 型）注入对话框：右键卡片打开。
 * P1 范围：JSP + ECDH/MAGIC 卡片，Tomcat 8/8.5/9（javax）与 Spring Boot 2 内嵌 Tomcat。
 */
const props = defineProps<{ open: boolean; name: string; type: string }>()
const emit = defineEmits<{ (e: 'update:open', v: boolean): void }>()

const toast = useToast()
const urlPattern = ref('')
const busy = ref(false)
const records = ref<MemshellRecord[]>([])
const result = ref('')
const lastOk = ref<{ filterName: string; urlPattern: string; protocol: string } | null>(null)
const supported = computed(() => props.type.trim().toUpperCase() === 'JSP')

const openModel = computed({
  get: () => props.open,
  set: (v: boolean) => emit('update:open', v),
})
const win = useDialogWindow({
  id: 'memshell-dialog',
  title: () => t('memshell.title'),
  icon: Bug,
  open: openModel,
  close: () => emit('update:open', false),
})
const { maximized, minimize: minimizeWindow, toggleMaximize, isRestoreOpen } = win

async function loadRecords(): Promise<void> {
  try {
    const r = await api.memshellRecords(props.name)
    records.value = r.success ? r.records : []
  } catch {
    records.value = []
  }
}

watch(
  () => props.open,
  (open) => {
    if (!open) return
    // 从底部恢复条还原时保留当前 URL 匹配与结果。
    if (isRestoreOpen()) return
    urlPattern.value = ''
    result.value = ''
    lastOk.value = null
    records.value = []
    if (supported.value) void loadRecords()
  },
)

async function inject(): Promise<void> {
  if (busy.value) return
  busy.value = true
  result.value = ''
  try {
    const r = await api.memshellInject(props.name, urlPattern.value.trim())
    if (r.success) {
      result.value = `OK  ${r.filterName}  ${r.protocol}  ${r.urlPattern}`
      if (r.filterName && r.urlPattern) {
        lastOk.value = { filterName: r.filterName, urlPattern: r.urlPattern, protocol: r.protocol ?? '' }
      }
      toast.ok(t('memshell.injectOk'), `${r.filterName} → ${r.urlPattern}`)
      await loadRecords()
    } else {
      result.value = r.message ?? ''
      toast.err(t('memshell.failed'), r.message ?? '')
    }
  } catch (e) {
    result.value = e instanceof Error ? e.message : String(e)
    toast.err(t('memshell.failed'), result.value)
  } finally {
    busy.value = false
  }
}

function exportRecords(): void {
  if (!records.value.length) return
  void saveTextLocally(
    `memshell-records-${props.name}-${Date.now()}.json`,
    JSON.stringify(records.value, null, 2),
  )
}

async function uninstall(rec: MemshellRecord): Promise<void> {
  if (busy.value) return
  busy.value = true
  try {
    const r = await api.memshellUninstall(props.name, rec.filterName)
    if (r.success) {
      toast.ok(t('memshell.uninstallOk'), rec.filterName)
      await loadRecords()
    } else {
      toast.err(t('memshell.failed'), r.message ?? '')
    }
  } catch (e) {
    toast.err(t('memshell.failed'), e instanceof Error ? e.message : String(e))
  } finally {
    busy.value = false
  }
}

/** 用当前卡片的协议参数，把内存马 URL 建为一张新卡片（双击即可连接）。 */
async function createCard(): Promise<void> {
  const ok = lastOk.value
  if (busy.value || !ok) return
  const base = cardByName(props.name)
  if (!base) {
    toast.err(t('memshell.failed'), props.name)
    return
  }
  if (!ok.urlPattern.startsWith('/')) {
    toast.err(t('memshell.failed'), ok.urlPattern)
    return
  }
  let url = ''
  try {
    const u = new URL(base.url)
    u.pathname = ok.urlPattern
    u.search = ''
    u.hash = ''
    url = u.toString()
  } catch {
    toast.err(t('memshell.failed'), base.url)
    return
  }
  busy.value = true
  try {
    const payload: Partial<ShellCard> = { ...base }
    delete payload.id
    delete payload.alive
    payload.name = `${base.name}-ms-${Date.now().toString(36).slice(-4)}`
    payload.url = url
    payload.remark = `${base.remark || ''} [memshell ${ok.filterName}]`.trim()
    const r = await api.createShell(payload)
    if (r.success) {
      toast.ok(t('memshell.createCardOk', { name: payload.name }), url)
      await refreshCreatedCard(payload.name)
    } else {
      toast.err(t('memshell.failed'), r.message)
    }
  } catch (e) {
    toast.err(t('memshell.failed'), e instanceof Error ? e.message : String(e))
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <DialogRoot :open="open" @update:open="emit('update:open', $event)">
    <DialogPortal>
      <DialogOverlay class="dialog-overlay" />
      <DialogContent
        class="dialog-content top-1/2 left-1/2 flex max-h-[min(720px,calc(100vh-48px))] w-[560px] max-w-[calc(100vw-48px)] -translate-x-1/2 -translate-y-1/2 flex-col outline-none"
        :class="maximized && 'win-maximized'"
      >
        <div class="pop-in min-h-0 flex-1 overflow-y-auto p-5">
          <VisuallyHidden>
            <DialogTitle>{{ t('memshell.title') }}</DialogTitle>
          </VisuallyHidden>
          <div class="mb-2 flex items-center gap-2">
            <Bug class="size-4 text-ink-3" />
            <span class="text-[13px] font-medium">{{ t('memshell.title') }}</span>
            <span class="font-mono text-[11px] text-ink-3">{{ name }} · {{ type }}</span>
            <span class="flex-1" />
            <WindowControls
              :maximized="maximized"
              @minimize="minimizeWindow"
              @maximize="toggleMaximize"
              @close="emit('update:open', false)"
            />
          </div>
          <p class="mb-3 text-[11px] leading-[1.7] text-ink-3">{{ t('memshell.hint') }}</p>

          <div
            v-if="!supported"
            class="rounded-lg border border-danger/40 bg-danger/8 px-3 py-2 text-[11.5px] text-danger"
          >
            {{ t('memshell.unsupported') }}
          </div>

          <template v-else>
            <div class="flex items-center gap-2">
              <input
                v-model="urlPattern"
                :placeholder="t('memshell.urlPlaceholder')"
                class="h-7 min-w-0 flex-1 rounded-md border border-line bg-surface px-2 font-mono text-[11.5px] outline-none placeholder:text-ink-3 focus:border-accent/40"
                @keydown.enter="inject"
              />
              <Btn variant="primary" size="sm" :loading="busy" @click="inject">
                {{ t('memshell.inject') }}
              </Btn>
            </div>
            <pre
              v-if="result"
              class="mt-2 max-h-28 overflow-auto rounded-md border border-line bg-term p-2 font-mono text-[10.5px] leading-[1.6] whitespace-pre-wrap text-term-ink"
            >{{ result }}</pre>
            <div v-if="lastOk" class="mt-2 flex items-center gap-2">
              <Btn variant="soft" size="sm" :loading="busy" @click="createCard">
                {{ t('memshell.createCard') }}
              </Btn>
              <span class="min-w-0 flex-1 truncate font-mono text-[10px] text-ink-3">{{ lastOk.urlPattern }}</span>
            </div>

            <div class="mt-4 mb-1 flex items-center gap-2 text-[11px] font-medium text-ink-2">
              <span>{{ t('memshell.records', { n: records.length }) }}</span>
              <span class="flex-1" />
              <Btn v-if="records.length" variant="ghost" size="sm" @click="exportRecords">
                <Download class="size-3" />{{ t('memshell.exportRecords') }}
              </Btn>
            </div>
            <div
              v-if="records.length === 0"
              class="rounded-md border border-line bg-app px-3 py-2 text-[11px] text-ink-3"
            >
              {{ t('memshell.noRecords') }}
            </div>
            <div v-else class="space-y-1">
              <div
                v-for="r in records"
                :key="r.id"
                class="flex items-center gap-2 rounded-md border border-line bg-app px-2.5 py-1.5"
              >
                <span
                  class="shrink-0 rounded border border-line bg-surface px-1.5 text-[9.5px] leading-[15px] text-ink-3"
                  >{{ r.protocol }}</span
                >
                <span
                  class="min-w-0 flex-1 truncate font-mono text-[10.5px] text-ink"
                  :title="`${r.filterName} → ${r.urlPattern}`"
                >
                  {{ r.filterName }} → {{ r.urlPattern }}
                </span>
                <span class="shrink-0 text-[10px] text-ink-3">{{ r.createdAt }}</span>
                <Btn variant="ghost" size="sm" :loading="busy" @click="uninstall(r)">
                  <Trash2 class="size-3" />{{ t('memshell.uninstall') }}
                </Btn>
              </div>
            </div>
          </template>
        </div>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>
