<script setup lang="ts">
/**
 * 凭据提取：mimikatz 预上传/提取 + 凭据结果库。
 *
 * 上传只落文件不执行；提取时服务端会优先复用上传记录，文件丢失则回退临时上传，
 * 提权能力（Potato/AIE）仍由 /api/potato/mimikatz 内部决定。
 */
import { ClipboardCopy, Download, Key, Lock, Play, RefreshCw, ShieldOff, Trash2, Upload } from '@lucide/vue'
import { computed, onActivated, onDeactivated, ref, watch } from 'vue'

import { confirmAction } from '../../composables/useConfirm'
import { useToast } from '../../composables/useToast'
import { api } from '../../lib/api'
import { formatBytes } from '../../lib/format'
import { t } from '../../lib/i18n'
import { saveTextLocally } from '../../lib/saveLocal'
import { beginTransfer, transferById } from '../../lib/transfers'
import type { Credential, MimikatzUploadRecord, PotatoMimikatzResult } from '../../lib/types'
import { selectedCard, tab } from '../../store'
import Badge from '../ui/Badge.vue'
import Btn from '../ui/Btn.vue'
import MiniBar from '../ui/MiniBar.vue'

const toast = useToast()
const cardName = computed(() => selectedCard.value?.name ?? '')
const activeNow = ref(false)

const creds = ref<Credential[]>([])
const loading = ref(false)
const collecting = ref(false)
const clearing = ref(false)
const warnings = ref<string[]>([])

const upload = ref<MimikatzUploadRecord | null>(null)
const uploadStatusLoaded = ref(false)
const uploadStatusLoading = ref(false)
const uploadChecked = ref(false)
const uploadExists = ref(false)
const uploading = ref(false)
const deleting = ref(false)
const uploadTid = ref('')
const uploadProgress = computed(() => {
  const info = transferById(uploadTid.value)
  return info && info.state === 'active' ? info : null
})

const extracting = ref(false)
const extractTid = ref('')
const extractProgress = computed(() => {
  const info = transferById(extractTid.value)
  return info && info.state === 'active' ? info : null
})
const result = ref<PotatoMimikatzResult | null>(null)

const busy = computed(
  () => collecting.value || clearing.value || uploading.value || deleting.value || extracting.value,
)

const mimiPath = computed(() => upload.value?.remotePath ?? '')
const mimiArch = computed(() => upload.value?.arch || '—')
const mimiSize = computed(() => (upload.value?.size ? formatBytes(upload.value.size) : '—'))
const mimiSource = computed(() => {
  const source = upload.value?.source
  if (source === 'bundled') return t('creds.sourceBundled')
  if (source === 'tool') return t('creds.sourceTool')
  return '—'
})
const mimiStatus = computed<{ tone: 'muted' | 'warn' | 'danger' | 'ok'; text: string }>(() => {
  if (uploading.value) return { tone: 'warn', text: t('creds.uploading') }
  if (uploadStatusLoading.value) return { tone: 'muted', text: t('creds.checking') }
  if (!uploadStatusLoaded.value) return { tone: 'muted', text: t('creds.notChecked') }
  if (!upload.value) return { tone: 'muted', text: t('creds.notUploaded') }
  if (!uploadChecked.value) return { tone: 'muted', text: t('creds.unchecked') }
  if (!uploadExists.value) return { tone: 'danger', text: t('creds.missing') }
  return { tone: 'ok', text: t('creds.uploaded') }
})
const useUploaded = computed(
  () => !!upload.value && (!uploadStatusLoaded.value || !uploadChecked.value || uploadExists.value),
)
const viaLabel = computed(() => {
  const via = result.value?.via
  if (via === 'current') return t('potato.mimi.via.current')
  return via || ''
})

let credsSeq = 0
let statusSeq = 0

function reset(): void {
  credsSeq++
  statusSeq++
  loading.value = false
  uploadStatusLoading.value = false
  creds.value = []
  warnings.value = []
  upload.value = null
  uploadStatusLoaded.value = false
  uploadChecked.value = false
  uploadExists.value = false
  result.value = null
}

async function loadCreds(): Promise<void> {
  const name = cardName.value
  if (!name) return
  const seq = ++credsSeq
  loading.value = true
  try {
    const r = await api.collectCreds(name)
    if (seq !== credsSeq || name !== cardName.value) return
    creds.value = r.credentials ?? []
  } catch (e) {
    if (seq === credsSeq && name === cardName.value) {
      toast.err(t('collect.fail'), e instanceof Error ? e.message : String(e))
    }
  } finally {
    if (seq === credsSeq) loading.value = false
  }
}

async function loadUpload(): Promise<void> {
  const name = cardName.value
  if (!name) {
    upload.value = null
    uploadStatusLoaded.value = false
    uploadChecked.value = false
    uploadExists.value = false
    return
  }
  const seq = ++statusSeq
  uploadStatusLoading.value = true
  try {
    const r = await api.mimikatzUploadStatus(name)
    if (seq !== statusSeq || name !== cardName.value) return
    upload.value = r.upload ?? null
    uploadStatusLoaded.value = true
    uploadChecked.value = !!r.checked
    uploadExists.value = !!r.exists
  } catch {
    if (seq === statusSeq && name === cardName.value) uploadStatusLoaded.value = false
  } finally {
    if (seq === statusSeq) uploadStatusLoading.value = false
  }
}

async function loadAll(): Promise<void> {
  await Promise.all([loadCreds(), loadUpload()])
}

onActivated(() => {
  activeNow.value = true
  void loadAll()
})
onDeactivated(() => {
  activeNow.value = false
})
watch(cardName, () => {
  reset()
  if (activeNow.value) void loadAll()
})

async function runCollect(): Promise<void> {
  const name = cardName.value
  if (!name || collecting.value) return
  collecting.value = true
  warnings.value = []
  try {
    const r = await api.collectRun(name)
    if (name !== cardName.value) return
    warnings.value = r.warnings ?? []
    if (!r.success) {
      toast.err(t('collect.fail'), r.message || '')
      return
    }
    toast.info(t('collect.done'), `+${r.added ?? 0}`)
    await loadCreds()
  } catch (e) {
    if (name === cardName.value) toast.err(t('collect.fail'), e instanceof Error ? e.message : String(e))
  } finally {
    collecting.value = false
  }
}

async function clearCreds(): Promise<void> {
  const name = cardName.value
  if (!name || clearing.value) return
  clearing.value = true
  try {
    await api.collectClear(name)
    if (name !== cardName.value) return
    creds.value = []
    toast.info(t('collect.clear'))
  } catch (e) {
    if (name === cardName.value) toast.err(t('collect.fail'), e instanceof Error ? e.message : String(e))
  } finally {
    clearing.value = false
  }
}

async function uploadMimikatz(): Promise<void> {
  const name = cardName.value
  if (!name || uploading.value) return
  uploading.value = true
  uploadTid.value = beginTransfer('up')
  try {
    const r = await api.mimikatzUpload(name, '', uploadTid.value)
    if (name !== cardName.value) return
    if (!r.success) {
      toast.err(t('creds.uploadFail'), r.message || '')
      return
    }
    upload.value = r.upload ?? null
    uploadStatusLoaded.value = true
    uploadChecked.value = !!r.checked
    uploadExists.value = !!r.exists
    toast.ok(t('creds.uploadOk'), r.upload?.remotePath || '')
  } catch (e) {
    if (name === cardName.value) toast.err(t('creds.uploadFail'), e instanceof Error ? e.message : String(e))
  } finally {
    uploading.value = false
    uploadTid.value = ''
  }
}

async function deleteRemote(): Promise<void> {
  const name = cardName.value
  if (!name || !upload.value || deleting.value) return
  if (!(await confirmAction(t('creds.deleteConfirm'), { okText: t('common.delete'), danger: true }))) return
  deleting.value = true
  try {
    const r = await api.mimikatzUploadDelete(name)
    if (name !== cardName.value) return
    if (!r.success) {
      toast.err(t('creds.deleteFail'), r.message || '')
      return
    }
    upload.value = null
    uploadStatusLoaded.value = true
    uploadChecked.value = false
    uploadExists.value = false
    toast.ok(t('creds.deleteOk'))
  } catch (e) {
    if (name === cardName.value) toast.err(t('creds.deleteFail'), e instanceof Error ? e.message : String(e))
  } finally {
    deleting.value = false
  }
}

async function extractCreds(): Promise<void> {
  const name = cardName.value
  if (!name || extracting.value) return
  if (!(await confirmAction(t('potato.mimi.confirm'), { danger: false }))) return
  extracting.value = true
  result.value = null
  extractTid.value = beginTransfer('up')
  try {
    const r = await api.potatoMimikatz({
      name,
      tool: '',
      dir: upload.value?.dir ?? '',
      listenPort: 0,
      clsid: '',
      redirector: '',
      useUploaded: useUploaded.value,
      transferId: extractTid.value,
    })
    if (name !== cardName.value) return
    result.value = r
    if (r.success) {
      toast.ok(t('potato.mimi.done'), t('potato.mimi.saved'))
      await loadCreds()
      await loadUpload()
    } else {
      toast.err(t('potato.mimi.failed'), r.message || '')
    }
  } catch (e) {
    if (name === cardName.value) toast.err(t('potato.mimi.failed'), e instanceof Error ? e.message : String(e))
  } finally {
    extracting.value = false
    extractTid.value = ''
  }
}

async function copyText(text: string, msg: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text)
    toast.info(msg)
  } catch {
    toast.err(t('collect.fail'))
  }
}

async function copyPath(): Promise<void> {
  if (!mimiPath.value) return
  await copyText(mimiPath.value, t('creds.pathCopied'))
}

function exportCsv(): void {
  const rows = [['source', 'protocol', 'user', 'secret', 'secretType', 'host', 'detail', 'at']]
  for (const c of creds.value) {
    rows.push([c.source, c.protocol, c.user, c.secret, c.secretType, c.host ?? '', c.detail ?? '', c.at ?? ''])
  }
  const csv = rows.map((r) => r.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(',')).join('\n')
  void saveTextLocally(`creds_${cardName.value || 'target'}.csv`, csv)
}
</script>

<template>
  <div class="flex h-full min-h-0 flex-col">
    <!-- 工具栏 -->
    <div class="flex h-10 shrink-0 items-center gap-2 border-b border-line px-3">
      <Key class="size-3.5 text-ink-3" />
      <span class="text-[12px] font-medium">{{ t('tab.creds') }}</span>
      <Badge tone="muted">{{ cardName || t('common.noCard') }}</Badge>
      <span class="flex-1" />
      <MiniBar v-if="extractProgress" :info="extractProgress" bar-class="w-24" />
      <Btn
        variant="ghost"
        size="sm"
        :loading="loading || uploadStatusLoading"
        :disabled="!cardName || busy"
        @click="loadAll"
      >
        <RefreshCw class="size-3" />{{ t('collect.refresh') }}
      </Btn>
      <Btn
        variant="primary"
        size="sm"
        :loading="collecting"
        :disabled="!cardName || busy"
        @click="runCollect"
      >
        {{ t('collect.collect') }}
      </Btn>
      <Btn
        variant="outline"
        size="sm"
        :loading="clearing"
        :disabled="!cardName || creds.length === 0 || busy"
        @click="clearCreds"
      >
        <Trash2 class="size-3" />{{ t('collect.clear') }}
      </Btn>
      <Btn variant="outline" size="sm" :disabled="!cardName || creds.length === 0" @click="exportCsv">
        <Download class="size-3" />{{ t('collect.copyCsv') }}
      </Btn>
    </div>

    <div v-if="!cardName" class="flex h-full items-center justify-center text-[12px] text-ink-3">
      {{ t('common.pickCard') }}
    </div>

    <div v-else class="min-h-0 flex-1 overflow-y-auto p-3">
      <div
        v-if="warnings.length"
        class="mb-2 rounded-lg border border-warn/40 bg-warn/10 px-3 py-2 text-[11px] text-warn"
      >
        <div v-for="(w, i) in warnings" :key="i">· {{ w }}</div>
      </div>

      <!-- Mimikatz 文件：只上传、不执行 -->
      <div class="mb-3 overflow-hidden rounded-lg border border-line bg-app">
        <div class="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2">
          <Lock class="size-3.5 text-ink-3" />
          <span class="text-[11.5px] font-medium text-ink-2">{{ t('creds.mimiTable') }}</span>
          <span class="flex-1" />
          <MiniBar v-if="uploadProgress" :info="uploadProgress" bar-class="w-24" />
        </div>
        <div class="overflow-x-auto">
          <table class="w-full min-w-[760px] border-collapse text-[11.5px]">
            <thead class="bg-surface text-left text-[11px] text-ink-3">
              <tr>
                <th class="border-b border-line px-3 py-1.5 font-medium">{{ t('creds.file') }}</th>
                <th class="border-b border-line px-3 py-1.5 font-medium">{{ t('creds.source') }}</th>
                <th class="border-b border-line px-3 py-1.5 font-medium">{{ t('creds.arch') }}</th>
                <th class="border-b border-line px-3 py-1.5 font-medium">{{ t('creds.remotePath') }}</th>
                <th class="border-b border-line px-3 py-1.5 font-medium">{{ t('creds.status') }}</th>
                <th class="border-b border-line px-3 py-1.5 text-right font-medium">{{ t('common.action') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td class="border-b border-line/60 px-3 py-1.5 font-medium">mimikatz</td>
                <td class="border-b border-line/60 px-3 py-1.5">
                  <Badge tone="muted">{{ mimiSource }}</Badge>
                </td>
                <td class="border-b border-line/60 px-3 py-1.5 font-mono text-[10.5px] text-ink-2">
                  {{ mimiArch }}
                </td>
                <td class="max-w-[320px] border-b border-line/60 px-3 py-1.5">
                  <div v-if="mimiPath" class="flex min-w-0 items-center gap-1">
                    <span
                      class="min-w-0 flex-1 truncate font-mono text-[10.5px] text-ink-2"
                      :title="mimiPath"
                    >{{ mimiPath }}</span>
                    <button
                      class="shrink-0 text-ink-3 hover:text-ink"
                      :title="t('creds.copyPath')"
                      @click="copyPath"
                    >
                      <ClipboardCopy class="size-3" />
                    </button>
                  </div>
                  <span v-else class="text-ink-3">—</span>
                </td>
                <td class="border-b border-line/60 px-3 py-1.5">
                  <div class="flex flex-wrap items-center gap-2">
                    <Badge :tone="mimiStatus.tone">{{ mimiStatus.text }}</Badge>
                    <span
                      v-if="upload?.size"
                      class="text-[10px] text-ink-3 nums"
                      :title="upload?.uploadedAt ? `${t('creds.uploadedAt')}: ${upload.uploadedAt}` : undefined"
                    >{{ mimiSize }}</span>
                  </div>
                </td>
                <td class="border-b border-line/60 px-3 py-1.5 text-right">
                  <div class="flex justify-end gap-1">
                    <Btn
                      variant="soft"
                      size="sm"
                      :loading="uploading"
                      :disabled="!cardName || busy"
                      @click="uploadMimikatz"
                    >
                      <Upload class="size-3" />{{ upload ? t('creds.reupload') : t('creds.upload') }}
                    </Btn>
                    <Btn
                      v-if="upload"
                      variant="ghost"
                      size="sm"
                      :loading="deleting"
                      :disabled="!cardName || busy"
                      :title="t('creds.deleteRemote')"
                      @click="deleteRemote"
                    >
                      <Trash2 class="size-3" />
                    </Btn>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <p class="border-t border-line px-3 py-2 text-[10.5px] leading-relaxed text-ink-3">
          {{ t('creds.uploadHint') }}
        </p>
      </div>

      <!-- 提取 -->
      <div class="mb-3 rounded-lg border border-line bg-app p-3">
        <div class="mb-2 flex flex-wrap items-center gap-2">
          <Lock class="size-3.5 text-ink-3" />
          <span class="text-[11.5px] font-medium text-ink-2">{{ t('potato.mimi.title') }}</span>
          <button
            class="inline-flex h-[18px] items-center gap-1 rounded-full border border-warn/30 bg-warn/10 px-1.5 text-[10.5px] leading-none font-medium text-warn hover:bg-warn/20"
            :title="t('potato.mimi.killAvHint')"
            @click="tab = 'sec-avkill'"
          >
            <ShieldOff class="size-2.5" />{{ t('potato.mimi.killAv') }}
          </button>
          <span class="flex-1" />
          <MiniBar v-if="extractProgress" :info="extractProgress" bar-class="w-24" />
          <Btn
            variant="outline"
            size="sm"
            :loading="extracting"
            :disabled="!cardName || busy"
            @click="extractCreds"
          >
            <Play class="size-3" />{{ extracting ? t('potato.mimi.running') : t('potato.mimi.run') }}
          </Btn>
        </div>
        <p class="text-[10.5px] leading-relaxed text-ink-3">{{ t('potato.mimi.hint') }}</p>
        <div v-if="result" class="mt-2 rounded-md border border-line bg-surface p-2">
          <div class="mb-1 flex flex-wrap items-center gap-2">
            <Badge :tone="result.success ? 'ok' : 'danger'">
              {{ result.success ? t('potato.mimi.done') : t('potato.mimi.failed') }}
            </Badge>
            <Badge v-if="result.via" tone="muted">{{ viaLabel }}</Badge>
            <Badge v-if="result.reusedUpload" tone="muted">{{ t('creds.extractReused') }}</Badge>
            <span class="font-mono text-[11px] text-ink-2">{{ result.whoami }}</span>
            <span v-if="result.parsed" class="text-[10.5px] text-ink-3">
              {{ t('potato.mimi.count', { parsed: result.parsed, added: result.added ?? 0 }) }}
            </span>
          </div>
          <p v-if="result.success" class="mb-1 text-[10.5px] text-ok">{{ t('potato.mimi.saved') }}</p>
          <p v-else-if="result.message" class="mb-1 text-[10.5px] text-warn">{{ result.message }}</p>
          <pre
            v-if="result.output"
            class="max-h-56 overflow-auto font-mono text-[11px] whitespace-pre-wrap text-ink"
          >{{ result.output }}</pre>
          <p v-else class="text-[11px] text-ink-3">{{ t('potato.job.noOutput') }}</p>
        </div>
      </div>

      <!-- 凭据库 -->
      <div class="mb-2 flex items-center gap-2 text-[11.5px] text-ink-3">
        <span>{{ t('collect.col.source') }} / {{ creds.length }}</span>
        <span class="flex-1" />
      </div>
      <div class="overflow-hidden rounded-lg border border-line bg-app">
        <table class="w-full border-collapse text-[11.5px]">
          <thead class="bg-surface text-left text-[11px] text-ink-3">
            <tr>
              <th class="border-b border-line px-2 py-1.5">{{ t('collect.col.source') }}</th>
              <th class="border-b border-line px-2 py-1.5">{{ t('collect.col.protocol') }}</th>
              <th class="border-b border-line px-2 py-1.5">{{ t('collect.col.user') }}</th>
              <th class="border-b border-line px-2 py-1.5">{{ t('collect.col.secret') }}</th>
              <th class="border-b border-line px-2 py-1.5">{{ t('collect.col.detail') }}</th>
              <th class="border-b border-line px-2 py-1.5">{{ t('collect.col.time') }}</th>
              <th class="border-b border-line px-2 py-1.5 text-right">{{ t('collect.col.action') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="c in creds" :key="c.id" class="odd:bg-app/40">
              <td class="border-b border-line/60 px-2 py-1">
                <Badge tone="muted">{{ c.source }}</Badge>
              </td>
              <td class="border-b border-line/60 px-2 py-1 font-mono text-[10.5px] text-ink-2">{{ c.protocol }}</td>
              <td class="max-w-[180px] truncate border-b border-line/60 px-2 py-1" :title="c.user">{{ c.user || '—' }}</td>
              <td class="max-w-[260px] border-b border-line/60 px-2 py-1">
                <div class="flex items-center gap-1">
                  <span class="min-w-0 flex-1 truncate font-mono text-[10.5px] text-ok" :title="c.secret">
                    {{ c.secret }}
                  </span>
                  <button
                    class="shrink-0 text-ink-3 hover:text-ink"
                    :title="t('collect.copy')"
                    @click="copyText(c.secret, t('collect.copy'))"
                  >
                    <ClipboardCopy class="size-3" />
                  </button>
                </div>
              </td>
              <td class="max-w-[220px] truncate border-b border-line/60 px-2 py-1 text-[10.5px] text-ink-3" :title="c.detail">
                {{ c.detail || '' }}
              </td>
              <td class="whitespace-nowrap border-b border-line/60 px-2 py-1 text-[10px] text-ink-3 nums">{{ c.at || '' }}</td>
              <td class="border-b border-line/60 px-2 py-1 text-right">
                <button
                  class="text-[10.5px] text-accent hover:underline"
                  @click="copyText([c.user, c.secret].join(' / '), t('collect.copy'))"
                >
                  {{ t('collect.copy') }}
                </button>
              </td>
            </tr>
            <tr v-if="creds.length === 0">
              <td colspan="7" class="px-3 py-8 text-center text-[11.5px] text-ink-3">{{ t('collect.empty') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>
