<script setup lang="ts">
/**
 * 提权信息收集页（PEASS-ng）：自动识别 Windows/Linux，下载最新 linpeas/winPEAS，
 * 上传到目标端后台执行，轮询取回结果。
 *
 * 与"系统信息"页的区别：这里只做提权枚举，不读取 phpinfo；输出可能很大，
 * 因此单独提供过滤、复制、下载与远端文件清理。
 */
import {
  AlertTriangle,
  Check,
  Copy,
  Cpu,
  Download,
  Eraser,
  FileText,
  KeyRound,
  LoaderCircle,
  Play,
  RefreshCw,
  Search,
  Square,
  Upload,
} from '@lucide/vue'
import { computed, nextTick, onActivated, onBeforeUnmount, onDeactivated, ref, watch } from 'vue'

import { useAutoRun } from '../../composables/useAutoRun'
import { confirmAction } from '../../composables/useConfirm'
import { pickLocalFile } from '../../composables/useLocalFilePicker'
import { useToast } from '../../composables/useToast'
import { ansiToHtml, stripAnsi } from '../../lib/ansi'
import { api } from '../../lib/api'
import { formatBytes } from '../../lib/format'
import { t } from '../../lib/i18n'
import { addSavedFile } from '../../lib/savedFiles'
import { saveTextLocally } from '../../lib/saveLocal'
import { beginTransfer, transferById } from '../../lib/transfers'
import type { PrivescJobResult, PrivescProbeResult } from '../../lib/types'
import { selectedCard } from '../../store'
import Badge from '../ui/Badge.vue'
import Btn from '../ui/Btn.vue'
import MiniBar from '../ui/MiniBar.vue'

const toast = useToast()
const cardName = computed(() => selectedCard.value?.name ?? '')
const cardType = computed(() => (selectedCard.value?.type ?? '').toUpperCase())

const probe = ref<PrivescProbeResult | null>(null)
const probing = ref(false)
const probeErr = ref('')
const dir = ref('')
const dirTouched = ref(false)
const full = ref(false)
const quick = ref(true)
// Windows 默认用 winPEASx64.exe：winPEAS.bat 在长输出时会触发 cmd 批处理
// 递归栈上限（BATCH RECURSION）导致结果不完整，轻量模式改为按需勾选。
const lite = ref(false)

const importingAsset = ref(false)
const assetMsg = ref('')
const importTid = ref('')
const importInfo = computed(() => {
  const info = transferById(importTid.value)
  return info && info.state === 'active' ? info : null
})

const job = ref<PrivescJobResult | null>(null)
const jobTid = ref('')
const starting = ref(false)
const stopping = ref(false)
const pollErr = ref('')
const filter = ref('')
const cleaned = ref(false)

// 实时输出本地缓冲：服务端只下发增量（outputBase 对齐时追加），
// 不再每轮把整个 256KB 尾部窗口替换进来重绘。
const liveText = ref('')
const liveEpoch = ref(0)
const outputEl = ref<HTMLElement | null>(null)
let stickBottom = true

let pollTimer: ReturnType<typeof setTimeout> | undefined
let tickTimer: ReturnType<typeof setInterval> | undefined
let polling = false
const elapsed = ref(0)

const windows = computed(() => {
  if (probe.value) return probe.value.windows
  if (job.value && typeof job.value.windows === 'boolean') return job.value.windows
  if (/^(ASP|ASPX|ASHX|ASMX)$/.test(cardType.value)) return true
  return /win/i.test(selectedCard.value?.os ?? '')
})

const running = computed(() => {
  const s = job.value?.stage ?? ''
  return s !== '' && s !== 'done' && s !== 'failed'
})

const stageTone = computed<'muted' | 'ok' | 'warn' | 'danger' | 'accent'>(() => {
  switch (job.value?.stage) {
    case 'done':
      return 'ok'
    case 'failed':
      return 'danger'
    case 'running':
      return 'accent'
    case 'queued':
    case 'detecting':
    case 'downloading':
    case 'uploading':
    case 'starting':
      return 'warn'
    default:
      return 'muted'
  }
})

const stageLabel = computed(() => {
  const s = job.value?.stage
  if (!s) return ''
  const key = `privesc.stage.${s}`
  const label = t(key)
  return label === key ? s : label
})

const output = computed(() => liveText.value)
const idleSec = computed(() => (running.value ? (job.value?.idleSec ?? 0) : 0))
const jobTransfer = computed(() => {
  const info = transferById(jobTid.value || job.value?.transferId || '')
  return info && info.state === 'active' ? info : null
})
// 保留原始行用于上色；过滤/统计时使用去掉 ANSI 的纯文本，避免转义序列
// 参与关键字匹配或干扰行数显示。
const rawLines = computed(() => (output.value ? output.value.split('\n') : []))
const plainLines = computed(() => rawLines.value.map((l) => stripAnsi(l)))
const outputLines = computed(() => plainLines.value)
const filteredRawLines = computed(() => {
  const q = filter.value.trim().toLowerCase()
  if (!q) return rawLines.value
  return rawLines.value.filter((_, i) => (plainLines.value[i] ?? '').toLowerCase().includes(q))
})
// linpeas 的 256 色 / 真彩色在深色面板上仍然可读；逐行重置避免过滤后串色。
const filteredOutputHtml = computed(() =>
  ansiToHtml(filteredRawLines.value.join('\n'), { resetEachLine: true }),
)

const assetLabel = computed(() => {
  if (job.value?.asset) return job.value.asset
  if (probe.value) return windows.value && lite.value ? probe.value.liteAsset ?? probe.value.asset : probe.value.asset
  return windows.value ? (lite.value ? 'winPEAS.bat' : 'winPEASx64.exe') : 'linpeas.sh'
})

/** Windows 默认轻量 winPEAS.bat；Linux 只有 linpeas.sh。 */
const selectedLocal = computed(() => {
  const p = probe.value
  if (!p) return false
  if (!p.windows) return !!p.local
  return lite.value ? !!p.localLite : !!p.localExe
})
const selectedSize = computed(() => {
  const p = probe.value
  if (!p) return 0
  if (!p.windows) return p.localSize || 0
  return (lite.value ? p.liteSize : p.exeSize) || 0
})

/** 当前是否使用用户提前放到本机的脚本（local=true）。 */
const localAsset = computed(() => {
  if (job.value?.local) return true
  return selectedLocal.value
})

async function pickAssetFile(): Promise<void> {
  if (importingAsset.value) return
  const localPath = await pickLocalFile({ accept: ['.sh', '.bat', '.exe'] })
  if (!localPath) return
  importingAsset.value = true
  assetMsg.value = ''
  importTid.value = beginTransfer('up')
  try {
    const r = await api.privescUploadAsset(localPath, importTid.value)
    if (!r.success) {
      assetMsg.value = r.message || t('privesc.importFail')
      toast.err(t('privesc.importFail'), assetMsg.value)
      return
    }
    const base = localPath.split(/[\\/]/).pop() || localPath
    assetMsg.value = t('privesc.importOk', { name: r.name ?? base, size: r.sizeText ?? '' })
    if (r.path) addSavedFile({ path: r.path, name: r.name, size: r.size })
    toast.ok(t('privesc.importOkTitle'), assetMsg.value)
    await probeNow()
  } catch (err) {
    assetMsg.value = err instanceof Error ? err.message : String(err)
    toast.err(t('privesc.importFail'), assetMsg.value)
  } finally {
    importingAsset.value = false
    importTid.value = ''
  }
}

async function probeNow(): Promise<void> {
  if (!cardName.value || probing.value) return
  probing.value = true
  probeErr.value = ''
  try {
    const r = await api.privescProbe(cardName.value)
    probe.value = r
    if (!dirTouched.value && r.remoteDir) dir.value = r.remoteDir
  } catch (e) {
    probeErr.value = e instanceof Error ? e.message : String(e)
  } finally {
    probing.value = false
  }
}

useAutoRun('privesc', probeNow)

function stopPolling(): void {
  if (pollTimer) clearTimeout(pollTimer)
  pollTimer = undefined
  if (tickTimer) clearInterval(tickTimer)
  tickTimer = undefined
}

function startTicker(): void {
  if (tickTimer) clearInterval(tickTimer)
  tickTimer = setInterval(() => {
    if (running.value) elapsed.value += 1
  }, 1000)
}

function schedulePoll(delay = 3000): void {
  if (pollTimer) clearTimeout(pollTimer)
  pollTimer = setTimeout(() => void poll(), delay)
}

/** 合并服务端增量：缓冲代次一致且下标对齐时追加，否则整体替换（播种/完成/缓冲重置）。 */
function applyOutput(r: PrivescJobResult): void {
  const chunk = r.output ?? ''
  const base = r.outputBase ?? 0
  const ended = r.stage === 'done' || r.stage === 'failed'
  if (!ended && (r.outputEpoch ?? 0) === liveEpoch.value && base === liveText.value.length) {
    if (chunk) liveText.value += chunk
  } else {
    liveText.value = chunk
  }
  liveEpoch.value = r.outputEpoch ?? liveEpoch.value
}

function onOutputScroll(e: Event): void {
  const el = e.target as HTMLElement
  stickBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 80
}

// 运行中且用户停留在底部时自动跟随最新输出；手动上翻后不再抢滚动位置。
watch(
  () => liveText.value.length,
  async (len, prev) => {
    if (!running.value || len <= (prev ?? 0) || filter.value.trim() || !stickBottom) return
    await nextTick()
    const el = outputEl.value
    if (el) el.scrollTop = el.scrollHeight
  },
)

async function poll(): Promise<void> {
  const id = job.value?.jobId
  if (!id || polling) return
  polling = true
  try {
    const r = await api.privescStatus(id, liveText.value.length, liveEpoch.value)
    applyOutput(r)
    job.value = r
    pollErr.value = ''
    elapsed.value = r.elapsedSec ?? elapsed.value
    if (r.stage === 'done') {
      stopPolling()
      toast.ok(t('privesc.toast.done'), t('privesc.toast.doneBody', { n: outputLines.value.length }))
    } else if (r.stage === 'failed') {
      stopPolling()
      toast.err(t('privesc.toast.failed'), r.message || t('privesc.toast.failedBody'))
    } else {
      schedulePoll()
    }
  } catch (e) {
    pollErr.value = e instanceof Error ? e.message : String(e)
    schedulePoll(3000)
  } finally {
    polling = false
  }
}

async function start(): Promise<void> {
  if (!cardName.value || running.value || starting.value) return
  starting.value = true
  pollErr.value = ''
  cleaned.value = false
  liveText.value = ''
  liveEpoch.value = 0
  stickBottom = true
  jobTid.value = beginTransfer('up')
  try {
    const r = await api.privescStart({
      name: cardName.value,
      dir: dirTouched.value ? dir.value.trim() : '',
      lite: lite.value,
      full: full.value,
      quick: quick.value,
      transferId: jobTid.value,
    })
    if (!r.success) {
      toast.err(t('privesc.toast.failed'), r.message || t('privesc.toast.failedBody'))
      return
    }
    applyOutput(r)
    job.value = r
    elapsed.value = r.elapsedSec ?? 0
    startTicker()
    schedulePoll(1200)
    if (r.os) {
      probe.value = {
        success: true,
        os: r.os,
        arch: r.arch ?? '',
        windows: !!r.windows,
        asset: r.asset ?? '',
        remoteDir: r.remoteDir ?? dir.value,
        assetDir: probe.value?.assetDir,
        assetPath: probe.value?.assetPath,
        local: !!r.local,
      }
    }
  } catch (e) {
    toast.err(t('privesc.toast.failed'), e instanceof Error ? e.message : String(e))
  } finally {
    starting.value = false
  }
}

function resetJob(): void {
  stopPolling()
  job.value = null
  jobTid.value = ''
  cleaned.value = false
  elapsed.value = 0
  filter.value = ''
  liveText.value = ''
  liveEpoch.value = 0
  stickBottom = true
}

// KeepAlive 缓存后切到其它页签时暂停轮询，避免后台每 3 秒占用目标会话；
// 回来后若任务仍在跑，立刻恢复轮询。
onActivated(() => {
  if (running.value) schedulePoll(300)
})
onDeactivated(() => {
  stopPolling()
})

async function stop(): Promise<void> {
  const id = job.value?.jobId
  if (!id || stopping.value || !running.value) return
  if (!(await confirmAction(t('privesc.confirmStop'), { danger: false }))) return
  stopping.value = true
  try {
    const r = await api.privescCancel(id)
    if (!r.success) {
      toast.err(t('privesc.toast.failed'), r.message || t('privesc.toast.failedBody'))
      return
    }
    applyOutput(r)
    job.value = r
    if (r.stage === 'done' || r.stage === 'failed') {
      stopPolling()
      toast.ok(t('privesc.stopped'), r.message)
    } else {
      // 软超时/另一个停止流程正在收尾：保持轮询直到状态落定。
      toast.info(t('privesc.stopping'), r.message)
      schedulePoll(1200)
    }
  } catch (e) {
    toast.err(t('privesc.toast.failed'), e instanceof Error ? e.message : String(e))
  } finally {
    stopping.value = false
  }
}

function copyOutput(): void {
  if (!output.value) return
  void navigator.clipboard
    .writeText(stripAnsi(output.value))
    .then(() => toast.ok(t('privesc.toast.copied')))
    .catch(() => toast.err(t('common.failed')))
}

function downloadOutput(): void {
  if (!output.value) return
  void saveTextLocally(`${cardName.value || 'privesc'}-${Date.now()}.txt`, stripAnsi(output.value))
}

async function cleanup(): Promise<void> {
  const id = job.value?.jobId
  if (!id || !(await confirmAction(t('privesc.confirmCleanup')))) return
  try {
    const r = await api.privescCleanup(id)
    if (!r.success) {
      toast.err(t('privesc.toast.cleanupFailed'), r.message)
      return
    }
    cleaned.value = true
    toast.ok(t('privesc.toast.cleaned'), r.message)
  } catch (e) {
    toast.err(t('privesc.toast.cleanupFailed'), e instanceof Error ? e.message : String(e))
  }
}

watch(cardName, () => {
  stopPolling()
  probe.value = null
  probeErr.value = ''
  job.value = null
  jobTid.value = ''
  importTid.value = ''
  filter.value = ''
  pollErr.value = ''
  cleaned.value = false
  elapsed.value = 0
  liveText.value = ''
  liveEpoch.value = 0
  stickBottom = true
  assetMsg.value = ''
  dir.value = ''
  dirTouched.value = false
})

watch(dir, (v) => {
  if (v.trim() !== (probe.value?.remoteDir ?? '')) dirTouched.value = true
})

onBeforeUnmount(stopPolling)
</script>

<template>
  <div class="flex h-full min-h-0 flex-col">
    <!-- 工具栏 -->
    <div class="flex h-10 shrink-0 items-center gap-2 border-b border-line px-3">
      <KeyRound class="size-3.5 text-ink-3" />
      <span class="text-[12px] font-medium">{{ t('privesc.title') }}</span>
      <span class="flex-1" />
      <Badge v-if="probe" tone="info">{{ probe.os }}<template v-if="probe.arch"> / {{ probe.arch }}</template></Badge>
      <Badge v-if="job" :tone="stageTone">{{ stageLabel }}</Badge>
      <Btn variant="ghost" size="sm" :loading="probing" :disabled="!cardName || running" @click="probeNow">
        <RefreshCw class="size-3" />{{ t('privesc.probe') }}
      </Btn>
    </div>

    <div class="flex min-h-0 flex-1 flex-col p-3">
      <div v-if="!cardName" class="flex flex-1 items-center justify-center text-[12px] text-ink-3">
        {{ t('common.pickCard') }}
      </div>

      <template v-else>
        <!-- 配置区：未开始时显示；开始检查后自动折叠 -->
        <div v-if="!job" class="space-y-2">
          <div class="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-app px-3 py-2">
            <Badge :tone="windows ? 'info' : 'accent'">{{ windows ? 'Windows' : 'Linux / Unix' }}</Badge>
            <span class="font-mono text-[11.5px] text-ink">
              {{ probe?.os || (probing ? '…' : t('privesc.unknown')) }}<template v-if="probe?.arch"> / {{ probe.arch }}</template>
            </span>
            <span class="text-ink-3">·</span>
            <FileText class="size-3.5 text-ink-3" />
            <span class="font-mono text-[11.5px] text-ink">{{ assetLabel }}</span>
            <Badge v-if="localAsset" tone="ok">{{ t('privesc.local') }}</Badge>
            <span v-if="selectedSize" class="text-[10.5px] text-ink-3">{{ formatBytes(selectedSize) }}</span>
            <span class="flex-1" />
            <Btn variant="outline" size="sm" :loading="importingAsset" @click="pickAssetFile">
              <Upload class="size-3" />{{ t('privesc.import') }}
            </Btn>
            <MiniBar v-if="importInfo" :info="importInfo" bar-class="w-24" />
          </div>

          <div class="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-app px-3 py-2">
            <input
              v-model="dir"
              :placeholder="probe?.remoteDir || (windows ? 'C:/Windows/Temp' : '/tmp')"
              class="h-8 w-44 rounded-md border border-line bg-surface px-2.5 font-mono text-[12px] outline-none placeholder:text-ink-3 focus:border-accent/50"
              @input="dirTouched = true"
            />
            <label v-if="!windows" class="flex items-center gap-1.5 text-[11.5px] text-ink-2">
              <input v-model="quick" type="checkbox" :disabled="full" class="size-3.5 accent-[var(--accent)]" />{{ t('privesc.quick') }}
            </label>
            <label v-if="!windows" class="flex items-center gap-1.5 text-[11.5px] text-ink-2">
              <input v-model="full" type="checkbox" class="size-3.5 accent-[var(--accent)]" />{{ t('privesc.full') }}
            </label>
            <label v-if="windows" class="flex items-center gap-1.5 text-[11.5px] text-ink-2">
              <input v-model="lite" type="checkbox" class="size-3.5 accent-[var(--accent)]" />{{ t('privesc.lite') }}
            </label>
            <span class="flex-1" />
            <Btn variant="primary" size="md" :loading="starting" :disabled="!cardName" @click="start">
              <Play class="size-3.5" />{{ t('privesc.start') }}
            </Btn>
          </div>
          <p v-if="probeErr" class="text-[11px] text-danger">{{ probeErr }}</p>
          <p v-else-if="assetMsg" class="text-[11px] text-ok">{{ assetMsg }}</p>
          <p v-else-if="probe && !selectedLocal" class="text-[11px] text-warn">
            {{ t('privesc.missingAsset', { asset: assetLabel, dir: probe.assetDir || 'tools/peass' }) }}
          </p>
        </div>

        <!-- 运行摘要：开始后显示，配置区折叠，把空间留给结果 -->
        <div v-if="job" class="mb-2 rounded-lg border border-line bg-app px-3 py-2">
          <div class="flex flex-wrap items-center gap-2">
            <LoaderCircle v-if="running" class="size-4 anim-spin text-accent" />
            <Check v-else-if="job.stage === 'done'" class="size-4 text-ok" />
            <AlertTriangle v-else-if="job.stage === 'failed'" class="size-4 text-danger" />
            <span class="text-[12px] font-medium">{{ stageLabel }}</span>
            <span class="text-[11px] text-ink-3">{{ t('privesc.elapsed', { s: elapsed || job.elapsedSec || 0 }) }}</span>
            <span v-if="job.exitCode" class="font-mono text-[10.5px] text-ink-3">exit={{ job.exitCode }}</span>
            <span class="min-w-0 flex-1 truncate text-[11px] text-ink-3" :title="job.message">{{ job.message }}</span>
            <Btn v-if="running" variant="danger" size="sm" :loading="stopping" @click="stop">
              <Square class="size-3" />{{ t('privesc.stop') }}
            </Btn>
            <Btn v-else variant="outline" size="sm" @click="resetJob">
              <Play class="size-3" />{{ t('privesc.start') }}
            </Btn>
            <Btn v-if="!running" variant="ghost" size="sm" :disabled="cleaned" @click="cleanup">
              <Eraser class="size-3" />{{ cleaned ? t('privesc.cleaned') : t('privesc.cleanup') }}
            </Btn>
          </div>
          <div v-if="jobTransfer" class="mt-1.5 flex min-w-0 items-center gap-1.5">
            <span class="shrink-0 text-[10.5px] text-ink-3">{{ jobTransfer.name }}</span>
            <MiniBar :info="jobTransfer" bar-class="w-32" />
          </div>
          <p v-if="job.warning" class="mt-1 text-[11px] text-warn">{{ job.warning }}</p>
        </div>

        <!-- 输出：始终占据剩余空间；运行中显示实时内容 -->
        <div v-if="job" class="flex min-h-0 flex-1 flex-col overflow-hidden rounded-lg border border-line bg-app">
          <div class="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2">
            <FileText class="size-3.5 text-ink-3" />
            <span class="text-[11.5px] font-medium text-ink-2">{{ t('privesc.output') }}</span>
            <Badge tone="muted">{{ t('privesc.lines', { n: outputLines.length }) }}</Badge>
            <Badge v-if="job.live" tone="accent">{{ t('privesc.live') }}</Badge>
            <Badge v-if="idleSec >= 120" tone="warn" :title="t('privesc.idleHint')">{{ t('privesc.idle', { s: idleSec }) }}</Badge>
            <Badge v-if="job.truncated" tone="warn">{{ t('privesc.truncated') }}</Badge>
            <span class="flex-1" />
            <div class="flex h-7 items-center gap-1 rounded-md border border-line bg-surface px-2">
              <Search class="size-3 text-ink-3" />
              <input
                v-model="filter"
                :placeholder="t('privesc.filter')"
                class="w-36 bg-transparent text-[11px] outline-none placeholder:text-ink-3"
              />
            </div>
            <Btn variant="ghost" size="sm" :disabled="!output" @click="copyOutput">
              <Copy class="size-3" />{{ t('privesc.copy') }}
            </Btn>
            <Btn variant="ghost" size="sm" :disabled="!output" @click="downloadOutput">
              <Download class="size-3" />{{ t('privesc.download') }}
            </Btn>
          </div>
          <pre v-if="output" ref="outputEl" class="min-h-0 flex-1 overflow-auto bg-surface p-3 font-mono text-[11.5px] leading-[1.65] whitespace-pre-wrap text-ink" @scroll="onOutputScroll"><span v-if="filteredOutputHtml" v-html="filteredOutputHtml" /><template v-else>{{ t('privesc.noMatch') }}</template></pre>
          <div v-else class="flex min-h-0 flex-1 items-center justify-center bg-surface text-[11.5px] text-ink-3">
            {{ running ? t('privesc.waitingOutput') : t('privesc.noOutput') }}
          </div>
        </div>

        <!-- 空状态 -->
        <div v-if="!job" class="flex flex-1 items-center justify-center">
          <div class="text-center">
            <Cpu class="mx-auto mb-2 size-6 text-ink-3" />
            <p class="text-[12px] font-medium text-ink-2">{{ t('privesc.emptyTitle') }}</p>
          </div>
        </div>
      </template>
    </div>
  </div>
</template>
