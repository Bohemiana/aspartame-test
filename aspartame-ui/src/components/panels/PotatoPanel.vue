<script setup lang="ts">
/**
 * Potato 家族提权页（JuicyPotato / JuicyPotatoNG / RoguePotato / PrintSpoofer /
 * GodPotato / SweetPotato）：
 * 探测环境 → 上传工具 → 以 SYSTEM 执行 whoami 验证 → 可选把 IIS 应用池
 * 改为 LocalSystem → 可选生成新的高权限 webshell 并自动建卡。
 */
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Eraser,
  Flame,
  ListChecks,
  LoaderCircle,
  Lock,
  Play,
  PlugZap,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Terminal,
  Upload,
} from '@lucide/vue'
import { computed, nextTick, onActivated, onBeforeUnmount, onDeactivated, ref, watch } from 'vue'

import { useAutoRun } from '../../composables/useAutoRun'
import { confirmAction } from '../../composables/useConfirm'
import { pickLocalFile } from '../../composables/useLocalFilePicker'
import { useToast } from '../../composables/useToast'
import { api } from '../../lib/api'
import { formatBytes } from '../../lib/format'
import { t } from '../../lib/i18n'
import { saveTextLocally } from '../../lib/saveLocal'
import { addSavedFile } from '../../lib/savedFiles'
import { beginTransfer, transferById } from '../../lib/transfers'
import type {
  BindShellPlanned,
  BindShellSession,
  PotatoAieResult,
  PotatoConsoleResult,
  PotatoEnv,
  PotatoExecResult,
  PotatoJobResult,
  PotatoProbeResult,
  PotatoServiceCandidate,
  PotatoServiceRunResult,
} from '../../lib/types'
import { cardByName, loadConnections, openSession, refreshCreatedCard, requestTerminalCwd, selectedCard } from '../../store'
import Badge from '../ui/Badge.vue'
import Btn from '../ui/Btn.vue'
import MiniBar from '../ui/MiniBar.vue'

const toast = useToast()
const cardName = computed(() => selectedCard.value?.name ?? '')

const probe = ref<PotatoProbeResult | null>(null)
const probing = ref(false)
const probeErr = ref('')

/** 页面模式：Potato 工具链 / 配置类提权（AIE、服务 ACL）。 */
const mode = ref<'potato' | 'config'>('potato')

const tool = ref('')
const dir = ref('')
const listenPort = ref(9999)
const clsid = ref('')
const redirector = ref('')

const persistIIS = ref(true)
const createShell = ref(true)
const shellName = ref('')
const shellDir = ref('')
const shellURL = ref('')

const uploadingTool = ref(false)
const toolImportTid = ref('')
const toolImportInfo = computed(() => {
  const info = transferById(toolImportTid.value)
  return info && info.state === 'active' ? info : null
})

const starting = ref(false)
const job = ref<PotatoJobResult | null>(null)
const jobTid = ref('')
const jobUploadInfo = computed(() => {
  const info = transferById(jobTid.value || job.value?.transferId || '')
  return info && info.state === 'active' ? info : null
})
const pollErr = ref('')
const cleaned = ref(false)
const restoredMsg = ref('')
const restoring = ref(false)
const elapsed = ref(0)

const execCmd = ref('')
const execRunning = ref(false)
const execResult = ref<PotatoExecResult | null>(null)
const execTid = ref('')
const execUploadInfo = computed(() => {
  const info = transferById(execTid.value)
  return info && info.state === 'active' ? info : null
})

// ---- 配置类提权：AlwaysInstallElevated ----
const aieCmd = ref('')
const aieRunning = ref(false)
const aieResult = ref<PotatoAieResult | null>(null)
const aieTid = ref('')
const aieUploadInfo = computed(() => {
  const info = transferById(aieTid.value)
  return info && info.state === 'active' ? info : null
})

// ---- 配置类提权：服务 ACL 滥用 ----
const svcScanning = ref(false)
const svcScanErr = ref('')
const svcScanMsg = ref('')
const svcList = ref<PotatoServiceCandidate[]>([])
const svcSelected = ref('')
const svcCmd = ref('')
const svcRunning = ref(false)
const svcResult = ref<PotatoServiceRunResult | null>(null)
const svcTid = ref('')
const svcUploadInfo = computed(() => {
  const info = transferById(svcTid.value)
  return info && info.state === 'active' ? info : null
})
const selectedService = computed(() => svcList.value.find((x) => x.name === svcSelected.value) ?? null)
const svcRunnable = computed(() => {
  const s = selectedService.value
  if (!s || s.blocked || !s.canStart) return false
  if (s.state?.toLowerCase() === 'running' && !s.canStop) return false
  return true
})

// ---- 提权后的持续控制台（复用终端会话，不重跑Potato 工具） ----
type ConsoleLineKind = 'cmd' | 'out' | 'err' | 'info'
interface ConsoleLine {
  kind: ConsoleLineKind
  text: string
}

const consoleSession = ref('')
const consoleUser = ref('')
const consoleCwd = ref('')
const consoleElevated = ref(false)
const consoleLines = ref<ConsoleLine[]>([])
const consoleInput = ref('')
const consoleRunning = ref(false)
const consoleStarting = ref(false)
const consoleHistory = ref<string[]>([])
const consoleHistIdx = ref(-1)
const consoleBox = ref<HTMLElement | null>(null)

// ---- Bind Shell 框架（只生成计划，执行端禁用） ----
const bsOpen = ref(true)
const bsHost = ref('')
const bsPort = ref(4444)
const bsExe = ref('nc.exe')
const bsCommand = ref('cmd.exe')
const bsPlanning = ref(false)
const bsPlan = ref<BindShellPlanned | null>(null)
/** 正向连接（Bind Shell）联调完成前先隐藏入口。 */
const bindShellVisible = ref(false)
const bsError = ref('')
const bsSessions = ref<BindShellSession[]>([])

let pollTimer: ReturnType<typeof setTimeout> | undefined
let tickTimer: ReturnType<typeof setInterval> | undefined
let polling = false
let lastPollAt = 0

const EMPTY_ENV: PotatoEnv = {
  windows: false,
  isSystem: false,
  impersonate: false,
  assignPrimary: false,
  build: 0,
  iis: false,
  appCmd: false,
  spooler: false,
  dotNet4: false,
}

const env = computed<PotatoEnv>(() => probe.value?.env ?? EMPTY_ENV)
const tools = computed(() => probe.value?.tools ?? [])
const selectedTool = computed(() => tools.value.find((x) => x.id === tool.value) ?? null)
const webRoot = computed(() => probe.value?.webRoot ?? '')
const canPersist = computed(() => !!env.value?.iis && !!env.value?.appCmd)
const canCreate = computed(() => !!env.value && (env.value.isSystem || (persistIIS.value && canPersist.value)))
const privOK = computed(() => !!env.value && (env.value.isSystem || env.value.impersonate || env.value.assignPrimary))

function isSystemUser(raw?: string): boolean {
  return /(^|\\)system$/i.test((raw ?? '').trim())
}

/**
 * 只有当前 WebShell 已经是 SYSTEM 时才提供持续控制台：
 * 命令直接走当前卡片，不会每条都重新触发Potato 工具。
 * 首次探测为 SYSTEM、或提权任务已成功持久化应用池，都满足条件。
 */
const consoleReady = computed(() => {
  if (!env.value?.windows) return false
  if (env.value.isSystem) return true
  const j = job.value
  if (!j) return false
  return !!j.persisted || (j.stage === 'done' && isSystemUser(j.whoami))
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
    case 'verifying':
    case 'persisting':
    case 'creating':
      return 'accent'
    case 'queued':
    case 'detecting':
    case 'uploading':
      return 'warn'
    default:
      return 'muted'
  }
})

const stageLabel = computed(() => {
  const s = job.value?.stage
  if (!s) return ''
  const key = `potato.stage.${s}`
  const label = t(key)
  return label === key ? s : label
})

const startBlocked = computed(() => {
  if (!env.value?.windows) return 'potato.notWindows'
  if (!privOK.value) return 'potato.needPriv'
  if (!selectedTool.value) return 'potato.start.noTool'
  if (!selectedTool.value.available) return 'potato.start.noTool'
  if (selectedTool.value.needsRedirector && !redirector.value.trim()) return 'potato.start.needRedirector'
  if (selectedTool.value.needsSpooler && !env.value.spooler) return 'potato.start.needSpooler'
  return ''
})

function hostFromURL(raw?: string): string {
  try {
    return new URL(raw ?? '').hostname
  } catch {
    return ''
  }
}

function applyDefaults(): void {
  const e = env.value
  if (!e) return
  if (!dir.value) dir.value = 'C:/Windows/Temp'
  if (!listenPort.value) listenPort.value = 9999
  if (!shellDir.value) shellDir.value = webRoot.value
  if (!bsHost.value) bsHost.value = hostFromURL(selectedCard.value?.url)
  if (!tool.value || !tools.value.some((x) => x.id === tool.value)) {
    const pick =
      tools.value.find((x) => x.recommended && x.available) ??
      tools.value.find((x) => x.recommended) ??
      tools.value.find((x) => x.available) ??
      tools.value[0]
    tool.value = pick?.id ?? ''
  }
  if (e.isSystem) {
    persistIIS.value = false
    createShell.value = true
  } else if (!canPersist.value) {
    persistIIS.value = false
    createShell.value = false
  }
}

async function probeNow(): Promise<void> {
  if (!cardName.value || probing.value) return
  probing.value = true
  probeErr.value = ''
  try {
    const r = await api.potatoProbe(cardName.value)
    probe.value = r
    applyDefaults()
    void loadBindShell()
  } catch (e) {
    probeErr.value = e instanceof Error ? e.message : String(e)
  } finally {
    probing.value = false
  }
}

useAutoRun('potato', probeNow)

watch(canPersist, (v) => {
  if (!v && !env.value?.isSystem) {
    persistIIS.value = false
    createShell.value = false
  }
})

watch(persistIIS, (v) => {
  if (!v && !env.value?.isSystem) createShell.value = false
})

async function pickToolFile(): Promise<void> {
  if (uploadingTool.value) return
  if (!tool.value) {
    toast.err(t('potato.toast.importFailed'), t('potato.start.noTool'))
    return
  }
  const localPath = await pickLocalFile({ accept: ['.exe'] })
  if (!localPath) return
  uploadingTool.value = true
  toolImportTid.value = beginTransfer('up')
  try {
    const r = await api.potatoUpload(tool.value, localPath, toolImportTid.value)
    if (!r.success) {
      toast.err(t('potato.toast.importFailed'), r.message || '')
      return
    }
    if (r.path) addSavedFile({ path: r.path, name: r.name, size: r.size })
    toast.ok(t('potato.toast.imported'), r.name || '')
    await probeNow()
  } catch (err) {
    toast.err(t('potato.toast.importFailed'), err instanceof Error ? err.message : String(err))
  } finally {
    uploadingTool.value = false
    toolImportTid.value = ''
  }
}

function stopTimers(): void {
  if (pollTimer) window.clearTimeout(pollTimer)
  if (tickTimer) window.clearInterval(tickTimer)
  pollTimer = undefined
  tickTimer = undefined
}

function schedulePoll(delay = 2000): void {
  if (pollTimer) window.clearTimeout(pollTimer)
  pollTimer = window.setTimeout(() => void poll(), delay)
}

function startTicker(): void {
  if (tickTimer) window.clearInterval(tickTimer)
  lastPollAt = Date.now()
  tickTimer = window.setInterval(() => {
    const base = job.value?.elapsedSec ?? 0
    elapsed.value = base + Math.floor((Date.now() - lastPollAt) / 1000)
  }, 1000)
}

async function poll(): Promise<void> {
  const id = job.value?.jobId
  if (!id || polling) return
  polling = true
  try {
    const r = await api.potatoStatus(id)
    job.value = r
    pollErr.value = ''
    lastPollAt = Date.now()
    elapsed.value = r.elapsedSec ?? elapsed.value
    if (r.stage === 'done' || r.stage === 'failed') {
      stopTimers()
      if (r.newCard) await refreshCreatedCard(r.newCard)
      if (r.stage === 'done') {
        toast.ok(t('potato.toast.done'), r.message || '')
        // 应用池回收后旧终端的 cwd/身份可能失效：强制重建控制台会话。
        if (consoleReady.value) void initConsole(true)
        // 刷新环境卡片，让“当前用户”同步成 SYSTEM（不影响已有任务结果）。
        void probeNow()
      } else {
        toast.err(t('potato.toast.failed'), r.message || '')
      }
      return
    }
    schedulePoll(2000)
  } catch (e) {
    pollErr.value = e instanceof Error ? e.message : String(e)
    schedulePoll(4000)
  } finally {
    polling = false
  }
}

async function start(): Promise<void> {
  if (starting.value || running.value || startBlocked.value) {
    if (startBlocked.value) toast.err(t('potato.start.disabled'), t(startBlocked.value))
    return
  }
  if (!(await confirmAction(t('potato.confirmStart'), { danger: false }))) return
  starting.value = true
  restoredMsg.value = ''
  cleaned.value = false
  jobTid.value = beginTransfer('up')
  try {
    const r = await api.potatoStart({
      name: cardName.value,
      tool: tool.value,
      dir: dir.value.trim(),
      listenPort: Number(listenPort.value) || 0,
      clsid: clsid.value.trim(),
      redirector: redirector.value.trim(),
      persistIIS: persistIIS.value,
      createShell: createShell.value,
      shellName: shellName.value.trim(),
      shellURL: shellURL.value.trim(),
      shellDir: shellDir.value.trim(),
      transferId: jobTid.value,
    })
    job.value = r
    elapsed.value = r.elapsedSec ?? 0
    if (r.stage === 'done' || r.stage === 'failed') {
      stopTimers()
    } else {
      startTicker()
      schedulePoll(1200)
    }
  } catch (e) {
    toast.err(t('potato.toast.startFailed'), e instanceof Error ? e.message : String(e))
  } finally {
    starting.value = false
  }
}

function resetJob(): void {
  stopTimers()
  job.value = null
  jobTid.value = ''
  cleaned.value = false
  restoredMsg.value = ''
  pollErr.value = ''
  elapsed.value = 0
  void probeNow()
}

async function cleanup(): Promise<void> {
  const id = job.value?.jobId
  if (!id || cleaned.value) return
  if (!(await confirmAction(t('potato.confirmCleanup'), { okText: t('common.delete') }))) return
  try {
    const r = await api.potatoCleanup(id)
    if (!r.success) {
      toast.err(t('potato.toast.cleanupFailed'), r.message || '')
      return
    }
    cleaned.value = true
    toast.ok(t('potato.toast.cleaned'), r.message || '')
  } catch (e) {
    toast.err(t('potato.toast.cleanupFailed'), e instanceof Error ? e.message : String(e))
  }
}

async function restore(): Promise<void> {
  const j = job.value
  if (!j?.appPool || !j.originalIdentity || restoring.value) return
  if (!(await confirmAction(t('potato.confirmRestore'), { danger: false }))) return
  restoring.value = true
  try {
    const r = await api.potatoRestore({
      name: cardName.value,
      appPool: j.appPool,
      identity: j.originalIdentity,
      userName: j.originalUser || '',
    })
    if (!r.success) {
      toast.err(t('potato.toast.restoreFailed'), r.message || '')
      return
    }
    restoredMsg.value = r.message || ''
    if (job.value) job.value = { ...job.value, persisted: false }
    toast.ok(t('potato.toast.restoreStarted'), r.whoami || '')
    window.setTimeout(() => void probeNow(), 6000)
  } catch (e) {
    toast.err(t('potato.toast.restoreFailed'), e instanceof Error ? e.message : String(e))
  } finally {
    restoring.value = false
  }
}

async function runExec(): Promise<void> {
  if (execRunning.value) return
  if (!execCmd.value.trim()) {
    toast.err(t('potato.toast.needCommand'))
    return
  }
  if (startBlocked.value) {
    toast.err(t('potato.start.disabled'), t(startBlocked.value))
    return
  }
  execRunning.value = true
  execResult.value = null
  execTid.value = beginTransfer('up')
  try {
    const r = await api.potatoExec({
      name: cardName.value,
      tool: tool.value,
      dir: dir.value.trim(),
      listenPort: Number(listenPort.value) || 0,
      clsid: clsid.value.trim(),
      redirector: redirector.value.trim(),
      command: execCmd.value.trim(),
      transferId: execTid.value,
    })
    execResult.value = r
    if (r.success) toast.ok(t('potato.toast.execDone'), r.whoami || '')
    else toast.err(t('potato.toast.execFailed'), r.message || '')
  } catch (e) {
    toast.err(t('potato.toast.execFailed'), e instanceof Error ? e.message : String(e))
  } finally {
    execRunning.value = false
    execTid.value = ''
  }
}

// ---- 配置类提权 ----

function svcBlockText(c: PotatoServiceCandidate): string {
  if (!c.blockReason) return ''
  const key = `potato.svc.blocked.${c.blockReason}`
  const text = t(key)
  return text === key ? c.blockReason : text
}

async function runAie(): Promise<void> {
  if (!cardName.value || aieRunning.value) return
  if (!env.value.alwaysInstallElevated) {
    toast.err(t('potato.aie.failed'), t('potato.aie.disabledHint'))
    return
  }
  if (!(await confirmAction(t('potato.aie.confirm'), { danger: false }))) return
  aieRunning.value = true
  aieResult.value = null
  aieTid.value = beginTransfer('up')
  try {
    const r = await api.potatoAieRun({
      name: cardName.value,
      dir: dir.value.trim(),
      command: aieCmd.value.trim(),
      transferId: aieTid.value,
    })
    aieResult.value = r
    if (r.success) toast.ok(t('potato.aie.success'), r.whoami || '')
    else toast.err(t('potato.aie.failed'), r.message || '')
  } catch (e) {
    toast.err(t('potato.aie.failed'), e instanceof Error ? e.message : String(e))
  } finally {
    aieRunning.value = false
    aieTid.value = ''
  }
}

async function scanServices(): Promise<void> {
  if (!cardName.value || svcScanning.value) return
  svcScanning.value = true
  svcScanErr.value = ''
  svcScanMsg.value = ''
  svcList.value = []
  svcSelected.value = ''
  svcResult.value = null
  try {
    const r = await api.potatoServiceScan(cardName.value)
    svcList.value = r.services ?? []
    if (!r.success) {
      svcScanErr.value = r.message || t('potato.svc.none')
      return
    }
    svcScanMsg.value = svcList.value.length
      ? t('potato.svc.count', { n: svcList.value.length })
      : t('potato.svc.none')
    const pick = svcList.value.find((x) => x.recommended && !x.blocked) ?? svcList.value.find((x) => !x.blocked)
    svcSelected.value = pick?.name ?? ''
  } catch (e) {
    svcScanErr.value = e instanceof Error ? e.message : String(e)
  } finally {
    svcScanning.value = false
  }
}

async function runService(): Promise<void> {
  const sel = selectedService.value
  if (!cardName.value || !sel || svcRunning.value) return
  if (!svcRunnable.value) {
    toast.err(t('potato.svc.failed'), svcBlockText(sel) || t('potato.svc.pick'))
    return
  }
  if (!(await confirmAction(t('potato.svc.confirm'), { danger: false }))) return
  svcRunning.value = true
  svcResult.value = null
  svcTid.value = beginTransfer('up')
  try {
    const r = await api.potatoServiceRun({
      name: cardName.value,
      service: sel.name,
      command: svcCmd.value.trim(),
      dir: dir.value.trim(),
      transferId: svcTid.value,
    })
    svcResult.value = r
    if (r.success) toast.ok(t('potato.svc.success'), r.whoami || '')
    else toast.err(t('potato.svc.failed'), r.message || '')
  } catch (e) {
    toast.err(t('potato.svc.failed'), e instanceof Error ? e.message : String(e))
  } finally {
    svcRunning.value = false
    svcTid.value = ''
  }
}

function consoleAppend(kind: ConsoleLineKind, text: string): void {
  consoleLines.value.push({ kind, text })
  if (consoleLines.value.length > 500) consoleLines.value.splice(0, consoleLines.value.length - 500)
}

function consoleScroll(): void {
  void nextTick(() => {
    const el = consoleBox.value
    if (el) el.scrollTop = el.scrollHeight
  })
}

function resetConsole(): void {
  consoleSession.value = ''
  consoleUser.value = ''
  consoleCwd.value = ''
  consoleElevated.value = false
  consoleLines.value = []
  consoleInput.value = ''
  consoleRunning.value = false
  consoleHistory.value = []
  consoleHistIdx.value = -1
}

/** 建立（或重建）持续控制台会话；force=true 用于应用池回收后刷新身份与 cwd。 */
async function initConsole(force = false): Promise<void> {
  if (!consoleReady.value) {
    resetConsole()
    return
  }
  if (consoleStarting.value || (consoleSession.value && !force)) return
  consoleStarting.value = true
  resetConsole()
  consoleAppend('info', t('potato.console.connecting'))
  try {
    const r: PotatoConsoleResult = await api.potatoConsole({ name: cardName.value })
    consoleSession.value = r.session ?? ''
    consoleUser.value = r.user ?? ''
    consoleCwd.value = r.cwd ?? ''
    consoleElevated.value = !!r.elevated
    consoleLines.value = []
    if (!r.elevated) {
      consoleAppend('info', r.message || t('potato.console.notElevated', { user: consoleUser.value || '?' }))
    } else {
      consoleAppend('info', t('potato.console.ready', { user: consoleUser.value || '?', cwd: consoleCwd.value || '?' }))
    }
  } catch (e) {
    consoleLines.value = []
    consoleAppend('err', `${t('potato.console.initFailed')}: ${e instanceof Error ? e.message : String(e)}`)
  } finally {
    consoleStarting.value = false
    consoleScroll()
  }
}

async function runConsoleCmd(): Promise<void> {
  const cmd = consoleInput.value.trim()
  if (!cmd || consoleRunning.value || !consoleReady.value) return
  if (cmd === 'cls' || cmd === 'clear') {
    consoleLines.value = []
    consoleInput.value = ''
    return
  }
  consoleInput.value = ''
  consoleHistIdx.value = -1
  consoleAppend('cmd', cmd)
  const hist = consoleHistory.value
  if (hist[hist.length - 1] !== cmd) hist.push(cmd)
  if (hist.length > 100) hist.shift()
  if (!consoleSession.value) {
    await initConsole()
    if (!consoleSession.value) return
    // initConsole 会清空并重建输出区，补回刚输入的命令行。
    consoleAppend('cmd', cmd)
  }
  consoleRunning.value = true
  consoleScroll()
  try {
    const r = await api.potatoConsole({
      name: cardName.value,
      session: consoleSession.value,
      command: cmd,
    })
    if (r.session) consoleSession.value = r.session
    consoleUser.value = r.user || consoleUser.value
    consoleCwd.value = r.cwd || consoleCwd.value
    consoleElevated.value = !!r.elevated
    if (r.output) consoleAppend('out', r.output)
    else if (r.success) consoleAppend('info', t('potato.console.noOutput'))
    if (r.error) consoleAppend('err', r.error)
    if (!r.elevated && r.message) consoleAppend('info', r.message)
  } catch (e) {
    consoleAppend('err', e instanceof Error ? e.message : String(e))
  } finally {
    consoleRunning.value = false
    consoleScroll()
  }
}

function consoleKey(e: KeyboardEvent): void {
  if (e.key === 'Enter' && !e.shiftKey) {
    e.preventDefault()
    void runConsoleCmd()
    return
  }
  if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
    const hist = consoleHistory.value
    if (hist.length === 0) return
    e.preventDefault()
    if (e.key === 'ArrowUp') {
      consoleHistIdx.value = consoleHistIdx.value < 0 ? hist.length - 1 : Math.max(0, consoleHistIdx.value - 1)
    } else {
      if (consoleHistIdx.value < 0) return
      consoleHistIdx.value += 1
      if (consoleHistIdx.value >= hist.length) {
        consoleHistIdx.value = -1
        consoleInput.value = ''
        return
      }
    }
    consoleInput.value = hist[consoleHistIdx.value] ?? ''
  }
}

function clearConsole(): void {
  consoleLines.value = []
  if (consoleUser.value) {
    consoleAppend('info', t('potato.console.ready', { user: consoleUser.value, cwd: consoleCwd.value || '?' }))
  }
}

/** 打开完整交互终端（已持久化时终端进程同样是 SYSTEM）。 */
async function openTerminal(card?: string): Promise<void> {
  const target = (card || cardName.value).trim()
  if (!target) return
  try {
    let c = cardByName(target)
    if (!c) {
      await loadConnections()
      c = cardByName(target)
    }
    if (!c) {
      toast.err(t('potato.console.openFailed'), t('potato.console.needCard', { name: target }))
      return
    }
    openSession(c.id, 'terminal')
    if (consoleCwd.value) requestTerminalCwd(target, consoleCwd.value)
  } catch (e) {
    toast.err(t('potato.console.openFailed'), e instanceof Error ? e.message : String(e))
  }
}

watch(
  consoleReady,
  (v) => {
    if (v) void initConsole()
    else resetConsole()
  },
  { immediate: true },
)

function saveOutput(): void {
  const text = job.value?.output
  if (!text) return
  void saveTextLocally(`potato-output-${cardName.value || 'target'}-${Date.now()}.txt`, text)
}

function copyText(value?: string): void {
  if (!value) return
  void navigator.clipboard
    .writeText(value)
    .then(() => toast.ok(t('potato.job.copied')))
    .catch(() => toast.err(t('common.failed')))
}

async function loadBindShell(): Promise<void> {
  try {
    const r = await api.bindShellList()
    bsSessions.value = r.sessions ?? []
  } catch {
    /* 框架接口不可用时静默：不阻塞提权主流程 */
  }
}

async function planBindShell(): Promise<void> {
  if (!cardName.value || bsPlanning.value) return
  bsPlanning.value = true
  bsError.value = ''
  bsPlan.value = null
  try {
    const r = await api.bindShellPlan({
      card: cardName.value,
      host: bsHost.value.trim(),
      port: Number(bsPort.value) || 0,
      exe: bsExe.value.trim(),
      command: bsCommand.value.trim(),
    })
    if (!r.success || !r.planned) {
      bsError.value = r.message || t('bind.planFailed')
      return
    }
    bsPlan.value = r.planned
    toast.ok(t('bind.planned'))
  } catch (e) {
    bsError.value = e instanceof Error ? e.message : String(e)
  } finally {
    bsPlanning.value = false
  }
}

watch(cardName, () => {
  stopTimers()
  probe.value = null
  probeErr.value = ''
  job.value = null
  jobTid.value = ''
  toolImportTid.value = ''
  execTid.value = ''
  pollErr.value = ''
  cleaned.value = false
  restoredMsg.value = ''
  elapsed.value = 0
  execResult.value = null
  resetConsole()
  aieCmd.value = ''
  aieResult.value = null
  aieTid.value = ''
  svcScanning.value = false
  svcScanErr.value = ''
  svcScanMsg.value = ''
  svcList.value = []
  svcSelected.value = ''
  svcCmd.value = ''
  svcResult.value = null
  svcTid.value = ''
  redirector.value = ''
  clsid.value = ''
  shellName.value = ''
  shellURL.value = ''
  shellDir.value = ''
  bsHost.value = ''
  bsPlan.value = null
  bsError.value = ''
  bsSessions.value = []
})

onActivated(() => {
  if (running.value) {
    startTicker()
    schedulePoll(500)
  }
})
onDeactivated(stopTimers)
onBeforeUnmount(stopTimers)
</script>

<template>
  <div class="flex h-full min-h-0 flex-col">
    <div class="flex h-10 shrink-0 items-center gap-2 border-b border-line px-3">
      <Flame class="size-3.5 text-ink-3" />
      <span class="text-[12px] font-medium">{{ t('potato.title') }}</span>
      <span class="flex-1" />
      <Badge v-if="env?.windows" tone="info">Windows<template v-if="env.build"> {{ env.build }}</template></Badge>
      <Badge v-if="env?.isSystem" tone="ok">SYSTEM</Badge>
      <Badge v-if="job" :tone="stageTone">{{ stageLabel }}</Badge>
      <Btn variant="ghost" size="sm" :loading="probing" :disabled="!cardName || running" @click="probeNow">
        <RefreshCw class="size-3" />{{ t('potato.probe') }}
      </Btn>
    </div>

    <div class="min-h-0 flex-1 overflow-auto p-3">
      <div v-if="!cardName" class="flex h-full items-center justify-center text-[12px] text-ink-3">
        {{ t('potato.pickCard') }}
      </div>

      <template v-else>
        <div v-if="probing && !probe" class="flex items-center gap-2 rounded-lg border border-line bg-app px-3 py-3 text-[12px] text-ink-2">
          <LoaderCircle class="size-4 anim-spin text-accent" />{{ t('potato.probing') }}
        </div>
        <p v-if="probeErr" class="mb-2 text-[11px] text-danger">{{ probeErr }}</p>

        <template v-if="probe">
          <div v-if="!env?.windows" class="rounded-lg border border-warn/40 bg-warn/10 px-3 py-3 text-[12px] text-warn">
            {{ t('potato.notWindows') }}
          </div>

          <template v-else>
            <!-- 环境 -->
            <div class="mb-3 rounded-lg border border-line bg-app p-3">
              <div class="mb-2 flex items-center gap-2">
                <ShieldAlert class="size-3.5 text-ink-3" />
                <span class="text-[11.5px] font-medium text-ink-2">{{ t('potato.envTitle') }}</span>
                <Badge :tone="privOK ? 'ok' : 'danger'">
                  {{ privOK ? (env.isSystem ? t('potato.env.system') : 'SeImpersonate / SeAssignPrimaryToken') : t('potato.needPriv') }}
                </Badge>
              </div>
              <dl class="grid grid-cols-2 gap-x-4 gap-y-1.5 text-[11.5px] md:grid-cols-3">
                <div class="min-w-0">
                  <dt class="text-ink-3">{{ t('potato.env.user') }}</dt>
                  <dd class="truncate font-mono text-ink" :title="env.user">{{ env.user || t('potato.env.unknown') }}</dd>
                </div>
                <div class="min-w-0">
                  <dt class="text-ink-3">{{ t('potato.env.build') }}</dt>
                  <dd class="truncate text-ink">{{ env.productName || env.os }}<template v-if="env.build"> · {{ env.build }}</template></dd>
                </div>
                <div class="min-w-0">
                  <dt class="text-ink-3">{{ t('potato.env.iis') }}</dt>
                  <dd class="truncate font-mono text-ink">{{ env.appPool || t('potato.env.iisNone') }}</dd>
                </div>
                <div>
                  <dt class="text-ink-3">{{ t('potato.env.spooler') }}</dt>
                  <dd :class="env.spooler ? 'text-ok' : 'text-ink-3'">{{ env.spooler ? t('potato.env.running') : t('potato.env.stopped') }}</dd>
                </div>
                <div>
                  <dt class="text-ink-3">{{ t('potato.env.dotnet') }}</dt>
                  <dd :class="env.dotNet4 ? 'text-ok' : 'text-ink-3'">{{ env.dotNet4 ? t('potato.env.installed') : t('potato.env.missing') }}</dd>
                </div>
                <div>
                  <dt class="text-ink-3">{{ t('potato.env.priv') }}</dt>
                  <dd class="text-ink">
                    <span :class="env.impersonate ? 'text-ok' : 'text-ink-3'">SeImpersonate</span>
                    <span class="text-ink-3"> / </span>
                    <span :class="env.assignPrimary ? 'text-ok' : 'text-ink-3'">SeAssignPrimaryToken</span>
                  </dd>
                </div>
              </dl>
              <ul v-if="env.messages?.length" class="mt-2 space-y-0.5 border-t border-line pt-2 text-[11px] text-ink-3">
                <li v-for="(m, i) in env.messages" :key="i">· {{ m }}</li>
              </ul>
            </div>

            <!-- 模式切换：Potato 工具链 / 配置类提权 -->
            <div class="mb-3 grid gap-2 md:grid-cols-2">
              <button
                type="button"
                class="rounded-lg border px-3 py-2 text-left transition-colors"
                :class="mode === 'potato' ? 'border-accent/60 bg-accent/10' : 'border-line bg-app hover:border-accent/30'"
                @click="mode = 'potato'"
              >
                <div class="flex items-center gap-2">
                  <Flame class="size-3.5 text-ink-3" />
                  <span class="text-[12px] font-medium text-ink">{{ t('potato.mode.potato') }}</span>
                </div>
                <p class="mt-0.5 text-[10.5px] text-ink-3">JuicyPotato / PrintSpoofer / GodPotato / SweetPotato</p>
              </button>
              <button
                type="button"
                class="rounded-lg border px-3 py-2 text-left transition-colors"
                :class="mode === 'config' ? 'border-accent/60 bg-accent/10' : 'border-line bg-app hover:border-accent/30'"
                @click="mode = 'config'"
              >
                <div class="flex items-center gap-2">
                  <ShieldAlert class="size-3.5 text-ink-3" />
                  <span class="text-[12px] font-medium text-ink">{{ t('potato.mode.config') }}</span>
                </div>
                <p class="mt-0.5 text-[10.5px] text-ink-3">AlwaysInstallElevated / {{ t('potato.svc.title') }}</p>
              </button>
            </div>

            <template v-if="mode === 'potato'">
            <!-- 任务运行/结果 -->
            <template v-if="job">
              <div class="mb-3 rounded-lg border border-line bg-app p-3">
                <div class="flex flex-wrap items-center gap-2">
                  <LoaderCircle v-if="running" class="size-4 anim-spin text-accent" />
                  <Check v-else-if="job.stage === 'done'" class="size-4 text-ok" />
                  <AlertTriangle v-else class="size-4 text-danger" />
                  <span class="text-[12px] font-medium">{{ stageLabel }}</span>
                  <Badge tone="muted">{{ t('potato.job.elapsed', { s: elapsed || job.elapsedSec || 0 }) }}</Badge>
                  <Badge v-if="job.tool" tone="info">{{ job.tool }}</Badge>
                  <span class="min-w-0 flex-1 truncate text-[11px] text-ink-3" :title="job.message">{{ job.message }}</span>
                  <Btn
                    v-if="!running && (job.persisted || isSystemUser(job.whoami))"
                    variant="outline"
                    size="sm"
                    @click="openTerminal()"
                  >
                    <Terminal class="size-3" />{{ t('potato.job.openTerminal') }}
                  </Btn>
                  <Btn v-if="!running" variant="outline" size="sm" @click="resetJob">
                    <RotateCcw class="size-3" />{{ t('potato.job.reset') }}
                  </Btn>
                  <Btn v-if="!running" variant="ghost" size="sm" :disabled="cleaned" @click="cleanup">
                    <Eraser class="size-3" />{{ cleaned ? t('potato.job.cleaned') : t('potato.job.cleanup') }}
                  </Btn>
                  <Btn
                    v-if="!running && job.persisted && job.originalIdentity"
                    variant="danger"
                    size="sm"
                    :loading="restoring"
                    @click="restore"
                  >
                    <RotateCcw class="size-3" />{{ t('potato.job.restore') }}
                  </Btn>
                </div>
                <p v-if="job.warning" class="mt-1.5 text-[11px] text-warn">{{ t('potato.job.warning') }}: {{ job.warning }}</p>
                <p v-if="job.stage === 'done' && canPersist && !job.persisted && !env.isSystem" class="mt-1.5 text-[11px] text-warn">
                  {{ t('potato.console.needPersistHint') }}
                </p>
                <div v-if="jobUploadInfo" class="mt-1.5 flex min-w-0 items-center gap-1.5">
                  <span class="shrink-0 text-[10.5px] text-ink-3">{{ jobUploadInfo.name }}</span>
                  <MiniBar :info="jobUploadInfo" bar-class="w-32" />
                </div>
                <p v-if="pollErr" class="mt-1 text-[11px] text-danger">{{ pollErr }}</p>
                <p v-if="running" class="mt-1 text-[11px] text-ink-3">{{ t('potato.job.runningHint') }}</p>
                <p v-if="restoredMsg" class="mt-1 text-[11px] text-ok">{{ restoredMsg }}</p>
              </div>

              <div v-if="job.stage === 'done' || job.whoami || job.newCard" class="mb-3 grid gap-2 lg:grid-cols-2">
                <div class="rounded-lg border border-line bg-app p-3">
                  <div class="mb-2 text-[11.5px] font-medium text-ink-2">{{ t('potato.job.whoami') }}</div>
                  <div class="flex items-center gap-2">
                    <Badge :tone="job.whoami && /system/i.test(job.whoami) ? 'ok' : 'muted'">
                      {{ job.whoami || t('potato.env.unknown') }}
                    </Badge>
                  </div>
                  <dl class="mt-2 space-y-1 text-[11.5px]">
                    <div class="flex gap-2">
                      <dt class="w-24 shrink-0 text-ink-3">{{ t('potato.job.appPool') }}</dt>
                      <dd class="min-w-0 truncate font-mono text-ink">{{ job.appPool || '-' }}</dd>
                    </div>
                    <div class="flex gap-2">
                      <dt class="w-24 shrink-0 text-ink-3">{{ t('potato.job.original') }}</dt>
                      <dd class="min-w-0 truncate font-mono text-ink">
                        {{ job.originalIdentity || '-' }}<template v-if="job.originalUser"> / {{ job.originalUser }}</template>
                      </dd>
                    </div>
                  </dl>
                </div>

                <div v-if="job.newCard" class="rounded-lg border border-ok/40 bg-ok/5 p-3">
                  <div class="mb-2 flex items-center gap-2">
                    <span class="text-[11.5px] font-medium text-ok">{{ t('potato.job.newCard') }}: {{ job.newCard }}</span>
                    <span class="flex-1" />
                    <Btn variant="outline" size="sm" @click="openTerminal(job.newCard)">
                      <Terminal class="size-3" />{{ t('potato.console.openTerminal') }}
                    </Btn>
                  </div>
                  <dl class="space-y-1 text-[11.5px]">
                    <div class="flex items-center gap-2">
                      <dt class="w-24 shrink-0 text-ink-3">{{ t('potato.job.newURL') }}</dt>
                      <dd class="min-w-0 flex-1 truncate font-mono text-ink" :title="job.newURL">{{ job.newURL }}</dd>
                      <Btn variant="ghost" size="sm" @click="copyText(job.newURL)"><Copy class="size-3" /></Btn>
                    </div>
                    <div v-if="job.newPassword" class="flex items-center gap-2">
                      <dt class="w-24 shrink-0 text-ink-3">{{ t('potato.job.newPwd') }}</dt>
                      <dd class="min-w-0 flex-1 truncate font-mono text-ink">{{ job.newPassword }}</dd>
                      <Btn variant="ghost" size="sm" @click="copyText(job.newPassword)"><Copy class="size-3" /></Btn>
                    </div>
                    <div v-if="job.newPath" class="flex gap-2">
                      <dt class="w-24 shrink-0 text-ink-3">{{ t('potato.job.newPath') }}</dt>
                      <dd class="min-w-0 flex-1 truncate font-mono text-ink-3" :title="job.newPath">{{ job.newPath }}</dd>
                    </div>
                  </dl>
                </div>
              </div>

              <div class="mb-3 rounded-lg border border-line bg-app">
                <div class="flex items-center gap-2 border-b border-line px-3 py-2">
                  <Terminal class="size-3.5 text-ink-3" />
                  <span class="text-[11.5px] font-medium text-ink-2">{{ t('potato.job.output') }}</span>
                  <span class="flex-1" />
                  <Btn variant="ghost" size="sm" :disabled="!job.output" @click="saveOutput()">
                    <Download class="size-3" />{{ t('saved.saveFile') }}
                  </Btn>
                  <Btn variant="ghost" size="sm" :disabled="!job.output" @click="copyText(job.output)">
                    <Copy class="size-3" />{{ t('potato.job.copy') }}
                  </Btn>
                </div>
                <pre v-if="job.output" class="max-h-72 overflow-auto bg-surface p-3 font-mono text-[11.5px] leading-[1.65] whitespace-pre-wrap text-ink">{{ job.output }}</pre>
                <div v-else class="bg-surface px-3 py-4 text-center text-[11.5px] text-ink-3">{{ t('potato.job.noOutput') }}</div>
              </div>
            </template>

            <!-- 配置区：只有没有任务时显示，避免和结果抢空间 -->
            <template v-else>
              <div class="mb-3 rounded-lg border border-line bg-app p-3">
                <div class="mb-2 flex items-center gap-2">
                  <Flame class="size-3.5 text-ink-3" />
                  <span class="text-[11.5px] font-medium text-ink-2">{{ t('potato.tools.title') }}</span>
                  <span class="flex-1" />
                  <Btn variant="outline" size="sm" :loading="uploadingTool" :disabled="!tool" @click="pickToolFile">
                    <Upload class="size-3" />{{ uploadingTool ? t('potato.tools.importing') : t('potato.tools.import') }}
                  </Btn>
                  <MiniBar v-if="toolImportInfo" :info="toolImportInfo" bar-class="w-24" />
                </div>
                <div class="grid gap-2 md:grid-cols-2">
                  <button
                    v-for="item in tools"
                    :key="item.id"
                    type="button"
                    class="rounded-lg border px-3 py-2 text-left transition-colors"
                    :class="tool === item.id ? 'border-accent/60 bg-accent/10' : 'border-line bg-surface hover:border-accent/30'"
                    @click="tool = item.id"
                  >
                    <div class="flex items-center gap-2">
                      <span class="text-[12px] font-medium text-ink">{{ item.name }}</span>
                      <Badge v-if="item.recommended" tone="accent">{{ t('potato.tools.recommended') }}</Badge>
                      <Badge v-if="!item.available" tone="warn">{{ t('potato.tools.unavailable') }}</Badge>
                      <span class="flex-1" />
                      <span v-if="item.size" class="text-[10.5px] text-ink-3">{{ formatBytes(item.size) }}</span>
                    </div>
                    <p class="mt-0.5 line-clamp-2 text-[11px] leading-snug text-ink-3">{{ item.description }}</p>
                    <p class="mt-1 font-mono text-[10.5px] text-ink-3">{{ item.exe }}</p>
                  </button>
                </div>
                <p v-if="selectedTool && !selectedTool.available" class="mt-2 text-[11px] text-warn">
                  {{ t('potato.tools.missingLocal', { exe: selectedTool.exe }) }}
                </p>
              </div>

              <div class="mb-3 rounded-lg border border-line bg-app p-3">
                <div class="mb-2 text-[11.5px] font-medium text-ink-2">{{ t('potato.opt.advanced') }}</div>
                <div class="grid gap-2 md:grid-cols-3">
                  <label class="block">
                    <span class="mb-1 block text-[10.5px] text-ink-3">{{ t('potato.opt.dir') }}</span>
                    <input
                      v-model="dir"
                      class="h-8 w-full rounded-md border border-line bg-surface px-2.5 font-mono text-[12px] outline-none placeholder:text-ink-3 focus:border-accent/50"
                      placeholder="C:/Windows/Temp"
                    />
                  </label>
                  <label class="block">
                    <span class="mb-1 block text-[10.5px] text-ink-3">{{ t('potato.opt.port') }}</span>
                    <input
                      v-model.number="listenPort"
                      type="number"
                      min="1"
                      max="65535"
                      class="h-8 w-full rounded-md border border-line bg-surface px-2.5 font-mono text-[12px] outline-none focus:border-accent/50"
                    />
                  </label>
                  <label v-if="selectedTool?.needsCLSID" class="block">
                    <span class="mb-1 block text-[10.5px] text-ink-3">{{ t('potato.opt.clsid') }}</span>
                    <input
                      v-model="clsid"
                      class="h-8 w-full rounded-md border border-line bg-surface px-2.5 font-mono text-[11px] outline-none placeholder:text-ink-3 focus:border-accent/50"
                      placeholder="{4991d34b-80a1-4291-83b6-3328366b9097}"
                    />
                  </label>
                  <label v-if="selectedTool?.needsRedirector" class="block md:col-span-2">
                    <span class="mb-1 block text-[10.5px] text-ink-3">{{ t('potato.opt.redirector') }}</span>
                    <input
                      v-model="redirector"
                      class="h-8 w-full rounded-md border border-line bg-surface px-2.5 font-mono text-[12px] outline-none placeholder:text-ink-3 focus:border-accent/50"
                      placeholder="10.0.0.5"
                    />
                    <span class="mt-1 block text-[10.5px] text-ink-3">
                      {{ t('potato.opt.redirectorHint', { port: listenPort }) }}
                    </span>
                  </label>
                </div>
                <p v-if="selectedTool?.needsCLSID" class="mt-1 text-[10.5px] text-ink-3">{{ t('potato.opt.clsidHint') }}</p>
              </div>

              <div class="mb-3 rounded-lg border border-line bg-app p-3">
                <div class="mb-2 text-[11.5px] font-medium text-ink-2">{{ t('potato.persist.title') }}</div>
                <label class="flex items-start gap-2 text-[11.5px] text-ink-2">
                  <input
                    v-model="persistIIS"
                    type="checkbox"
                    :disabled="!canPersist || env.isSystem"
                    class="mt-0.5 size-3.5 accent-[var(--accent)]"
                  />
                  <span>
                    {{ t('potato.persist.iis') }}
                    <span v-if="canPersist" class="block text-[10.5px] text-ink-3">{{ t('potato.persist.iisWarn') }}</span>
                    <span v-else class="block text-[10.5px] text-warn">{{ t('potato.persist.iisNo') }}</span>
                  </span>
                </label>
                <label class="mt-2 flex items-start gap-2 text-[11.5px] text-ink-2">
                  <input
                    v-model="createShell"
                    type="checkbox"
                    :disabled="!canCreate"
                    class="mt-0.5 size-3.5 accent-[var(--accent)]"
                  />
                  <span>
                    {{ t('potato.persist.create') }}
                    <span class="block text-[10.5px] text-ink-3">{{ t('potato.persist.createHint') }}</span>
                  </span>
                </label>
                <div v-if="createShell" class="mt-2 grid gap-2 md:grid-cols-2">
                  <label class="block">
                    <span class="mb-1 block text-[10.5px] text-ink-3">{{ t('potato.persist.name') }}</span>
                    <input
                      v-model="shellName"
                      class="h-8 w-full rounded-md border border-line bg-surface px-2.5 font-mono text-[12px] outline-none placeholder:text-ink-3 focus:border-accent/50"
                      :placeholder="`${cardName}_system`"
                    />
                  </label>
                  <label class="block">
                    <span class="mb-1 block text-[10.5px] text-ink-3">{{ t('potato.persist.dir') }}</span>
                    <input
                      v-model="shellDir"
                      class="h-8 w-full rounded-md border border-line bg-surface px-2.5 font-mono text-[12px] outline-none placeholder:text-ink-3 focus:border-accent/50"
                      :placeholder="webRoot || 'C:/inetpub/wwwroot'"
                    />
                  </label>
                  <label class="block md:col-span-2">
                    <span class="mb-1 block text-[10.5px] text-ink-3">{{ t('potato.persist.url') }}</span>
                    <input
                      v-model="shellURL"
                      class="h-8 w-full rounded-md border border-line bg-surface px-2.5 font-mono text-[12px] outline-none placeholder:text-ink-3 focus:border-accent/50"
                      placeholder="http://host/path/shell.aspx"
                    />
                    <span class="mt-1 block text-[10.5px] text-ink-3">{{ t('potato.persist.urlHint') }}</span>
                  </label>
                </div>
              </div>

              <div class="mb-3 flex flex-wrap items-center gap-2">
                <Btn variant="primary" size="md" :loading="starting" :disabled="!!startBlocked || running" @click="start">
                  <Play class="size-3.5" />{{ starting ? t('potato.starting') : t('potato.start') }}
                </Btn>
                <span v-if="startBlocked" class="text-[11px] text-warn">{{ t(startBlocked) }}</span>
              </div>

            </template>
            </template>

            <!-- 配置类提权：AlwaysInstallElevated / 服务 ACL 滥用 -->
            <template v-if="mode === 'config'">
              <p class="mb-2 text-[10.5px] leading-relaxed text-ink-3">{{ t('potato.config.hint') }}</p>

              <div class="mb-3 rounded-lg border border-line bg-app p-3">
                <div class="mb-2 flex flex-wrap items-center gap-2">
                  <ShieldAlert class="size-3.5 text-ink-3" />
                  <span class="text-[11.5px] font-medium text-ink-2">{{ t('potato.aie.title') }}</span>
                  <Badge :tone="env.alwaysInstallElevated ? 'ok' : 'muted'">
                    {{ env.alwaysInstallElevated ? t('potato.aie.enabled') : t('potato.aie.disabled') }}
                  </Badge>
                  <span class="flex-1" />
                  <MiniBar v-if="aieUploadInfo" :info="aieUploadInfo" bar-class="w-24" />
                </div>
                <p class="text-[10.5px] leading-relaxed text-ink-3">{{ t('potato.aie.hint') }}</p>
                <p v-if="!env.alwaysInstallElevated" class="mt-1 text-[10.5px] text-warn">{{ t('potato.aie.disabledHint') }}</p>
                <div class="mt-2 flex gap-2">
                  <input
                    v-model="aieCmd"
                    class="h-8 min-w-0 flex-1 rounded-md border border-line bg-surface px-2.5 font-mono text-[12px] outline-none placeholder:text-ink-3 focus:border-accent/50"
                    :placeholder="t('potato.aie.cmdPlaceholder')"
                    :disabled="aieRunning"
                    @keyup.enter="runAie"
                  />
                  <Btn
                    variant="primary"
                    size="sm"
                    :loading="aieRunning"
                    :disabled="!env.alwaysInstallElevated || aieRunning || svcRunning || svcScanning"
                    @click="runAie"
                  >
                    <Play class="size-3" />{{ aieRunning ? t('potato.aie.running') : t('potato.aie.run') }}
                  </Btn>
                </div>
                <div v-if="aieResult" class="mt-2 rounded-md border border-line bg-surface p-2">
                  <div class="mb-1 flex flex-wrap items-center gap-2">
                    <Badge :tone="aieResult.success ? 'ok' : 'danger'">
                      {{ aieResult.success ? t('potato.aie.success') : t('potato.aie.failed') }}
                    </Badge>
                    <span class="font-mono text-[11px] text-ink-2">{{ aieResult.whoami }}</span>
                  </div>
                  <pre v-if="aieResult.output" class="max-h-56 overflow-auto font-mono text-[11px] whitespace-pre-wrap text-ink">{{ aieResult.output }}</pre>
                  <p v-else-if="aieResult.message" class="text-[11px] text-ink-3">{{ aieResult.message }}</p>
                  <p v-else class="text-[11px] text-ink-3">{{ t('potato.job.noOutput') }}</p>
                </div>
              </div>

              <div class="mb-3 rounded-lg border border-line bg-app p-3">
                <div class="mb-2 flex flex-wrap items-center gap-2">
                  <ListChecks class="size-3.5 text-ink-3" />
                  <span class="text-[11.5px] font-medium text-ink-2">{{ t('potato.svc.title') }}</span>
                  <Badge v-if="svcList.length" tone="info">{{ t('potato.svc.count', { n: svcList.length }) }}</Badge>
                  <span class="flex-1" />
                  <MiniBar v-if="svcUploadInfo" :info="svcUploadInfo" bar-class="w-24" />
                  <Btn
                    variant="outline"
                    size="sm"
                    :loading="svcScanning"
                    :disabled="svcScanning || svcRunning || aieRunning"
                    @click="scanServices"
                  >
                    <RefreshCw class="size-3" />{{ svcScanning ? t('potato.svc.scanning') : t('potato.svc.scan') }}
                  </Btn>
                </div>
                <p class="text-[10.5px] leading-relaxed text-ink-3">{{ t('potato.svc.scanHint') }}</p>
                <p class="mt-1 rounded-md border border-warn/30 bg-warn/10 px-2 py-1.5 text-[10.5px] leading-relaxed text-warn">
                  {{ t('potato.svc.warn') }}
                </p>
                <p v-if="svcScanErr" class="mt-1.5 text-[11px] text-danger">{{ svcScanErr }}</p>
                <p v-else-if="svcScanMsg" class="mt-1.5 text-[11px] text-ink-3">{{ svcScanMsg }}</p>

                <div v-if="svcList.length" class="mt-2 max-h-64 overflow-auto rounded-md border border-line">
                  <button
                    v-for="c in svcList"
                    :key="c.name"
                    type="button"
                    class="flex w-full flex-col gap-1 border-b border-line px-2.5 py-2 text-left transition-colors last:border-b-0"
                    :class="[svcSelected === c.name ? 'bg-accent/10' : 'hover:bg-surface', c.blocked ? 'opacity-50' : '']"
                    :disabled="c.blocked || svcRunning"
                    @click="svcSelected = c.name"
                  >
                    <div class="flex flex-wrap items-center gap-1.5">
                      <span class="font-mono text-[11.5px] text-ink">{{ c.name }}</span>
                      <Badge v-if="c.recommended" tone="accent">{{ t('potato.tools.recommended') }}</Badge>
                      <Badge v-if="c.blocked" tone="warn">{{ svcBlockText(c) }}</Badge>
                      <span class="flex-1" />
                      <span class="text-[10.5px] text-ink-3">{{ c.state }} · {{ c.startMode }}</span>
                    </div>
                    <div class="flex min-w-0 flex-wrap items-center gap-2 text-[10.5px] text-ink-3">
                      <span class="max-w-[240px] truncate font-mono" :title="c.account">{{ c.account || '-' }}</span>
                      <span>·</span>
                      <span>{{ t('potato.svc.rights') }}:</span>
                      <span :class="c.canChange ? 'text-ok' : 'text-ink-3'">{{ t('potato.svc.right.change') }}</span>
                      <span :class="c.canStart ? 'text-ok' : 'text-ink-3'">{{ t('potato.svc.right.start') }}</span>
                      <span :class="c.canStop ? 'text-ok' : 'text-ink-3'">{{ t('potato.svc.right.stop') }}</span>
                    </div>
                  </button>
                </div>

                <div v-if="selectedService" class="mt-2">
                  <div class="mb-1 flex min-w-0 items-center gap-2 text-[10.5px] text-ink-3">
                    <span class="shrink-0">{{ t('potato.svc.pick') }}: <span class="font-mono text-ink">{{ selectedService.name }}</span></span>
                    <span class="min-w-0 flex-1 truncate font-mono" :title="selectedService.binPath">{{ selectedService.binPath }}</span>
                  </div>
                  <div class="flex gap-2">
                    <input
                      v-model="svcCmd"
                      class="h-8 min-w-0 flex-1 rounded-md border border-line bg-surface px-2.5 font-mono text-[12px] outline-none placeholder:text-ink-3 focus:border-accent/50"
                      :placeholder="t('potato.svc.cmdPlaceholder')"
                      :disabled="svcRunning"
                      @keyup.enter="runService"
                    />
                    <Btn
                      variant="primary"
                      size="sm"
                      :loading="svcRunning"
                      :disabled="!svcRunnable || svcRunning || aieRunning || svcScanning"
                      @click="runService"
                    >
                      <Play class="size-3" />{{ svcRunning ? t('potato.svc.running') : t('potato.svc.run') }}
                    </Btn>
                  </div>
                </div>

                <div v-if="svcResult" class="mt-2 rounded-md border border-line bg-surface p-2">
                  <div class="mb-1 flex flex-wrap items-center gap-2">
                    <Badge :tone="svcResult.success ? 'ok' : 'danger'">
                      {{ svcResult.success ? t('potato.svc.success') : t('potato.svc.failed') }}
                    </Badge>
                    <Badge :tone="svcResult.restored ? 'ok' : 'warn'">
                      {{ svcResult.restored ? t('potato.svc.restored') : t('potato.svc.restoreUnknown') }}
                    </Badge>
                    <span class="font-mono text-[11px] text-ink-2">{{ svcResult.whoami }}</span>
                  </div>
                  <div v-if="svcResult.originalBinPath" class="mb-1 text-[10.5px] text-ink-3">
                    {{ t('potato.svc.original') }}: <span class="break-all font-mono">{{ svcResult.originalBinPath }}</span>
                  </div>
                  <pre v-if="svcResult.output" class="max-h-56 overflow-auto font-mono text-[11px] whitespace-pre-wrap text-ink">{{ svcResult.output }}</pre>
                  <p v-else-if="svcResult.message" class="text-[11px] text-ink-3">{{ svcResult.message }}</p>
                  <p v-else class="text-[11px] text-ink-3">{{ t('potato.job.noOutput') }}</p>
                </div>
              </div>
            </template>

            <!-- 持续 SYSTEM 控制台：已提权（应用池持久化 / 本来就是 SYSTEM）时显示 -->
            <div v-if="consoleReady" class="mb-3 rounded-lg border border-ok/40 bg-ok/5">
              <div class="flex flex-wrap items-center gap-2 border-b border-ok/20 px-3 py-2">
                <Terminal class="size-3.5 text-ok" />
                <span class="text-[11.5px] font-medium text-ink-2">{{ t('potato.console.title') }}</span>
                <Badge :tone="consoleElevated ? 'ok' : 'warn'">
                  {{ consoleElevated ? 'SYSTEM' : t('potato.console.notSystem') }}
                </Badge>
                <span
                  v-if="consoleUser"
                  class="min-w-0 max-w-[220px] truncate font-mono text-[10.5px] text-ink-3"
                  :title="consoleUser"
                >{{ consoleUser }}</span>
                <span class="flex-1" />
                <Btn variant="outline" size="sm" :disabled="!consoleSession" @click="openTerminal()">
                  <Terminal class="size-3" />{{ t('potato.console.openTerminal') }}
                </Btn>
                <Btn variant="ghost" size="sm" :loading="consoleStarting" :disabled="consoleRunning" @click="initConsole(true)">
                  <RefreshCw class="size-3" />{{ t('potato.console.reconnect') }}
                </Btn>
                <Btn variant="ghost" size="sm" :disabled="consoleRunning || consoleStarting" @click="clearConsole">
                  <Eraser class="size-3" />{{ t('potato.console.clear') }}
                </Btn>
              </div>
              <p class="border-b border-ok/20 px-3 py-1.5 text-[10.5px] text-ink-3">{{ t('potato.console.hint') }}</p>
              <div ref="consoleBox" class="max-h-80 min-h-28 overflow-auto bg-surface px-3 py-2 font-mono text-[11.5px] leading-[1.65]">
                <div v-if="consoleStarting && consoleLines.length === 0" class="flex items-center gap-2 text-ink-3">
                  <LoaderCircle class="size-3.5 anim-spin" />{{ t('potato.console.connecting') }}
                </div>
                <template v-for="(line, i) in consoleLines" :key="i">
                  <div v-if="line.kind === 'cmd'" class="whitespace-pre-wrap text-accent">
                    <span class="select-none text-ink-3">{{ consoleCwd || '>' }}&gt; </span>{{ line.text }}
                  </div>
                  <div
                    v-else
                    class="whitespace-pre-wrap"
                    :class="line.kind === 'err' ? 'text-danger' : line.kind === 'info' ? 'text-ink-3' : 'text-ink'"
                  >{{ line.text }}</div>
                </template>
                <div v-if="consoleRunning" class="flex items-center gap-2 text-ink-3">
                  <LoaderCircle class="size-3 anim-spin" />{{ t('potato.console.running') }}
                </div>
              </div>
              <div class="flex gap-2 border-t border-ok/20 p-2">
                <span class="my-auto shrink-0 select-none font-mono text-[11px] text-ok">&gt;</span>
                <input
                  v-model="consoleInput"
                  class="h-8 min-w-0 flex-1 rounded-md border border-line bg-surface px-2.5 font-mono text-[12px] outline-none placeholder:text-ink-3 focus:border-accent/50"
                  :placeholder="t('potato.console.placeholder')"
                  :disabled="consoleStarting || consoleRunning"
                  @keydown="consoleKey"
                />
                <Btn
                  variant="primary"
                  size="sm"
                  :loading="consoleRunning"
                  :disabled="consoleStarting || !consoleInput.trim()"
                  @click="runConsoleCmd"
                >
                  <Play class="size-3" />{{ consoleRunning ? t('potato.console.running') : t('potato.console.run') }}
                </Btn>
              </div>
              <p v-if="!consoleElevated && !consoleStarting" class="px-3 pb-2 text-[10.5px] text-warn">
                {{ t('potato.console.notElevated', { user: consoleUser || '?' }) }}
              </p>
            </div>

            <!-- 单次高权限命令：每次重新拉起Potato 工具，作为未持久化 / 临时操作的后备 -->
            <div v-if="mode === 'potato'" class="mb-3 rounded-lg border border-line bg-app p-3">
              <div class="mb-1.5 flex items-center gap-2">
                <Terminal class="size-3.5 text-ink-3" />
                <span class="text-[11.5px] font-medium text-ink-2">{{ t('potato.exec.title') }}</span>
              </div>
              <p class="mb-2 text-[10.5px] text-ink-3">{{ t('potato.exec.hint') }}</p>
              <div class="flex gap-2">
                <input
                  v-model="execCmd"
                  class="h-8 min-w-0 flex-1 rounded-md border border-line bg-surface px-2.5 font-mono text-[12px] outline-none placeholder:text-ink-3 focus:border-accent/50"
                  :placeholder="t('potato.exec.placeholder')"
                  @keyup.enter="runExec"
                />
                <Btn variant="outline" size="sm" :loading="execRunning" :disabled="!!startBlocked" @click="runExec">
                  <Play class="size-3" />{{ execRunning ? t('potato.exec.running') : t('potato.exec.run') }}
                </Btn>
              </div>
              <div v-if="execUploadInfo" class="mt-1.5 flex min-w-0 items-center gap-1.5">
                <span class="shrink-0 text-[10.5px] text-ink-3">{{ execUploadInfo.name }}</span>
                <MiniBar :info="execUploadInfo" bar-class="w-32" />
              </div>
              <div v-if="execResult" class="mt-2 rounded-md border border-line bg-surface p-2">
                <div class="mb-1 flex items-center gap-2">
                  <Badge :tone="execResult.success ? 'ok' : 'danger'">
                    {{ execResult.success ? t('potato.exec.success') : t('potato.exec.failed') }}
                  </Badge>
                  <span class="font-mono text-[11px] text-ink-2">{{ execResult.whoami }}</span>
                </div>
                <pre v-if="execResult.output" class="max-h-48 overflow-auto font-mono text-[11px] whitespace-pre-wrap text-ink">{{ execResult.output }}</pre>
                <p v-else class="text-[11px] text-ink-3">{{ t('potato.job.noOutput') }}</p>
              </div>
            </div>

            <!-- Bind Shell 框架：暂时隐藏（后续联调通过后再放出） -->
            <div v-if="bindShellVisible && mode === 'potato'" class="mt-3 rounded-lg border border-line bg-app">
              <button
                type="button"
                class="flex w-full items-center gap-2 px-3 py-2 text-left"
                @click="bsOpen = !bsOpen"
              >
                <PlugZap class="size-3.5 text-ink-3" />
                <span class="text-[11.5px] font-medium text-ink-2">{{ t('bind.title') }}</span>
                <Badge tone="warn">{{ t('bind.badge') }}</Badge>
                <span class="flex-1" />
                <ChevronUp v-if="bsOpen" class="size-3.5 text-ink-3" />
                <ChevronDown v-else class="size-3.5 text-ink-3" />
              </button>
              <div v-if="bsOpen" class="border-t border-line px-3 py-2.5">
                <p class="mb-2 rounded-md border border-warn/30 bg-warn/10 px-2 py-1.5 text-[10.5px] leading-relaxed text-warn">
                  {{ t('bind.warn') }}
                </p>
                <div class="grid gap-2 md:grid-cols-4">
                  <label class="block">
                    <span class="mb-1 block text-[10.5px] text-ink-3">{{ t('bind.host') }}</span>
                    <input
                      v-model="bsHost"
                      class="h-8 w-full rounded-md border border-line bg-surface px-2.5 font-mono text-[12px] outline-none placeholder:text-ink-3 focus:border-accent/50"
                      placeholder="10.0.0.5"
                    />
                  </label>
                  <label class="block">
                    <span class="mb-1 block text-[10.5px] text-ink-3">{{ t('bind.port') }}</span>
                    <input
                      v-model.number="bsPort"
                      type="number"
                      min="1"
                      max="65535"
                      class="h-8 w-full rounded-md border border-line bg-surface px-2.5 font-mono text-[12px] outline-none focus:border-accent/50"
                    />
                  </label>
                  <label class="block">
                    <span class="mb-1 block text-[10.5px] text-ink-3">{{ t('bind.exe') }}</span>
                    <input
                      v-model="bsExe"
                      class="h-8 w-full rounded-md border border-line bg-surface px-2.5 font-mono text-[12px] outline-none placeholder:text-ink-3 focus:border-accent/50"
                    />
                  </label>
                  <label class="block">
                    <span class="mb-1 block text-[10.5px] text-ink-3">{{ t('bind.command') }}</span>
                    <input
                      v-model="bsCommand"
                      class="h-8 w-full rounded-md border border-line bg-surface px-2.5 font-mono text-[12px] outline-none placeholder:text-ink-3 focus:border-accent/50"
                    />
                  </label>
                </div>
                <p class="mt-1 text-[10.5px] text-ink-3">{{ t('bind.exeHint') }}</p>
                <div class="mt-2 flex flex-wrap items-center gap-2">
                  <Btn variant="outline" size="sm" :loading="bsPlanning" @click="planBindShell">
                    <ListChecks class="size-3" />{{ bsPlanning ? t('bind.planning') : t('bind.plan') }}
                  </Btn>
                  <Btn variant="primary" size="sm" disabled :title="t('bind.locked')">
                    <Lock class="size-3" />{{ t('bind.start') }}
                  </Btn>
                  <Badge tone="muted">{{ t('bind.disabled') }}</Badge>
                  <span class="flex-1" />
                  <Btn variant="ghost" size="sm" @click="loadBindShell">
                    <RefreshCw class="size-3" />{{ t('bind.refresh') }}
                  </Btn>
                </div>
                <p v-if="bsError" class="mt-1.5 text-[11px] text-danger">{{ bsError }}</p>
                <div v-if="bsPlan" class="mt-2 rounded-md border border-line bg-surface p-2">
                  <div class="flex flex-wrap items-center gap-2 text-[11px]">
                    <Badge :tone="bsPlan.enabled ? 'ok' : 'muted'">
                      {{ bsPlan.enabled ? t('bind.enabled') : t('bind.disabled') }}
                    </Badge>
                    <span class="font-mono text-ink">{{ bsPlan.host }}:{{ bsPlan.port }}</span>
                    <span class="text-ink-3">·</span>
                    <span class="font-mono text-ink">{{ bsPlan.exe }}</span>
                    <span class="text-ink-3">·</span>
                    <span class="font-mono text-ink">{{ bsPlan.command }}</span>
                  </div>
                  <ul class="mt-1.5 space-y-0.5 text-[10.5px] leading-relaxed text-ink-3">
                    <li v-for="w in bsPlan.warnings" :key="w.code">· {{ w.message }}</li>
                  </ul>
                </div>
                <div class="mt-2 text-[10.5px] text-ink-3">
                  {{ t('bind.sessions') }}:
                  <span v-if="bsSessions.length === 0">{{ t('bind.noSessions') }}</span>
                  <span v-else>{{ bsSessions.length }}</span>
                </div>
                <p class="mt-1 text-[10.5px] leading-relaxed text-danger">{{ t('bind.danger') }}</p>
              </div>
            </div>
          </template>
        </template>
      </template>
    </div>
  </div>
</template>
