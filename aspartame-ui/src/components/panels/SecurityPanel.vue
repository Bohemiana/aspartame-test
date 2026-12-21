<script setup lang="ts">
/**
 * 安全信息页（Stage 7）：杀软识别（auto.json 特征库）/ 进程列表（杀软标记）/ 网络连接（netstat）。
 * 与 GUI 详情窗的"杀软识别 / 进程列表 / 网络连接"三个模块对齐，合并为一个页签下的三个子页。
 */
import { Bug, Copy, Cpu, Download, ShieldAlert, Wifi, X } from '@lucide/vue'
import { computed, ref, watch } from 'vue'

import { useAutoRun } from '../../composables/useAutoRun'
import { pickLocalFile } from '../../composables/useLocalFilePicker'
import { useToast } from '../../composables/useToast'
import { api } from '../../lib/api'
import { formatBytes } from '../../lib/format'
import { t, locale } from '../../lib/i18n'
import { saveTextLocally } from '../../lib/saveLocal'
import { beginTransfer, transferById } from '../../lib/transfers'
import type {
  AVDetectResult,
  BypassAsset,
  BypassBatchItem,
  BypassExecResult,
  BypassMethod,
  BypassProbeResult,
  NetstatResult,
  NetstatSection,
  ProcessItem,
  ProcessListResult,
  TabKey,
} from '../../lib/types'
import { refreshCreatedCard, selectedCard, setBypassStatus } from '../../store'
import Badge from '../ui/Badge.vue'
import AppSelect from '../ui/AppSelect.vue'
import Btn from '../ui/Btn.vue'
import MiniBar from '../ui/MiniBar.vue'

const toast = useToast()
const cardName = computed(() => selectedCard.value?.name ?? '')
const cardType = computed(() => (selectedCard.value?.type ?? '').toUpperCase())

type SubTab = 'av' | 'process' | 'netstat' | 'bypass'
const props = defineProps<{ section?: SubTab }>()

// 拆成独立页签后，每个实例固定一个 section；保留默认值便于旧入口/测试。
const sub = computed<SubTab>(() => props.section ?? 'av')
const sectionTabs: Record<SubTab, TabKey> = {
  av: 'sec-av',
  process: 'sec-process',
  netstat: 'sec-netstat',
  bypass: 'sec-bypass',
}

// ---- 杀软识别 ----
const avLoading = ref(false)
const avRes = ref<AVDetectResult | null>(null)

async function runAV(): Promise<void> {
  if (!cardName.value || avLoading.value) return
  avLoading.value = true
  try {
    avRes.value = await api.avDetect(cardName.value)
  } finally {
    avLoading.value = false
  }
}

// TS12：复制选中/全部（TSV 带表头，对齐 Java AVPanel 的复制实现）
function copyTsv(headers: string[], rows: string[][]): void {
  const tsv = [headers.join('\t'), ...rows.map((r) => r.join('\t'))].join('\n')
  void navigator.clipboard.writeText(tsv).then(() => toast.ok(t('sec.toast.copied'), t('sec.toast.copiedBody')))
}

function copyAV(): void {
  const detected = avRes.value?.detected ?? []
  if (!detected.length) return
  copyTsv(
    [t('sec.col.avName'), t('sec.col.avProcs'), 'URL'],
    detected.map((a) => [a.name, (a.processes ?? []).join(', '), a.url ?? '']),
  )
}

// ---- 进程列表 ----
const procLoading = ref(false)
const procRes = ref<ProcessListResult | null>(null)
const procFilter = ref('')

const filteredProcs = computed(() => {
  const list = procRes.value?.processes ?? []
  const q = procFilter.value.trim().toLowerCase()
  if (!q) return list
  return list.filter(
    (p) =>
      p.name.toLowerCase().includes(q) ||
      (p.displayName ?? '').toLowerCase().includes(q) ||
      (p.displayNameEn ?? '').toLowerCase().includes(q) ||
      (p.antivirusName ?? '').toLowerCase().includes(q),
  )
})

function procDisplayName(p: ProcessItem): string {
  return locale.value === 'en' ? p.displayNameEn || p.name : p.displayName || p.name
}

function procRowClass(p: ProcessItem): string {
  if (p.isAV || p.tag === 'red') return 'bg-danger/12 text-danger'
  if (p.tag === 'yellow') return 'bg-warn/12 text-warn'
  if (p.tag === 'blue') return 'bg-info/10 text-info'
  return ''
}

async function runProcess(): Promise<void> {
  if (!cardName.value || procLoading.value) return
  procLoading.value = true
  try {
    procRes.value = await api.processList(cardName.value)
  } finally {
    procLoading.value = false
  }
}

// TS12：进程表复制（TSV 带表头）
function copyProcs(): void {
  const list = filteredProcs.value
  if (!list.length) return
  copyTsv(
    [t('sec.col.pid'), t('sec.col.procName'), t('sec.col.displayName'), t('sec.col.tag')],
    list.map((p) => [p.pid, p.name, procDisplayName(p), p.isAV ? (p.antivirusName ?? 'AV') : (p.tag ?? '')]),
  )
}

// ---- 网络连接 ----
const nsLoading = ref(false)
const nsRes = ref<NetstatResult | null>(null)
const nsFilter = ref('')

const nsSections = computed<NetstatSection[]>(() => {
  const res = nsRes.value
  if (!res) return []
  let sections = res.sections ?? []
  if (!sections.length) {
    // 兼容旧服务端：按 Java 文本标题拆分。
    const parsed: NetstatSection[] = []
    let current: NetstatSection | null = null
    for (const line of (res.output ?? '').split('\n')) {
      const m = line.match(/^=+\s*(.*?)\s*=+$/)
      if (m) {
        current = { title: m[1], output: '' }
        parsed.push(current)
      } else if (current) {
        current.output = current.output ? `${current.output}\n${line}` : line
      }
    }
    sections = parsed
  }
  const q = nsFilter.value.trim().toLowerCase()
  return sections
    .map((s) => {
      const lines = s.output.split('\n')
      return { ...s, output: (q ? lines.filter((l) => l.toLowerCase().includes(q)) : lines).join('\n').trim() }
    })
    .filter((s) => !q || s.output !== '' || s.title.toLowerCase().includes(q))
})

async function runNetstat(): Promise<void> {
  if (!cardName.value || nsLoading.value) return
  nsLoading.value = true
  try {
    nsRes.value = await api.netstat(cardName.value)
  } finally {
    nsLoading.value = false
  }
}

// ---- PHP disable_functions 绕过 ----
const bpProbing = ref(false)
const bpProbe = ref<BypassProbeResult | null>(null)
const bpMethods = ref<BypassMethod[]>([])
const bpMethod = ref('')
const bpCmd = ref('id')
const bpExecing = ref(false)
const bpExec = ref<BypassExecResult | null>(null)
const bpExecTid = ref('')
const bpExecInfo = computed(() => {
  const info = transferById(bpExecTid.value)
  return info && info.state === 'active' ? info : null
})

// .so 下载只使用顶部「代理」页签的全局代理；没有配置就直连。
const soProxy = ref('')
// 终端最近一次自动绕过成功的手法（由 /api/php-bypass/probe 返回）。
const bpAutoMethod = ref('')

// 每次切换卡片递增：在途请求回来后发现代数/卡片已变则直接丢弃，
// 避免上一个 webshell 的探测/批量/执行结果串到当前卡片。
let bpGen = 0

/** 切换 webshell 时清空绕过模块状态；手法目录与本地 .so 缓存是全局的，保留。 */
function resetBypassState(): void {
  bpGen++
  bpProbe.value = null
  bpExec.value = null
  bpBatchResults.value = []
  bpBatchPassed.value = 0
  bpMethod.value = ''
  bpAutoMethod.value = ''
  bpCmd.value = 'id'
  bpCreateOpen.value = false
  bpProbing.value = false
  bpBatching.value = false
  bpExecing.value = false
  bpResetCompletion()
}

watch(cardName, resetBypassState)

const bpMethodOptions = computed<BypassMethod[]>(() =>
  bpProbe.value?.success && bpProbe.value.availableMethods?.length
    ? bpProbe.value.availableMethods
    : bpMethods.value,
)

async function loadBypassMethods(): Promise<void> {
  if (bpMethods.value.length > 0) return
  try {
    const r = await api.bypassMethods()
    if (r.success) bpMethods.value = r.methods
  } catch {
    /* 保持为空，等探测结果 */
  }
}

watch(
  sub,
  (v) => {
    if (v !== 'bypass') return
    if (bpMethods.value.length === 0) void loadBypassMethods()
    // 不再进入页签就静默下载第三方 .so：只在用户点「批量测试」或
    // 「准备 LD_PRELOAD .so」时下载，避免代理未配置时卡住/报错。
    void loadBypassAssets()
    void loadSOProxy()
  },
  { immediate: true },
)

/** .so 从本机下载，代理使用顶部「代理」页签里的全局设置（不是目标卡片代理）。 */
async function loadSOProxy(): Promise<void> {
  try {
    const st = await api.settings()
    if (st.proxy_enabled && st.proxy_host) {
      const port = st.proxy_port?.trim()
      soProxy.value = port ? `${st.proxy_host.trim()}:${port}` : st.proxy_host.trim()
    } else {
      soProxy.value = ''
    }
  } catch {
    /* 离线/未配置：直连 */
  }
}

// GL7：子页激活/切换卡片自动执行对应检测（对齐 Java 详情窗 AV/进程/网络连接按钮的 autoRunCheck；
// bypass 不自动探测；失败静默、按钮可重试）
function autoRunSub(): void {
  if (sub.value === 'av') void runAV()
  else if (sub.value === 'process') void runProcess()
  else if (sub.value === 'netstat') void runNetstat()
}

useAutoRun(sectionTabs[sub.value], autoRunSub, () => sub.value)

async function runBypassProbe(): Promise<void> {
  const name = cardName.value
  if (!name || bpProbing.value) return
  const gen = bpGen
  bpProbing.value = true
  try {
    const r = await api.bypassProbe(name)
    if (gen !== bpGen || cardName.value !== name) return
    bpProbe.value = r
    bpAutoMethod.value = r.autoBypassMethod ?? ''
    bpExec.value = null
    if (r.autoBypassMethod) {
      const label =
        [...(r.methods ?? []), ...bpMethods.value].find((m) => m.id === r.autoBypassMethod)?.label ||
        r.autoBypassMethod
      setBypassStatus(name, { method: r.autoBypassMethod, label, auto: true })
    }
  } finally {
    if (gen === bpGen) bpProbing.value = false
  }
}

async function runBypassExec(): Promise<void> {
  const name = cardName.value
  if (!name || bpExecing.value || !bpCmd.value.trim()) return
  // 只有已验证可执行的手法才允许下发命令。
  if (!bpVerifiedOptions.value.some((m) => m.id === bpMethod.value)) return
  const gen = bpGen
  bpExecing.value = true
  bpExecTid.value = beginTransfer('up')
  try {
    const r = await api.bypassExec(name, bpCmd.value, bpMethod.value, bpExecTid.value)
    if (gen !== bpGen || cardName.value !== name) return
    bpExec.value = r
    // RB13：空结果 → 提示切换方式（后端已尝试回退直接执行）
    if (r.success && r.empty) {
      toast.info(t('sec.bypassEmpty'), r.message ?? '')
    } else if (r.success && r.fallback) {
      toast.ok(t('sec.bypassFallback'), r.fallback)
    }
  } finally {
    if (gen === bpGen) {
      bpExecing.value = false
      bpExecTid.value = ''
    }
  }
}

// ---- 执行命令的 Tab 补全（服务端按当前手法在目标上探测命令/文件） ----
const bpCands = ref<string[]>([])
const bpCandIdx = ref(0)
const bpCandPrefix = ref('')
const bpCompPending = ref(false)

function bpTokenStart(s: string): number {
  let i = s.length
  while (i > 0 && !/\s/.test(s.charAt(i - 1))) i--
  return i
}

function bpResetCompletion(): void {
  bpCands.value = []
  bpCandIdx.value = 0
  bpCandPrefix.value = ''
}

watch(bpMethod, bpResetCompletion)

async function completeBypass(): Promise<void> {
  const name = cardName.value
  if (!name || bpCompPending.value) return
  if (!bpVerifiedOptions.value.some((m) => m.id === bpMethod.value)) return
  // 已在候选循环中：继续按 Tab 在候选间切换（唯一候选且已完整填入时收起）。
  if (bpCands.value.length) {
    if (bpCands.value.length === 1 && bpCmd.value === bpCandPrefix.value + bpCands.value[0]) {
      bpCands.value = []
      return
    }
    bpCandIdx.value = (bpCandIdx.value + 1) % bpCands.value.length
    bpCmd.value = bpCandPrefix.value + (bpCands.value[bpCandIdx.value] ?? '')
    return
  }
  bpCompPending.value = true
  const input = bpCmd.value
  const gen = bpGen
  try {
    const r = await api.bypassComplete(name, input, bpMethod.value)
    if (gen !== bpGen || cardName.value !== name || bpCmd.value !== input) return
    const list = r.success ? (r.candidates ?? []) : []
    bpCandPrefix.value = input.slice(0, bpTokenStart(input))
    bpCands.value = list
    bpCandIdx.value = 0
    if (list.length) bpCmd.value = bpCandPrefix.value + list[0]
  } catch {
    bpResetCompletion()
  } finally {
    bpCompPending.value = false
  }
}

// ---- 创建绕过卡片：目标同目录生成随机 eval 壳，验证手法可用后才建卡 ----
const bpCreateOpen = ref(false)
const bpCreateMethod = ref<BypassMethod | null>(null)
const bpCreateName = ref('')
const bpCreateURL = ref('')
const bpCreateTrigger = ref('')
const bpCreateLocalPath = ref('')
const bpCreating = ref(false)
const bpCreateErr = ref('')
const bpCreateProxy = ref('127.0.0.1:10809')
const bpCreateTid = ref('')
const bpCreateInfo = computed(() => {
  const info = transferById(bpCreateTid.value)
  return info && info.state === 'active' ? info : null
})

// ---- 批量测试：只显示真实可用的手法 ----
const bpAssets = ref<BypassAsset[]>([])
const bpPreparing = ref(false)
const bpAssetMsg = ref('')
const bpBatching = ref(false)
const bpBatchResults = ref<BypassBatchItem[]>([])
const bpBatchPassed = ref(0)
const bpBatchTid = ref('')
const bpBatchInfo = computed(() => {
  const info = transferById(bpBatchTid.value)
  return info && info.state === 'active' ? info : null
})
const bpBatchMap = computed<Record<string, BypassBatchItem>>(() =>
  Object.fromEntries(bpBatchResults.value.map((r) => [r.id, r])),
)
/** 批量测试成功项直接展示；失败/跳过折叠起来，方便用户知道为什么不可用。 */
const bpBatchPassedList = computed(() => bpBatchResults.value.filter((r) => r.success))
const bpBatchFailedList = computed(() => bpBatchResults.value.filter((r) => !r.success))
/** 只有验证过可执行的手法才允许选择执行：基线与探测到的执行函数确认，绕过手法需批量测试通过。 */
const bpVerifiedOptions = computed<BypassMethod[]>(() => {
  const seen = new Set<string>()
  const candidates: BypassMethod[] = []
  // 探测结果优先（带可用性/原因与基线执行函数），再用目录补齐批量测试实际通过的手法。
  for (const m of [...bpMethodOptions.value, ...bpMethods.value]) {
    if (seen.has(m.id)) continue
    seen.add(m.id)
    candidates.push(m)
  }
  return candidates.filter((m) => {
    // 批量测试是真实执行结果，优先采信。
    if (bpBatchMap.value[m.id]?.success) return true
    // 终端已经自动绕过成功过：直接视为已验证，不用重复批量测试。
    if (bpAutoMethod.value && m.id === bpAutoMethod.value) return true
    // 当前卡片是「创建绕过卡片」生成的：建卡时已经用该手法验证过。
    if (fixedBypassMethod.value && m.id === fixedBypassMethod.value) return true
    if (m.available === false) return false
    if (m.id === 'direct_exec') {
      const p = bpProbe.value
      return !!p?.success && (!!p.execFunction || (p.directFunctions?.length ?? 0) > 0)
    }
    return false
  })
})

const bpAutoMethodLabel = computed(() => {
  const id = bpAutoMethod.value
  if (!id) return ''
  return [...bpMethodOptions.value, ...bpMethods.value].find((m) => m.id === id)?.label || id
})

// 通过「创建绕过卡片」生成的卡片固定使用一个手法（建卡时已验证过）。
const fixedBypassMethod = computed(() => (selectedCard.value?.bypassMethod || '').trim())
const fixedBypassLabel = computed(() => {
  const id = fixedBypassMethod.value
  if (!id) return ''
  return [...bpMethodOptions.value, ...bpMethods.value].find((m) => m.id === id)?.label || id
})

watch(
  bpVerifiedOptions,
  (list) => {
    if (!list.some((m) => m.id === bpMethod.value)) bpMethod.value = list[0]?.id ?? ''
  },
  { immediate: true },
)

async function loadBypassAssets(): Promise<void> {
  try {
    const r = await api.bypassAssets()
    bpAssets.value = r.assets ?? []
  } catch {
    /* 保持为空 */
  }
}

async function prepareBypass(force = false): Promise<void> {
  if (bpPreparing.value) return
  bpPreparing.value = true
  bpAssetMsg.value = ''
  try {
    const r = await api.bypassPrepare({ proxy: soProxy.value, force })
    if (r.success) {
      bpAssetMsg.value = `${r.name ?? ''} · ${formatBytes(r.size ?? 0)}`
      await loadBypassAssets()
    } else {
      bpAssetMsg.value = r.message || t('sec.prepareFailed')
      toast.err(t('sec.prepareFailed'), bpAssetMsg.value)
    }
  } catch (e) {
    bpAssetMsg.value = e instanceof Error ? e.message : String(e)
    toast.err(t('sec.prepareFailed'), bpAssetMsg.value)
  } finally {
    bpPreparing.value = false
  }
}

async function runBypassBatch(): Promise<void> {
  const name = cardName.value
  if (!name || bpBatching.value || cardType.value !== 'PHP') return
  const gen = bpGen
  bpBatching.value = true
  bpBatchTid.value = beginTransfer('up')
  try {
    const r = await api.bypassBatch({ name, proxy: soProxy.value, transferId: bpBatchTid.value })
    if (gen !== bpGen || cardName.value !== name) return
    bpBatchResults.value = r.results ?? []
    bpBatchPassed.value = r.passed ?? 0
    if (!r.success) toast.err(t('sec.batchFailed'), r.message ?? '')
    else toast.ok(t('sec.batchResult', { n: r.passed, total: r.results.length }))
  } catch (e) {
    if (gen === bpGen && cardName.value === name) {
      toast.err(t('sec.batchFailed'), e instanceof Error ? e.message : String(e))
    }
  } finally {
    if (gen === bpGen) {
      bpBatching.value = false
      bpBatchTid.value = ''
    }
  }
}

function methodNeedLabel(m: BypassMethod): string {
  if (m.needsExtension) return t('sec.needExtBadge')
  if (m.needsSO) return t('sec.needSOBadge')
  return ''
}

function canCreateBypass(m: BypassMethod): boolean {
  return (
    (m.id === bpAutoMethod.value || m.available !== false) &&
    m.id !== 'direct_exec' &&
    (m.id === 'm_fpm_ext' || m.id === bpAutoMethod.value || bpBatchMap.value[m.id]?.success === true)
  )
}

function openCreateCard(m: BypassMethod): void {
  if (!canCreateBypass(m) || m.id === 'm_dl') return
  bpCreateMethod.value = m
  bpCreateName.value = `${cardName.value} [${m.label}]`
  bpCreateURL.value = ''
  bpCreateTrigger.value = ''
  bpCreateLocalPath.value = ''
  bpCreateErr.value = ''
  bpCreateProxy.value = soProxy.value
  if (m.needsSO && !bpAssets.value.length) void prepareBypass()
  bpCreateOpen.value = true
}

async function pickBypassSO(): Promise<void> {
  const localPath = await pickLocalFile({ accept: ['.so'] })
  if (localPath) bpCreateLocalPath.value = localPath
}

function bpSOFileName(): string {
  return bpCreateLocalPath.value.split(/[\\/]/).pop() || ''
}

async function createBypassCard(): Promise<void> {
  const m = bpCreateMethod.value
  if (!m || bpCreating.value) return
  if (m.id === 'm_dl') {
    bpCreateErr.value = t('sec.dlUnsupported')
    return
  }
  // m_fpm_ext 必须由用户提供与目标 PHP ABI 匹配的扩展 .so；没有文件时直接拦住，
  // 避免用户点了“验证并创建”才看到后端报错。
  if (m.needsExtension && !bpCreateLocalPath.value.trim()) {
    bpCreateErr.value = t('sec.needExtSO')
    return
  }
  bpCreating.value = true
  bpCreateErr.value = ''
  bpCreateTid.value = beginTransfer('up')
  try {
    const fd = new FormData()
    fd.append('name', cardName.value)
    fd.append('method', m.id)
    fd.append('newName', bpCreateName.value.trim())
    fd.append('newURL', bpCreateURL.value.trim())
    fd.append('trigger', bpCreateTrigger.value)
    fd.append('proxy', bpCreateProxy.value.trim())
    if (bpCreateLocalPath.value) fd.append('localPath', bpCreateLocalPath.value)
    const r = await api.bypassCreateCard(fd, bpCreateTid.value)
    if (!r.success) {
      bpCreateErr.value = r.message
      if (r.newURL && !bpCreateURL.value.trim()) bpCreateURL.value = r.newURL
      return
    }
    bpCreateOpen.value = false
    if (r.name) {
      setBypassStatus(r.name, {
        method: r.method || m.id,
        label: m.label,
        auto: false,
      })
    }
    toast.ok(t('sec.created'), r.name ?? '')
    await refreshCreatedCard(r.name)
  } catch (e) {
    bpCreateErr.value = e instanceof Error ? e.message : String(e)
  } finally {
    bpCreating.value = false
    bpCreateTid.value = ''
  }
}

const bpCategory = (c: string): string => {
  const k = `sec.cat.${c}`
  const v = t(k)
  return v === k ? c : v
}

const bpActive = computed(() => bpVerifiedOptions.value.find((m) => m.id === bpMethod.value) ?? null)

const bpAllMethods = computed<BypassMethod[]>(() => {
  const list = bpProbe.value?.methods?.length ? bpProbe.value.methods : bpMethods.value
  // RB14：基线行标注实际执行函数（探测结果里的 execFunction）
  const fn = bpProbe.value?.execFunction
  if (!fn) return list
  return list.map((m) =>
    m.id === 'direct_exec' ? { ...m, label: `${m.label.replace(/\s*\[.*\]\s*$/, '')} [${fn}]` } : m,
  )
})
const bpExtensions = computed<string[]>(() => {
  if (bpProbe.value?.extensionsList?.length) return bpProbe.value.extensionsList
  const raw = bpProbe.value?.extensions ?? ''
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
})
const bpAvailableCount = computed(() => bpMethodOptions.value.filter((m) => m.id !== 'direct_exec').length)
const bpAvailableList = computed(() => bpAllMethods.value.filter((m) => m.available !== false))
const bpUnavailableList = computed(() => bpAllMethods.value.filter((m) => m.available === false))

function copyText(text: string): void {
  void navigator.clipboard.writeText(text).then(() => toast.ok(t('sysinfo.toast.copied')))
}

/** 外链不出应用：点击复制链接，由用户自行决定在哪打开（不产生浏览器新标签页）。 */
function copyLink(url: string): void {
  void navigator.clipboard
    .writeText(url)
    .then(() => toast.success(t('link.copied'), url))
    .catch(() => toast.err(t('common.failed')))
}

/** 输出落盘，结果进入右下角「已保存文件」浮层。 */
function saveOutput(text: string | undefined, what: string): void {
  if (!text) return
  void saveTextLocally(`${what}-${cardName.value || 'target'}-${Date.now()}.txt`, text)
}

</script>

<template>
  <div class="flex h-full min-h-0 flex-col">
    <div class="min-h-0 flex-1 overflow-y-auto p-3">
      <div v-if="!cardName" class="flex h-full items-center justify-center text-[12px] text-ink-3">
        {{ t('common.pickCard') }}
      </div>

      <template v-else>
        <!-- 杀软识别 -->
        <template v-if="sub === 'av'">
          <div class="flex items-center gap-2">
            <Btn variant="primary" size="sm" :loading="avLoading" @click="runAV">
              <ShieldAlert class="size-3" />{{ t('sec.startDetect') }}
            </Btn>
            <span class="text-[10.5px] text-ink-3">{{ t('sec.avHint', { n: avRes?.detected.length ?? 0 }) }}</span>
            <span class="flex-1" />
            <!-- TS12：复制选中/全部（TSV 带表头） -->
            <Btn v-if="avRes?.detected?.length" variant="ghost" size="sm" @click="copyAV">
              <Copy class="size-3" />{{ t('sec.copyAll') }}
            </Btn>
          </div>

          <div v-if="avRes" class="mt-3 space-y-2">
            <div v-if="!avRes.success" class="rounded-lg border border-danger/40 bg-danger/8 px-3 py-2 text-[11.5px] text-danger">
              {{ avRes.message }}
            </div>
            <template v-else>
              <p class="text-[11.5px] text-ink-2">{{ avRes.message }}</p>
              <div
                v-for="a in avRes.detected"
                :key="a.name"
                class="rounded-lg border border-line bg-app p-3"
              >
                <div class="flex items-center gap-2">
                  <ShieldAlert class="size-3.5 text-warn" />
                  <span class="text-[12.5px] font-medium text-ink">{{ a.name }}</span>
                  <button
                    v-if="a.url"
                    type="button"
                    class="text-[10.5px] text-accent hover:underline"
                    :title="t('link.copyHint')"
                    @click="copyLink(a.url)"
                  >
                    {{ a.url }}
                  </button>
                </div>
                <div class="mt-1.5 flex flex-wrap gap-1">
                  <span
                    v-for="p in a.processes"
                    :key="p"
                    class="rounded border border-line bg-surface px-1.5 py-0.5 font-mono text-[10.5px] text-ink-2"
                  >
                    {{ p }}
                  </span>
                </div>
              </div>
            </template>
          </div>
        </template>

        <!-- 进程列表 -->
        <template v-else-if="sub === 'process'">
          <div class="flex items-center gap-2">
            <Btn variant="primary" size="sm" :loading="procLoading" @click="runProcess">
              <Cpu class="size-3" />{{ t('sec.getProcess') }}
            </Btn>
            <input
              v-model="procFilter"
              :placeholder="t('sec.procFilterPlaceholder')"
              class="h-6.5 w-52 rounded-md border border-line bg-app px-2 text-[11.5px] outline-none placeholder:text-ink-3 focus:border-accent/40"
            />
            <span class="flex-1" />
            <span v-if="procRes?.success" class="text-[10.5px] text-ink-3">
              {{ t('sec.procSummary', { n: procRes.processes.length, av: procRes.processes.filter((p) => p.isAV).length }) }}
            </span>
            <Btn v-if="procRes?.raw" variant="ghost" size="sm" @click="copyText(procRes?.raw ?? '')">
              <Copy class="size-3" />{{ t('sec.rawOutput') }}
            </Btn>
            <Btn v-if="procRes?.raw" variant="ghost" size="sm" @click="saveOutput(procRes?.raw, 'security-proc')">
              <Download class="size-3" />{{ t('saved.saveFile') }}
            </Btn>
            <!-- TS12：复制进程表（TSV 带表头） -->
            <Btn v-if="filteredProcs.length" variant="ghost" size="sm" @click="copyProcs">
              <Copy class="size-3" />{{ t('sec.copyAll') }}
            </Btn>
          </div>

          <div v-if="procRes && !procRes.success" class="mt-3 rounded-lg border border-danger/40 bg-danger/8 px-3 py-2 text-[11.5px] text-danger">
            {{ procRes.message }}
          </div>

          <div v-else-if="procRes" class="mt-3 overflow-hidden rounded-lg border border-line bg-app">
            <table class="w-full border-collapse font-mono text-[11.5px]">
              <thead class="sticky top-0 bg-surface">
                <tr class="text-left text-[11px] text-ink-3">
                  <th class="border-b border-line px-3 py-1.5 font-medium">{{ t('sec.col.pid') }}</th>
                  <th class="border-b border-line px-3 py-1.5 font-medium">{{ t('sec.col.procName') }}</th>
                  <th class="border-b border-line px-3 py-1.5 font-medium">{{ t('sec.col.displayName') }}</th>
                  <th class="border-b border-line px-3 py-1.5 font-medium">{{ t('sec.col.tag') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="p in filteredProcs" :key="p.pid + p.name" :class="[procRowClass(p), 'odd:bg-app/40']">
                  <td class="border-b border-line/60 px-3 py-1 opacity-80">{{ p.pid }}</td>
                  <td class="max-w-[360px] truncate border-b border-line/60 px-3 py-1" :title="p.name">{{ p.name }}</td>
                  <td class="max-w-[260px] truncate border-b border-line/60 px-3 py-1" :title="procDisplayName(p)">
                    {{ procDisplayName(p) }}
                  </td>
                  <td class="border-b border-line/60 px-3 py-1">
                    <Badge v-if="p.isAV" tone="danger">{{ p.antivirusName || t('sec.avFallback') }}</Badge>
                  </td>
                </tr>
                <tr v-if="filteredProcs.length === 0">
                  <td colspan="4" class="px-3 py-5 text-center text-ink-3">{{ t('sec.noMatch') }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </template>

        <!-- 网络连接 -->
        <template v-else-if="sub === 'netstat'">
          <div class="flex items-center gap-2">
            <Btn variant="primary" size="sm" :loading="nsLoading" @click="runNetstat">
              <Wifi class="size-3" />{{ t('sec.getNetstat') }}
            </Btn>
            <input
              v-model="nsFilter"
              :placeholder="t('sec.nsFilterPlaceholder')"
              class="h-6.5 w-56 rounded-md border border-line bg-app px-2 text-[11.5px] outline-none placeholder:text-ink-3 focus:border-accent/40"
            />
            <span class="flex-1" />
            <Btn v-if="nsRes?.output" variant="ghost" size="sm" @click="copyText(nsRes?.output ?? '')">
              <Copy class="size-3" />{{ t('common.copy') }}
            </Btn>
            <Btn v-if="nsRes?.output" variant="ghost" size="sm" @click="saveOutput(nsRes?.output, 'security-netstat')">
              <Download class="size-3" />{{ t('saved.saveFile') }}
            </Btn>
          </div>
          <div v-if="nsRes" class="mt-3 space-y-2">
            <div v-for="sec in nsSections" :key="sec.title" class="overflow-hidden rounded-lg border border-line bg-app">
              <div class="flex items-center gap-2 border-b border-line bg-surface px-3 py-1.5">
                <span class="font-mono text-[11.5px] font-medium text-ink">{{ sec.title }}</span>
                <span class="flex-1" />
                <Btn variant="ghost" size="sm" @click="copyText(sec.output)">
                  <Copy class="size-3" />{{ t('common.copy') }}
                </Btn>
              </div>
              <pre class="max-h-[320px] overflow-auto p-3 font-mono text-[11.5px] leading-[1.7] whitespace-pre-wrap text-term-ink">{{ sec.output }}</pre>
            </div>
            <div v-if="nsSections.length === 0" class="rounded-lg border border-line bg-app px-3 py-5 text-center text-[11.5px] text-ink-3">
              {{ t('sec.noMatch') }}
            </div>
          </div>
        </template>

        <!-- PHP disable_functions 绕过 -->
        <template v-else>
          <div
            v-if="cardType !== 'PHP'"
            class="mb-3 rounded-lg border border-warn/40 bg-warn/8 px-3 py-2 text-[11.5px] text-warn"
          >
            {{ t('sec.bypassOnlyWarn', { type: cardType || t('sec.unknown') }) }}
          </div>

          <!-- 明确的三步流程，避免用户不知道先点哪个 -->
          <div class="mb-2 rounded-lg border border-line bg-app px-3 py-1.5 text-[10.5px] leading-relaxed text-ink-3">
            {{ t('sec.flow') }}
          </div>

          <div class="flex flex-wrap items-center gap-2">
            <Btn variant="primary" size="sm" :loading="bpProbing" :disabled="cardType !== 'PHP'" @click="runBypassProbe">
              1. <Bug class="size-3" />{{ t('sec.probe') }}
            </Btn>
            <span v-if="!bpProbe" class="min-w-0 flex-1 truncate text-[10.5px] text-ink-3">{{ t('sec.probeHint') }}</span>
            <span v-else class="flex-1" />
            <span
              v-if="bpAssets.length || bpAssetMsg"
              class="max-w-[42%] truncate font-mono text-[10px]"
              :class="bpAssets.length ? 'text-ink-3' : 'text-warn'"
              :title="bpAssets.length ? bpAssets[0].path : bpAssetMsg"
            >
              {{ bpAssets.length ? t('sec.assetsReady', { name: `${bpAssets[0].name} · ${formatBytes(bpAssets[0].size)}` }) : bpAssetMsg }}
            </span>
            <Btn v-if="!bpAssets.length" variant="ghost" size="sm" :loading="bpPreparing" :disabled="cardType !== 'PHP'" @click="prepareBypass()">
              {{ t('sec.prepareSO') }}
            </Btn>
            <Btn variant="outline" size="sm" :loading="bpBatching" :disabled="cardType !== 'PHP'" @click="runBypassBatch">
              2. {{ t('sec.batchTest') }}
            </Btn>
            <MiniBar v-if="bpBatchInfo" :info="bpBatchInfo" bar-class="w-24" />
          </div>

          <!-- 终端自动绕过已经成功：直接标记为已验证，减少一次批量测试 -->
          <div v-if="bpAutoMethod" class="mt-2 rounded-lg border border-ok/40 bg-ok/8 px-3 py-1.5 text-[10.5px] text-ink-2">
            {{ t('sec.autoBypassHint', { method: bpAutoMethodLabel }) }}
          </div>
          <div
            v-if="fixedBypassMethod && fixedBypassMethod !== bpAutoMethod"
            class="mt-2 rounded-lg border border-accent/30 bg-accent/6 px-3 py-1.5 text-[10.5px] text-ink-2"
          >
            {{ t('sec.fixedBypassHint', { method: fixedBypassLabel }) }}
          </div>

          <div v-if="bpProbe" class="mt-2 space-y-1.5">
            <div
              v-if="!bpProbe.success"
              class="rounded-lg border border-danger/40 bg-danger/8 px-3 py-2 text-[11.5px] text-danger"
            >
              <div>{{ bpProbe.message || t('sec.probeFailed') }}</div>
              <!-- RB8：失败时展示原始响应 + Java 同款可能原因 -->
              <details v-if="bpProbe.raw" class="mt-2">
                <summary class="cursor-pointer text-[11px] text-ink-2 select-none">{{ t('sec.probeRaw') }}</summary>
                <div class="mt-1.5 flex items-start gap-2">
                  <pre class="min-w-0 max-h-48 flex-1 overflow-auto font-mono text-[10.5px] leading-[1.6] whitespace-pre-wrap text-ink-2">{{ bpProbe.raw }}</pre>
                  <Btn variant="ghost" size="sm" @click="saveOutput(bpProbe.raw, 'security-probe-raw')">
                    <Download class="size-3" />
                  </Btn>
                </div>
              </details>
              <div class="mt-2 text-[11px] text-ink-2">
                <div class="font-medium">{{ t('sec.probeReasons') }}</div>
                <ol class="mt-0.5 list-decimal pl-4 leading-[1.7]">
                  <li>{{ t('sec.probeReason1') }}</li>
                  <li>{{ t('sec.probeReason2') }}</li>
                  <li>{{ t('sec.probeReason3') }}</li>
                  <li>{{ t('sec.probeReason4') }}</li>
                </ol>
              </div>
            </div>
            <template v-else>
              <!-- 探测结果合并成一张卡片：环境一行，三类标签各一行 -->
              <div class="rounded-lg border border-line bg-app px-2.5 py-1.5">
                <div class="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 text-[11px]">
                  <span class="text-ink-3">PHP <b class="font-mono font-normal text-ink">{{ bpProbe.version || t('sec.unknown') }}</b></span>
                  <span class="min-w-0 flex-1 truncate text-ink-3" :title="bpProbe.os">OS <b class="font-mono font-normal text-ink">{{ bpProbe.os || t('sec.unknown') }}</b></span>
                  <span v-if="bpProbe.openBasedir" class="text-ink-3">open_basedir <b class="font-mono font-normal text-ink">{{ bpProbe.openBasedir }}</b></span>
                </div>
                <!-- RB7：已加载扩展 + 禁用函数 + 可用原语 -->
                <div v-if="bpExtensions.length" class="mt-1 flex items-start gap-1.5">
                  <span class="w-16 shrink-0 pt-px text-right text-[10px] text-ink-3">{{ t('sec.extensions', { n: bpExtensions.length }) }}</span>
                  <div class="flex max-h-9 min-w-0 flex-wrap gap-0.5 overflow-auto">
                    <span v-for="e in bpExtensions" :key="e" class="rounded border border-line bg-surface px-1 font-mono text-[10px] leading-[1.5] text-ink-2">
                      {{ e }}
                    </span>
                  </div>
                </div>
                <div class="mt-1 flex items-start gap-1.5">
                  <span class="w-16 shrink-0 pt-px text-right text-[10px] text-ink-3">disable_functions</span>
                  <div class="flex max-h-16 min-w-0 flex-wrap gap-0.5 overflow-auto">
                    <span
                      v-for="f in (bpProbe.disabledFunctions || t('sec.noDisabled')).split(',')"
                      :key="f"
                      class="rounded border border-danger/40 bg-danger/8 px-1 font-mono text-[10px] leading-[1.5] text-danger"
                    >
                      {{ f }}
                    </span>
                  </div>
                </div>
                <div v-if="bpProbe.workingPrimitives?.length" class="mt-1 flex items-start gap-1.5">
                  <span class="w-16 shrink-0 pt-px text-right text-[10px] text-ink-3">{{ t('sec.primitives', { n: bpProbe.workingPrimitives.length }) }}</span>
                  <div class="flex min-w-0 flex-wrap gap-0.5">
                    <span v-for="p in bpProbe.workingPrimitives" :key="p" class="rounded border border-line bg-surface px-1 font-mono text-[10px] leading-[1.5] text-ink-2">
                      {{ p }}
                    </span>
                  </div>
                </div>
              </div>
              <!-- 可用手法一行一条；不可用的折叠，避免占满面板 -->
              <div class="rounded-lg border border-line bg-app px-2.5 py-1.5">
                <div class="flex flex-wrap items-center gap-2 text-[10px] text-ink-3">
                  <span class="text-ok">{{ t('sec.availableCount', { n: bpAvailableCount }) }}</span>
                  <span>{{ t('sec.availableHint') }}</span>
                  <span v-if="bpUnavailableList.length">{{ t('sec.unavailableCount', { n: bpUnavailableList.length }) }}</span>
                </div>
                <div class="mt-0.5 max-h-44 space-y-px overflow-auto">
                  <div v-for="m in bpAvailableList" :key="m.id" class="flex items-start gap-1.5 text-[10.5px] leading-[1.5]">
                    <span class="text-ok">[+]</span>
                    <span class="min-w-0 flex-1 truncate text-ink-2" :title="m.label">{{ m.label }}</span>
                    <span v-if="methodNeedLabel(m)" class="shrink-0 rounded border border-warn/40 bg-warn/8 px-1 text-[9.5px] text-warn">
                      {{ methodNeedLabel(m) }}
                    </span>
                    <span v-if="bpBatchMap[m.id]?.success || m.id === bpAutoMethod" class="shrink-0 text-ok">✓</span>
                    <button
                      v-if="canCreateBypass(m)"
                      class="shrink-0 text-[10px] text-accent hover:underline"
                      :title="t('sec.createCard')"
                      @click="openCreateCard(m)"
                    >
                      {{ t('sec.createCard') }}
                    </button>
                  </div>
                </div>
                <details v-if="bpUnavailableList.length" class="mt-1">
                  <summary class="cursor-pointer text-[10px] text-ink-3 select-none">
                    {{ t('sec.unavailableCount', { n: bpUnavailableList.length }) }}
                  </summary>
                  <div class="mt-0.5 max-h-32 space-y-px overflow-auto">
                    <div v-for="m in bpUnavailableList" :key="m.id" class="flex items-start gap-1.5 text-[10.5px] leading-[1.5]">
                      <span class="shrink-0 text-ink-3">[-]</span>
                      <span class="shrink-0 text-ink-3">{{ m.label }}</span>
                      <span class="min-w-0 truncate text-ink-3" :title="m.reason || m.versionHint">· {{ m.reason || m.versionHint }}</span>
                    </div>
                  </div>
                </details>
              </div>
            </template>
          </div>

          <!-- 批量测试成功项直接展示；失败/跳过折叠 -->
          <div v-if="bpBatchResults.length" class="mt-1.5 rounded-lg border border-line bg-app px-2.5 py-1.5">
            <div class="flex flex-wrap items-center gap-2 text-[10px] text-ink-3">
              <span>{{ t('sec.batchResult', { n: bpBatchPassed, total: bpBatchResults.length }) }}</span>
              <span>{{ t('sec.batchHint') }}</span>
            </div>
            <div class="mt-0.5 max-h-32 space-y-px overflow-auto">
              <div v-for="r in bpBatchPassedList" :key="r.id" class="flex items-center gap-1.5 text-[10.5px] leading-[1.5]">
                <span class="text-ok">✓</span>
                <span class="min-w-0 flex-1 truncate text-ink-2">{{ r.label }}</span>
                <span class="shrink-0 text-ink-3">{{ r.elapsedMs }}ms</span>
              </div>
            </div>
            <details v-if="bpBatchFailedList.length" class="mt-1">
              <summary class="cursor-pointer text-[10px] text-ink-3 select-none">
                {{ t('sec.batchFailedList', { n: bpBatchFailedList.length }) }}
              </summary>
              <div class="mt-0.5 max-h-40 space-y-px overflow-auto">
                <div v-for="r in bpBatchFailedList" :key="r.id" class="flex items-start gap-1.5 text-[10.5px] leading-[1.5]">
                  <span class="shrink-0 text-ink-3">[-]</span>
                  <span class="shrink-0 text-ink-2">{{ r.label }}</span>
                  <span class="min-w-0 flex-1 truncate text-ink-3" :title="r.error">{{ r.error || '—' }}</span>
                </div>
              </div>
            </details>
          </div>

          <!-- 只有验证过可执行的手法才允许选择执行 -->
          <div v-if="bpVerifiedOptions.length" class="mt-2 flex items-center gap-2">
            <AppSelect
              v-model="bpMethod"
              :options="bpVerifiedOptions.map((m) => ({ value: m.id, label: m.label }))"
              class="h-6.5 w-72 shrink-0 rounded-md border border-line bg-app px-2 text-[11.5px] outline-none focus:border-accent/40"
            />
            <input
              v-model="bpCmd"
              :placeholder="t('sec.cmdPlaceholder')"
              class="h-6.5 min-w-0 flex-1 rounded-md border border-line bg-app px-2 font-mono text-[11.5px] outline-none placeholder:text-ink-3 focus:border-accent/40"
              @input="bpResetCompletion"
              @keydown.enter="runBypassExec"
              @keydown.tab.prevent="completeBypass"
            />
            <Btn variant="primary" size="sm" :loading="bpExecing" :disabled="cardType !== 'PHP' || !bpCmd.trim()" @click="runBypassExec">
              {{ t('sec.exec') }}
            </Btn>
          </div>
          <div v-if="bpExecInfo" class="mt-1.5 flex min-w-0 items-center gap-1.5">
            <span class="shrink-0 text-[10.5px] text-ink-3">{{ bpExecInfo.name }}</span>
            <MiniBar :info="bpExecInfo" bar-class="w-32" />
          </div>
          <div v-if="bpCands.length > 1" class="mt-1 text-[10px] text-ink-3">
            {{ t('sec.tabHint', { n: bpCands.length }) }}
          </div>
          <p v-else class="mt-2 text-[10.5px] text-ink-3">
            {{ bpBatchResults.length ? t('sec.noVerifiedMethod') : t('sec.execNeedsVerify') }}
          </p>
          <div v-if="bpActive" class="mt-2 text-[10.5px] text-ink-3">
            [{{ bpCategory(bpActive.category) }}] {{ bpActive.note }}
            <span v-if="bpActive.versionHint">· {{ bpActive.versionHint }}</span>
            <span v-if="bpActive.requiresPrimitive"> · {{ t('sec.reqPrimitive', { p: bpActive.requiresPrimitive }) }}</span>
          </div>

          <div v-if="bpExec" class="mt-3 space-y-2">
            <div
              v-if="!bpExec.success"
              class="rounded-lg border border-danger/40 bg-danger/8 px-3 py-2 text-[11.5px] text-danger"
            >
              {{ bpExec.message || t('sec.execFailed') }}
            </div>
            <template v-else>
              <div class="flex items-center gap-2">
                <span class="text-[11.5px] text-ink-2">{{ t('sec.execResult', { m: bpExec.method }) }}</span>
                <!-- RB13：空结果提示（命令执行返回为空……请切换方式） -->
                <span v-if="bpExec.empty" class="text-[11px] text-warn">{{ bpExec.message || t('sec.bypassEmpty') }}</span>
                <!-- RB13：已回退直接执行 -->
                <span v-else-if="bpExec.fallback" class="text-[11px] text-ink-3">{{ t('sec.bypassFallback') }}</span>
                <Btn variant="ghost" size="sm" @click="copyText(bpExec?.result ?? '')">
                  <Copy class="size-3" />{{ t('common.copy') }}
                </Btn>
                <Btn variant="ghost" size="sm" @click="saveOutput(bpExec?.result, 'security-bypass-exec')">
                  <Download class="size-3" />{{ t('saved.saveFile') }}
                </Btn>
              </div>
              <pre
                class="min-h-[80px] rounded-lg border border-line bg-term p-3 font-mono text-[11.5px] leading-[1.7] whitespace-pre-wrap text-term-ink"
              >{{ bpExec.result }}</pre>
            </template>
            <details v-if="bpExec.payload" class="rounded-lg border border-line bg-app px-3 py-2">
              <summary class="cursor-pointer text-[11px] text-ink-3 select-none">{{ t('sec.showPayload') }}</summary>
              <div class="mt-1.5 flex items-start gap-2">
                <pre class="min-w-0 flex-1 font-mono text-[11px] leading-[1.6] break-all whitespace-pre-wrap text-ink-2">{{ bpExec.payload }}</pre>
                <Btn variant="ghost" size="sm" @click="copyText(bpExec?.payload ?? '')">
                  <Copy class="size-3" />
                </Btn>
                <Btn variant="ghost" size="sm" @click="saveOutput(bpExec?.payload, 'security-bypass-payload')">
                  <Download class="size-3" />
                </Btn>
              </div>
            </details>
          </div>
        </template>
      </template>
    </div>

    <!-- 创建绕过卡片 -->
    <div v-if="bpCreateOpen" class="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4" @click.self="bpCreateOpen = false">
      <div class="w-full max-w-lg rounded-xl border border-line bg-app p-4 shadow-xl">
        <div class="flex items-center gap-2">
          <span class="text-[13px] font-medium">{{ t('sec.createTitle') }}</span>
          <Badge tone="muted">{{ bpCreateMethod?.label }}</Badge>
          <span class="flex-1" />
          <button type="button" class="text-ink-3 hover:text-ink" :title="t('common.close')" @click="bpCreateOpen = false">
            <X class="size-4" />
          </button>
        </div>
        <div class="mt-3 space-y-2.5">
          <label class="block">
            <span class="mb-1 block text-[11px] text-ink-3">{{ t('sec.newCardName') }}</span>
            <input
              v-model="bpCreateName"
              class="h-8 w-full rounded-md border border-line bg-surface px-2 text-[12px] outline-none focus:border-accent/40"
            />
          </label>
          <label class="block">
            <span class="mb-1 block text-[11px] text-ink-3">{{ t('sec.newShellURL') }}</span>
            <input
              v-model="bpCreateURL"
              :placeholder="t('sec.newShellURLHint')"
              class="h-8 w-full rounded-md border border-line bg-surface px-2 font-mono text-[11px] outline-none focus:border-accent/40"
            />
          </label>
          <label v-if="bpCreateMethod?.id === 'm_ldpreload'" class="block">
            <span class="mb-1 block text-[11px] text-ink-3">{{ t('sec.trigger') }}</span>
            <AppSelect
              v-model="bpCreateTrigger"
              :options="[{ value: '', label: t('sec.autoTrigger') }, { value: 'mail', label: 'mail()' }, { value: 'error_log', label: 'error_log()' }, { value: 'mb_send_mail', label: 'mb_send_mail()' }, { value: 'imagick', label: 'Imagick' }]"
              class="h-8 w-full rounded-md border border-line bg-surface px-2 text-[12px] outline-none focus:border-accent/40"
            />
          </label>
          <div
            v-if="bpCreateMethod?.needsSO || bpCreateMethod?.needsExtension"
            class="rounded-md border border-line bg-surface p-2"
          >
            <div class="flex items-center gap-2">
              <Btn variant="outline" size="sm" @click="pickBypassSO">{{ t('sec.soFile') }}</Btn>
              <span class="min-w-0 truncate font-mono text-[10.5px] text-ink-3">
                {{
                  bpSOFileName() ||
                  (bpCreateMethod?.needsExtension ? t('sec.extSOShort') : t('sec.autoSOShort'))
                }}
              </span>
            </div>
            <template v-if="bpCreateMethod?.needsExtension">
              <p class="mt-1 text-[10px] leading-relaxed text-ink-3">{{ t('sec.extSOHint') }}</p>
            </template>
            <template v-else>
              <p v-if="bpAssets.length" class="mt-1 truncate font-mono text-[10px] text-ink-3" :title="bpAssets[0].path">
                {{ t('sec.assetsReady', { name: bpAssets[0].name }) }}
              </p>
              <div class="mt-2 flex items-center gap-2">
                <span class="shrink-0 text-[10.5px] text-ink-3">{{ t('sec.proxyForSO') }}</span>
                <input
                  v-model="bpCreateProxy"
                  class="h-7 min-w-0 flex-1 rounded-md border border-line bg-app px-2 font-mono text-[10.5px] outline-none placeholder:text-ink-3 focus:border-accent/40"
                  placeholder="127.0.0.1:10809"
                />
              </div>
              <p class="mt-1 text-[10px] leading-relaxed text-ink-3">
                {{ t('sec.soHint') }}
                {{ t('sec.autoSO') }}
                <button
                  type="button"
                  class="text-accent hover:underline"
                  :title="t('link.copyHint')"
                  @click="copyLink('https://github.com/yangyangwithgnu/bypass_disablefunc_via_LD_PRELOAD')"
                >GitHub</button>
              </p>
            </template>
          </div>
          <p v-if="bpCreateErr" class="break-all text-[11px] text-danger">{{ bpCreateErr }}</p>
          <MiniBar v-if="bpCreateInfo" :info="bpCreateInfo" bar-class="w-full" />
          <div class="flex items-center gap-2 pt-1">
            <span class="flex-1" />
            <Btn variant="ghost" size="sm" @click="bpCreateOpen = false">{{ t('common.cancel') }}</Btn>
            <Btn variant="primary" size="sm" :loading="bpCreating" @click="createBypassCard">{{ t('sec.createVerify') }}</Btn>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
