<script setup lang="ts">
/**
 * Agent 隧道页（Stage 8）：生成（带随机密钥的 agent 源码）/ 一键上传 / 握手 / 启动本地 SOCKS5 隧道 / 状态与日志。
 * 与 Java GUI AgentConnectDialog + web AgentController 对齐；隧道一律由服务端 AgentTunnelManager 托管（UI 只是视图）。
 */
import { Copy, Download, Handshake, KeyRound, Play, RefreshCw, Square, Upload, Waypoints } from '@lucide/vue'
import { computed, nextTick, onActivated, onBeforeUnmount, onDeactivated, onMounted, ref, watch } from 'vue'

import { useToast } from '../../composables/useToast'
import { api } from '../../lib/api'
import { t } from '../../lib/i18n'
import { saveTextLocally } from '../../lib/saveLocal'
import { beginTransfer, transferById } from '../../lib/transfers'
import type { AgentGenerateResult, AgentHandshakeResult, AgentTunnelInfo, RecentAgentProxy, ShellCard } from '../../lib/types'
import { cards, selected, selectedCard } from '../../store'
import AppSelect from '../ui/AppSelect.vue'
import Badge from '../ui/Badge.vue'
import Btn from '../ui/Btn.vue'
import MiniBar from '../ui/MiniBar.vue'

const toast = useToast()
const props = defineProps<{ mode?: 'inside' | 'outside' }>()
const cardName = computed(() => selectedCard.value?.name ?? '')
const connected = computed(() => selected.value?.status === 'online')
// 外面的「代理生成」页与 WebShell 页签内的「代理」是两套独立实例：
// 外部只做生成/下载与手动填 URL/密钥连接，内部只做上传到当前目标 + 隧道。
const inside = computed(() => (props.mode ? props.mode === 'inside' : connected.value && !!selectedCard.value))
const AGENT_LANGS = ['PHP', 'JSP', 'ASP', 'ASPX', 'ASHX', 'ASMX']
const genLang = ref('PHP')

// ---- 最近连接的代理（localStorage 持久化；页面关闭/重开后仍可找回 URL + 密钥）----
// 按卡隔离：每条带 cardName 标签（来源 WebShell）。页签内只显示当前卡的条目，
// 外面的「代理生成」页显示全部；旧条目无标签时用 sourceName 兜底归类。
const RECENT_PROXY_KEY = 'aspartame.agent.recentProxies.v1'
const RECENT_PROXY_MAX = 12
const RECENT_PROXY_GLOBAL_MAX = 60
const recentProxies = ref<RecentAgentProxy[]>(loadRecentProxies())
const recentBusyUrl = ref('')

/** 条目的隔离归属卡片名（新条目看 cardName，旧数据回退 sourceName）。 */
function recentCardName(p: RecentAgentProxy): string {
  return (p.cardName || p.sourceName || '').trim()
}

/** 当前实例应展示的最近代理：页签内仅本卡，外面全部。 */
const visibleRecentProxies = computed<RecentAgentProxy[]>(() => {
  if (!inside.value) return recentProxies.value
  const cn = cardName.value
  if (!cn) return []
  return recentProxies.value.filter((p) => recentCardName(p) === cn)
})

function loadRecentProxies(): RecentAgentProxy[] {
  try {
    const raw = localStorage.getItem(RECENT_PROXY_KEY)
    if (!raw) return []
    const parsed = JSON.parse(raw) as unknown
    if (!Array.isArray(parsed)) return []
    return parsed
      .map((x): RecentAgentProxy | null => {
        if (!x || typeof x !== 'object') return null
        const v = x as Partial<RecentAgentProxy>
        const url = String(v.url ?? '').trim()
        const aesKeyBase64 = String(v.aesKeyBase64 ?? '').trim()
        const ivBase64 = String(v.ivBase64 ?? '').trim()
        const hmacKeyBase64 = String(v.hmacKeyBase64 ?? '').trim()
        if (!url || !aesKeyBase64 || !ivBase64 || !hmacKeyBase64) return null
        return {
          url,
          aesKeyBase64,
          ivBase64,
          hmacKeyBase64,
          cardName: String(v.cardName ?? ''),
          sourceName: String(v.sourceName ?? ''),
          lang: String(v.lang ?? ''),
          port: Number(v.port) || 10808,
          maxChannels: Number(v.maxChannels) || 128,
          mode: String(v.mode ?? 'AUTO') || 'AUTO',
          savedAt: String(v.savedAt ?? ''),
        }
      })
      .filter((x): x is RecentAgentProxy => !!x)
      .slice(0, RECENT_PROXY_GLOBAL_MAX)
  } catch {
    return []
  }
}

function persistRecentProxies(): void {
  try {
    localStorage.setItem(RECENT_PROXY_KEY, JSON.stringify(recentProxies.value))
  } catch {
    /* localStorage 不可用：本次运行内仍可用 */
  }
}

function rememberRecentProxy(p: Omit<RecentAgentProxy, 'savedAt'> & { savedAt?: string }): void {
  const url = p.url.trim()
  const aesKeyBase64 = p.aesKeyBase64.trim()
  const ivBase64 = p.ivBase64.trim()
  const hmacKeyBase64 = p.hmacKeyBase64.trim()
  if (!url || !aesKeyBase64 || !ivBase64 || !hmacKeyBase64) return
  const next: RecentAgentProxy = {
    ...p,
    url,
    aesKeyBase64,
    ivBase64,
    hmacKeyBase64,
    cardName: (p.cardName || p.sourceName || '').trim(),
    sourceName: p.sourceName || '',
    lang: p.lang || '',
    port: p.port || 10808,
    maxChannels: p.maxChannels || 128,
    mode: p.mode || 'AUTO',
    savedAt: new Date().toISOString(),
  }
  // 同一 URL 只保留最新一条（并按这次的归属卡重新打标签）；再按“每卡上限 +
  // 全局上限”裁剪，避免一张卡的历史把其它卡的条目挤掉。
  const merged = [next, ...recentProxies.value.filter((x) => x.url !== url)]
  const counts = new Map<string, number>()
  const kept: RecentAgentProxy[] = []
  for (const x of merged) {
    const k = recentCardName(x)
    const n = (counts.get(k) ?? 0) + 1
    counts.set(k, n)
    if (n > RECENT_PROXY_MAX) continue
    kept.push(x)
    if (kept.length >= RECENT_PROXY_GLOBAL_MAX) break
  }
  recentProxies.value = kept
  persistRecentProxies()
}

function removeRecentProxy(url: string): void {
  recentProxies.value = recentProxies.value.filter((x) => x.url !== url)
  persistRecentProxies()
}

function clearRecentProxies(): void {
  // 页签内只清当前卡的条目（不误伤其它卡）；外面清空全部。
  if (inside.value) {
    const cn = cardName.value
    recentProxies.value = recentProxies.value.filter((p) => recentCardName(p) !== cn)
  } else {
    recentProxies.value = []
  }
  persistRecentProxies()
}

function recentTunnel(url: string): AgentTunnelInfo | null {
  return tunnels.value.find((x) => x.url === url) ?? null
}

function recentTime(savedAt?: string): string {
  if (!savedAt) return ''
  const d = new Date(savedAt)
  return Number.isNaN(d.getTime()) ? '' : d.toLocaleString()
}

// ---- 生成 / 上传 ----
const busy = ref('')
const gen = ref<AgentGenerateResult | null>(null)
const uploadMsg = ref('')
const uploadingName = ref('')
const uploadTid = ref('')
const uploadInfo = computed(() => {
  const info = transferById(uploadTid.value)
  return info && info.state === 'active' ? info : null
})

const agentUrl = ref('')
const aesB64 = ref('')
const ivB64 = ref('')
const hmacB64 = ref('')

watch(
  selectedCard,
  (c) => {
    // 外部生成页不跟随左侧卡片：URL/密钥只由用户输入或「生成」回填。
    if (!inside.value) return
    if (!c) {
      agentUrl.value = ''
      aesB64.value = ''
      ivB64.value = ''
      hmacB64.value = ''
      gen.value = null
      uploadMsg.value = ''
      return
    }
    agentUrl.value = c.agentUrl || ''
    aesB64.value = c.agentAesKeyBase64 || ''
    ivB64.value = c.agentIvBase64 || ''
    hmacB64.value = c.agentHmacKeyBase64 || ''
    const type = (c.type || '').toUpperCase()
    if (AGENT_LANGS.includes(type)) genLang.value = type
    gen.value = null
    uploadMsg.value = ''
  },
  { immediate: true },
)

async function generate(): Promise<void> {
  if (busy.value) return
  busy.value = 'gen'
  try {
    // 外部页没有卡片：只生成源码与随机密钥，不碰任何 WebShell。
    const r = await api.agentGenerate(inside.value ? cardName.value : '', genLang.value)
    gen.value = r
    if (r.success) {
      if (r.agentUrl) agentUrl.value = r.agentUrl
      aesB64.value = r.aesKeyBase64 ?? ''
      ivB64.value = r.ivBase64 ?? ''
      hmacB64.value = r.hmacKeyBase64 ?? ''
      toast.ok(t('agent.toast.generated'), r.filename)
    } else {
      toast.info(t('agent.toast.genFailed'), r.message ?? '')
    }
  } finally {
    busy.value = ''
  }
}

/**
 * 当前目标的一键上传：服务端为该卡片生成一份带随机密钥的 Agent 并上传。
 * 已连接 WebShell 内只保留这一个入口（不再列出其他卡片）。
 */
async function uploadTo(c: ShellCard): Promise<void> {
  if (uploadingName.value || busy.value) return
  if (!c.alive) {
    toast.info(t('agent.toast.uploadFail'), t('common.offline'))
    return
  }
  uploadingName.value = c.name
  uploadTid.value = beginTransfer('up')
  uploadMsg.value = ''
  try {
    // 当前卡片已有预览时，按旧行为“预览=上传”，避免源码/密钥与预览不一致；
    // 其他目标行没有预览，交给服务端按该卡片语言重新生成。
    const sameLang = (gen.value?.lang || '').toUpperCase() === (c.type || '').toUpperCase()
    const preview = c.name === cardName.value && sameLang && gen.value?.source && gen.value.aesKeyBase64 &&
      gen.value.ivBase64 && gen.value.hmacKeyBase64
      ? {
          code: gen.value.source,
          aesKeyBase64: gen.value.aesKeyBase64,
          ivBase64: gen.value.ivBase64,
          hmacKeyBase64: gen.value.hmacKeyBase64,
          filename: gen.value.filename,
        }
      : undefined
    const r = await api.agentUpload(c.name, c.webshellDir || '', preview, uploadTid.value)
    if (!r.success) {
      uploadMsg.value = r.message ?? t('agent.toast.uploadFail')
      toast.info(t('agent.toast.uploadFail'), r.message ?? '')
      return
    }
    // 同步本地卡片缓存，避免只能刷新整页才看到新的 agent URL/密钥。
    const target = cards.value.find((x) => x.name === c.name)
    if (target) {
      target.agentUrl = r.agentUrl ?? target.agentUrl
      target.agentAesKeyBase64 = r.aesKeyBase64 ?? target.agentAesKeyBase64
      target.agentIvBase64 = r.ivBase64 ?? target.agentIvBase64
      target.agentHmacKeyBase64 = r.hmacKeyBase64 ?? target.agentHmacKeyBase64
      target.agentLang = r.lang ?? target.agentLang
    }
    uploadMsg.value = t('agent.uploadRowOk', { name: c.name, path: r.remotePath ?? '' })
    toast.ok(t('agent.toast.uploadOk'), r.remotePath)
    rememberRecentProxy({
      url: r.agentUrl ?? '',
      aesKeyBase64: r.aesKeyBase64 ?? '',
      ivBase64: r.ivBase64 ?? '',
      hmacKeyBase64: r.hmacKeyBase64 ?? '',
      cardName: c.name,
      sourceName: c.name,
      lang: r.lang ?? '',
      port: port.value,
      maxChannels: maxChannels.value,
      mode: mode.value,
    })
    uploadingName.value = ''
    if (c.name === cardName.value) {
      // 当前目标回显源码/密钥，握手和隧道马上可用。
      gen.value = {
        success: true,
        source: r.source,
        filename: r.filename,
        agentUrl: r.agentUrl,
        aesKeyBase64: r.aesKeyBase64,
        ivBase64: r.ivBase64,
        hmacKeyBase64: r.hmacKeyBase64,
        sha256: r.sha256,
        lang: r.lang,
      }
      agentUrl.value = r.agentUrl ?? ''
      aesB64.value = r.aesKeyBase64 ?? ''
      ivB64.value = r.ivBase64 ?? ''
      hmacB64.value = r.hmacKeyBase64 ?? ''
      // 上传后立刻握手：用户能马上看到 stateful/impl；失败时也能直接看到
      // relay 启动日志（新的 err= 诊断），不用再点一次「握手探测」。
      await handshake()
    }
  } finally {
    uploadingName.value = ''
    uploadTid.value = ''
  }
}

function copyText(text: string): void {
  void navigator.clipboard.writeText(text).then(() => toast.ok(t('sysinfo.toast.copied')))
}

async function uploadCurrent(): Promise<void> {
  const c = selectedCard.value
  if (c) await uploadTo(c)
}

function downloadSource(): void {
  if (!gen.value?.source) return
  void saveTextLocally(gen.value.filename ?? 'agent.txt', gen.value.source)
}

// ---- 握手 ----
const caps = ref<AgentHandshakeResult | null>(null)

async function handshake(overrides: { name?: string } = {}): Promise<AgentHandshakeResult | null> {
  if (busy.value) return null
  busy.value = 'hs'
  try {
    const result = await api.agentHandshake({
      name: inside.value ? cardName.value : (overrides.name ?? ''),
      url: agentUrl.value.trim(),
      aesKeyBase64: aesB64.value.trim(),
      ivBase64: ivB64.value.trim(),
      hmacKeyBase64: hmacB64.value.trim(),
    })
    caps.value = result
    if (!result.success) toast.info(t('agent.toast.hsFail'), result.message || t('agent.noResponse'))
    else if (!result.stateful && result.message) toast.info(t('agent.toast.hsFail'), result.message)
    return result
  } finally {
    busy.value = ''
  }
}

// 隧道必须握手探测通过后才能启动（测试失败/未测试时按钮禁用）。
const canStart = computed(() => caps.value?.success === true)

// ---- 隧道 ----
const port = ref(10808)
const maxChannels = ref(128)
const mode = ref('AUTO')
const tunnels = ref<AgentTunnelInfo[]>([])
const logs = ref<string[]>([])
const logEl = ref<HTMLElement | null>(null)
/** 「连接参数」区容器：点选最近代理时滚动到这里，方便接着改参。 */
const paramsSectionEl = ref<HTMLElement | null>(null)
let timer = 0

watch(cardName, () => {
  if (!inside.value) return
  logs.value = []
})

watch(
  logs,
  async () => {
    await nextTick()
    const el = logEl.value
    if (el) el.scrollTop = el.scrollHeight
  },
  { deep: true },
)

const tunnel = computed(() => tunnels.value.find((t) => t.url === agentUrl.value) ?? null)

// 隧道状态与日志的轮询节奏：1s 太密（每秒两个请求），3s 足够反映运行状态。
const TUNNEL_POLL_MS = 3000

/** 日志尾部增量合并：后端返回的是最近 N 行，只追加新增部分，避免整表重渲染 + 滚动位置丢失。 */
function applyLogs(next: string[]): void {
  const cur = logs.value
  if (next.length === cur.length) {
    if (next.length === 0 || next[next.length - 1] === cur[cur.length - 1]) return
  } else if (next.length > cur.length && cur.length > 0 && next[cur.length - 1] === cur[cur.length - 1]) {
    logs.value = cur.concat(next.slice(cur.length))
    return
  }
  logs.value = next
}

async function refreshTunnels(): Promise<void> {
  // 面板不在前台/窗口隐藏时不打服务端（打开面板本身是用户动作，允许这一次刷新）。
  if (!panelActive || document.visibilityState === 'hidden') return
  try {
    tunnels.value = await api.agentTunnels()
    if (agentUrl.value && tunnel.value) {
      const r = await api.agentLogs(agentUrl.value)
      applyLogs(r.lines ?? [])
    }
  } catch {
    /* 离线静默 */
  }
  // 没有隧道就不轮询：空列表时每 3s 一次纯属白打服务端。
  if (tunnels.value.length > 0) ensureTimer()
  else stopTimer()
}

async function startTunnel(overrides: { name?: string; lang?: string } = {}): Promise<void> {
  if (busy.value) return
  if (!agentUrl.value.trim() || !aesB64.value.trim() || !ivB64.value.trim() || !hmacB64.value.trim()) {
    toast.info(t('agent.toast.missing'), t('agent.toast.missingBody'))
    return
  }
  if (!canStart.value) {
    toast.info(t('agent.toast.hsFail'), t('agent.mustHandshake'))
    return
  }
  const sourceName = inside.value ? cardName.value : (overrides.name ?? '')
  const lang = overrides.lang ?? gen.value?.lang ?? (inside.value ? selectedCard.value?.type ?? '' : '')
  busy.value = 'start'
  try {
    const r = await api.agentTunnelStart({
      name: sourceName,
      url: agentUrl.value.trim(),
      aesKeyBase64: aesB64.value.trim(),
      ivBase64: ivB64.value.trim(),
      hmacKeyBase64: hmacB64.value.trim(),
      port: port.value,
      maxChannels: maxChannels.value,
      mode: mode.value,
      lang,
    })
    if (r.success) {
      toast.ok(t('agent.toast.started'), r.message ?? '')
      rememberRecentProxy({
        url: agentUrl.value.trim(),
        aesKeyBase64: aesB64.value.trim(),
        ivBase64: ivB64.value.trim(),
        hmacKeyBase64: hmacB64.value.trim(),
        cardName: sourceName,
        sourceName,
        lang,
        port: port.value,
        maxChannels: maxChannels.value,
        mode: mode.value,
      })
    } else toast.info(t('agent.toast.startFail'), r.message ?? '')
    await refreshTunnels()
  } finally {
    busy.value = ''
  }
}

/** 把一条最近代理回填到下面的「连接参数」表单（不联网），方便接着改参/握手/启动前先核对。 */
function fillParamsFromRecent(p: RecentAgentProxy): void {
  agentUrl.value = p.url
  aesB64.value = p.aesKeyBase64
  ivB64.value = p.ivBase64
  hmacB64.value = p.hmacKeyBase64
  port.value = p.port || 10808
  maxChannels.value = p.maxChannels || 128
  mode.value = p.mode || 'AUTO'
  caps.value = null
}

/** 点选最近代理条目：仅回填参数并滚动到「连接参数」区，不自动连接，改完再握手/启动。 */
function pickRecent(p: RecentAgentProxy): void {
  fillParamsFromRecent(p)
  void nextTick(() => {
    paramsSectionEl.value?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
  })
}

/**
 * 重用最近连接的代理：回填 URL / 密钥 / 参数。
 * - 服务端已有运行中的隧道：直接接回，不重复启动；
 * - 否则先握手，再启动本地 SOCKS5 隧道；
 * - 不要求当前已打开 / 选中任何 WebShell 卡片（外部模式 name 为空也可用）。
 */
async function reuseRecent(p: RecentAgentProxy): Promise<void> {
  if (busy.value || recentBusyUrl.value) return
  recentBusyUrl.value = p.url
  fillParamsFromRecent(p)
  const sourceName = inside.value ? cardName.value : p.sourceName
  try {
    await refreshTunnels()
    const running = recentTunnel(p.url)
    if (running?.running) {
      toast.ok(t('agent.toast.started'), `127.0.0.1:${running.localPort}`)
      return
    }
    const hs = await handshake({ name: sourceName })
    if (hs?.success) await startTunnel({ name: sourceName, lang: p.lang })
  } catch (e) {
    toast.info(t('agent.toast.startFail'), e instanceof Error ? e.message : String(e))
  } finally {
    recentBusyUrl.value = ''
  }
}

async function stopTunnel(): Promise<void> {
  if (!agentUrl.value) return
  await api.agentTunnelStop(agentUrl.value)
  toast.ok(t('agent.toast.stopped'))
  await refreshTunnels()
}

function onVisibility(): void {
  if (document.visibilityState === 'visible') void refreshTunnels()
  else stopTimer()
}

let panelActive = false

function ensureTimer(): void {
  if (timer || !panelActive || document.visibilityState === 'hidden') return
  timer = window.setInterval(() => void refreshTunnels(), TUNNEL_POLL_MS)
}

function stopTimer(): void {
  window.clearInterval(timer)
  timer = 0
}

function startPolling(): void {
  panelActive = true
  stopTimer()
  void refreshTunnels()
}

function stopPolling(): void {
  panelActive = false
  stopTimer()
}

onMounted(() => {
  document.addEventListener('visibilitychange', onVisibility)
  startPolling()
})
// KeepAlive 缓存后切到其它页签/面板时暂停轮询，回来立即补一次
onActivated(startPolling)
onDeactivated(stopPolling)
onBeforeUnmount(() => {
  stopPolling()
  document.removeEventListener('visibilitychange', onVisibility)
})

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / 1024 / 1024).toFixed(2)} MB`
}

function fmtUptime(ms: number): string {
  const s = Math.floor(ms / 1000)
  if (s < 60) return `${s}s`
  const m = Math.floor(s / 60)
  if (m < 60) return `${m}m${s % 60}s`
  return `${Math.floor(m / 60)}h${m % 60}m`
}

function saveLogs(): void {
  if (!logs.value.length) return
  void saveTextLocally(`agent-logs-${cardName.value || 'target'}-${Date.now()}.log`, logs.value.join('\n'))
}

function logClass(line: string): string {
  if (line.includes('失败') || line.includes('警告') || line.toLowerCase().includes('error')) return 'text-danger'
  if (line.includes('[UDP]') || line.includes('被拒绝') || line.includes('无响应')) return 'text-warn'
  if (line.includes('OPEN') || line.includes('CONNECT')) return 'text-accent'
  if (line.includes('CLOSE')) return 'text-ink-3'
  return 'text-term-ink'
}
</script>

<template>
  <div class="flex h-full min-h-0 flex-col">
    <div class="flex h-10 shrink-0 items-center gap-2 border-b border-line px-3">
      <Waypoints class="size-3.5 text-ink-3" />
      <span class="text-[12px] font-medium">{{ inside ? t('agent.insideTitle') : t('agent.outsideTitle') }}</span>
      <span v-if="inside && cardName" class="text-[11px] text-ink-3">@ {{ cardName }}</span>
      <Badge v-if="inside && !cardName" tone="warn">{{ t('common.noCard') }}</Badge>
      <span class="flex-1" />
      <span v-if="tunnel?.running" class="flex items-center gap-1 text-[11px] text-ok">
        <span class="size-1.5 rounded-full bg-ok" />{{ t('agent.listening', { port: tunnel.localPort }) }}
      </span>
    </div>

    <div class="min-h-0 flex-1 overflow-y-auto p-2.5">
      <div class="space-y-2">
        <!-- 页签内：只针对当前 WebShell 上传，不显示生成/下载 -->
        <template v-if="inside">
          <div v-if="!cardName" class="rounded-lg border border-line bg-app px-3 py-2 text-[12px] text-ink-3">
            {{ t('agent.pickCard') }}
          </div>
          <template v-else>
            <div class="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-app px-3 py-2">
              <Waypoints class="size-3.5 text-ink-3" />
              <span class="truncate text-[12px] font-medium text-ink">{{ cardName }}</span>
              <span class="hidden min-w-0 flex-1 truncate font-mono text-[10.5px] text-ink-3 md:inline" :title="selectedCard?.url">{{ selectedCard?.url }}</span>
              <span class="flex-1 md:hidden" />
              <Btn variant="primary" size="sm" :loading="uploadingName === cardName" @click="uploadCurrent">
                <Upload class="size-3" />{{ t('agent.upload') }}
              </Btn>
            </div>
            <MiniBar v-if="uploadInfo" :info="uploadInfo" />
            <p v-else-if="uploadMsg" class="truncate px-1 text-[10.5px] text-ink-3" :title="uploadMsg">{{ uploadMsg }}</p>
          </template>
        </template>

        <!-- 外部：独立生成页，只生成/下载；不会读取或上传到任何 WebShell -->
        <div v-else class="rounded-lg border border-line bg-app p-3">
          <div class="flex flex-wrap items-center gap-2">
            <AppSelect
              v-model="genLang"
              :options="AGENT_LANGS.map((l) => ({ value: l, label: l }))"
              class="h-6.5 rounded-md border border-line bg-surface px-2 text-[11.5px] outline-none focus:border-accent/40"
            />
            <Btn variant="primary" size="sm" :loading="busy === 'gen'" @click="generate">
              <Waypoints class="size-3" />{{ t('agent.generate') }}
            </Btn>
            <span class="flex-1" />
          </div>

          <div v-if="gen?.success" class="mt-2 space-y-2">
            <div class="flex items-center gap-2 text-[11px] text-ink-2">
              <span class="font-mono">{{ gen.filename }}</span>
              <span class="text-ink-3">sha256 {{ (gen.sha256 ?? '').slice(0, 16) }}…</span>
              <span class="flex-1" />
              <Btn variant="ghost" size="sm" @click="copyText(gen.source ?? '')"><Copy class="size-3" />{{ t('agent.copySource') }}</Btn>
              <Btn variant="ghost" size="sm" @click="downloadSource"><Download class="size-3" />{{ t('web.download') }}</Btn>
            </div>
            <textarea
              :value="gen.source"
              readonly
              spellcheck="false"
              class="h-40 w-full resize-y rounded-md border border-line bg-term p-2.5 font-mono text-[11px] leading-[1.55] text-term-ink outline-none"
            />
          </div>
        </div>

        <!-- 最近连接的代理：持久化 URL + 密钥；已在运行则接回，否则握手 + 启动。
             页签内按当前卡隔离（只显示本卡的），外面的代理生成页显示全部。 -->
        <div class="rounded-lg border border-line bg-app p-3">
          <div class="flex flex-wrap items-center gap-2">
            <Handshake class="size-3.5 text-ink-3" />
            <span class="text-[11.5px] font-medium">{{ t('agent.recentTitle') }}</span>
            <Badge>{{ visibleRecentProxies.length }}</Badge>
            <span class="flex-1" />
            <Btn v-if="visibleRecentProxies.length" variant="ghost" size="sm" :disabled="!!busy" @click="clearRecentProxies">
              {{ t('agent.recentClear') }}
            </Btn>
          </div>
          <p class="mt-1 text-[10.5px] leading-relaxed text-ink-3">{{ t('agent.recentHint') }}</p>

          <div v-if="visibleRecentProxies.length === 0" class="mt-2 rounded-md border border-line/60 bg-surface px-2 py-3 text-center text-[11px] text-ink-3">
            {{ t('agent.recentEmpty') }}
          </div>
          <div v-else class="mt-2 space-y-1.5">
            <div
              v-for="p in visibleRecentProxies"
              :key="p.url"
              class="cursor-pointer rounded-md border border-line/60 bg-surface px-2 py-1.5"
              :class="agentUrl.trim() === p.url ? 'bg-active' : ''"
              :title="p.url"
              @click="pickRecent(p)"
            >
              <div class="flex flex-wrap items-center gap-1.5">
                <span class="min-w-0 flex-1 truncate font-mono text-[10.5px] text-ink" :title="p.url">{{ p.url }}</span>
                <Badge v-if="p.lang">{{ p.lang }}</Badge>
                <Badge v-if="p.sourceName">@ {{ p.sourceName }}</Badge>
                <Badge v-if="recentTunnel(p.url)?.running" tone="ok">
                  {{ t('agent.recentRunning', { port: recentTunnel(p.url)?.localPort ?? 0 }) }}
                </Badge>
              </div>
              <div class="mt-1 flex flex-wrap items-center gap-1.5 text-[10px] text-ink-3">
                <span v-if="recentTime(p.savedAt)" class="truncate">{{ recentTime(p.savedAt) }}</span>
                <span class="flex-1" />
                <Btn
                  variant="soft"
                  size="sm"
                  :loading="recentBusyUrl === p.url"
                  :disabled="!!busy || !!recentBusyUrl"
                  @click.stop="reuseRecent(p)"
                >
                  <Play class="size-3" />{{ recentTunnel(p.url)?.running ? t('agent.recentReuseRunning') : t('agent.recentConnect') }}
                </Btn>
                <Btn variant="ghost" size="sm" :disabled="!!busy" @click.stop="removeRecentProxy(p.url)">
                  {{ t('agent.recentRemove') }}
                </Btn>
              </div>
            </div>
          </div>
        </div>

        <!-- 连接参数 + 隧道（合并为一块，紧凑布局） -->
        <div ref="paramsSectionEl" class="rounded-lg border border-line bg-app px-3 py-2">
          <div class="flex flex-wrap items-center gap-2">
            <KeyRound class="size-3.5 text-ink-3" />
            <span class="shrink-0 text-[11.5px] font-medium">{{ t('agent.params') }}</span>
            <Badge v-if="caps" :tone="caps.success ? 'ok' : 'danger'">
              {{ caps.success ? t('agent.reachable') : t('agent.noResponse') }}
            </Badge>
            <span v-if="caps?.success" class="truncate text-[10.5px] text-ink-3">
              stateful={{ caps.stateful }} · maxch={{ caps.maxChannels }} · impl={{ caps.impl }}
            </span>
            <span class="flex-1" />
            <!-- 握手探测与隧道启动放同一行，先测后启 -->
            <Btn variant="soft" size="sm" :loading="busy === 'hs'" @click="handshake()">
              <Handshake class="size-3" />{{ t('agent.handshake') }}
            </Btn>
            <Btn v-if="!tunnel?.running" variant="primary" size="sm" :loading="busy === 'start'"
              :disabled="!canStart" :title="canStart ? '' : t('agent.mustHandshake')" @click="startTunnel()">
              <Play class="size-3" />{{ t('agent.start') }}
            </Btn>
            <Btn v-else variant="danger" size="sm" @click="stopTunnel">
              <Square class="size-3" />{{ t('agent.stop') }}
            </Btn>
          </div>
          <div class="mt-1.5 flex items-center gap-1.5">
            <span class="shrink-0 text-[10.5px] text-ink-3">URL</span>
            <input v-model="agentUrl" placeholder="http://target/a_php_xxx.php"
              class="h-6.5 min-w-0 flex-1 rounded-md border border-line bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-ink-3 focus:border-accent/40" />
            <label class="flex shrink-0 items-center gap-1 text-[10.5px] text-ink-3">
              {{ t('agent.port') }}
              <input v-model.number="port" type="number" min="1024" max="65535"
                class="h-6.5 w-16 rounded-md border border-line bg-surface px-1.5 font-mono text-[11px] outline-none focus:border-accent/40" />
            </label>
          </div>
          <div class="mt-1.5 grid grid-cols-3 gap-1.5">
            <input v-model="aesB64" :placeholder="'AES · ' + t('agent.key16Placeholder')"
              class="h-6.5 w-full min-w-0 rounded-md border border-line bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-ink-3 focus:border-accent/40" />
            <input v-model="ivB64" :placeholder="'IV · ' + t('agent.key16Placeholder')"
              class="h-6.5 w-full min-w-0 rounded-md border border-line bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-ink-3 focus:border-accent/40" />
            <input v-model="hmacB64" :placeholder="'HMAC · ' + t('agent.key32Placeholder')"
              class="h-6.5 w-full min-w-0 rounded-md border border-line bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-ink-3 focus:border-accent/40" />
          </div>
          <p v-if="caps && !caps.success" class="mt-1 truncate text-[10.5px] text-danger" :title="caps.message">{{ caps.message }}</p>
          <p v-if="caps?.success && !caps.stateful" class="mt-1 text-[10.5px] leading-relaxed text-warn">
            {{ t('agent.statelessWarn') }}
          </p>
          <div v-if="tunnel" class="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 border-t border-line/60 pt-1.5 text-[10.5px] text-ink-3">
            <span>{{ t('agent.localPort') }} <span class="font-mono text-ink">{{ tunnel.localPort }}</span></span>
            <span>{{ t('agent.activeChannels') }} <span class="font-mono text-ink">{{ tunnel.activeChannels }}</span></span>
            <span>{{ t('agent.totalReq') }} <span class="font-mono text-ink">{{ tunnel.totalRequests }} · {{ fmtBytes(tunnel.totalBytes) }}</span></span>
            <span>{{ t('agent.uptime') }} <span class="font-mono text-ink">{{ fmtUptime(tunnel.uptimeMs) }}</span></span>
            <span class="flex-1" />
            <span v-if="tunnel.running">SOCKS5/HTTP <code class="rounded border border-line bg-surface px-1 font-mono text-ink">127.0.0.1:{{ tunnel.localPort }}</code></span>
          </div>
        </div>

        <!-- 日志 -->
        <div v-if="tunnel || logs.length > 0" class="rounded-lg border border-line bg-app p-3">
          <div class="flex items-center gap-2">
            <RefreshCw class="size-3.5 text-ink-3" />
            <span class="text-[11.5px] font-medium">{{ t('agent.logs') }}</span>
            <span class="flex-1" />
            <Btn variant="ghost" size="sm" :disabled="!logs.length" @click="saveLogs">
              <Download class="size-3" />{{ t('agent.saveLogs') }}
            </Btn>
          </div>
          <div ref="logEl" class="mt-1.5 h-52 overflow-y-auto rounded-md border border-line bg-term p-2 font-mono text-[11px] leading-[1.6] whitespace-pre-wrap break-all">
            <div v-if="logs.length === 0" class="text-ink-3">{{ t('agent.noLogs') }}</div>
            <div v-for="(line, i) in logs" :key="i" :class="logClass(line)">{{ line }}</div>
          </div>
        </div>

      </div>
    </div>
  </div>
</template>
