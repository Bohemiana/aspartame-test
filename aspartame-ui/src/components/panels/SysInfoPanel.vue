<script setup lang="ts">
/**
 * 系统信息页（Stage 7）：PHP 只显示 phpinfo（所有 PHP 加密器/隧道统一）；其他语言显示文本视图；出网探测（Ping / DNS）。
 * 对齐 Java SysInfoPanel：phpinfo 是 PHP 专属页，不额外加风险提示。
 */
import { Activity, Copy, Globe, Play, RefreshCw, Save } from '@lucide/vue'
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'

import { useToast } from '../../composables/useToast'
import { api } from '../../lib/api'
import { t } from '../../lib/i18n'
import type { ProbeResult, SysInfoResult } from '../../lib/types'
import { cards, selectedCard, settingsOpen, tab } from '../../store'
import Badge from '../ui/Badge.vue'
import Btn from '../ui/Btn.vue'

const toast = useToast()
const cardName = computed(() => selectedCard.value?.name ?? '')
const isPHP = computed(() => (selectedCard.value?.type ?? '').toUpperCase() === 'PHP')

const loading = ref(false)
const result = ref<SysInfoResult | null>(null)
const err = ref('')

const pingTargets = ref('114.114.114.114, 223.5.5.5')
const pingLoading = ref(false)
const pingRes = ref<ProbeResult | null>(null)
const dnsTargets = ref('baidu.com, qq.com')
const dnsLoading = ref(false)
const dnsRes = ref<ProbeResult | null>(null)
const probing = ref(false)

// GL9/TS10：探测目标从 settings 回填（对齐 Java SysInfoPanel 读 AppSettings 的 ping/dns targets）
async function loadProbeTargets(): Promise<void> {
  try {
    const st = await api.settings()
    if (st.ping_targets?.trim()) pingTargets.value = st.ping_targets.trim()
    if (st.dns_targets?.trim()) dnsTargets.value = st.dns_targets.trim()
  } catch {
    /* 离线：保留默认值 */
  }
}
onMounted(() => void loadProbeTargets())
// 设置对话框保存后（关闭时）回填最新目标
watch(settingsOpen, (open) => {
  if (!open) void loadProbeTargets()
})

// GL9：保存探测目标到 settings（对齐 Java saveConfig 的「保存配置」）
async function saveProbeTargets(): Promise<void> {
  try {
    await api.saveSettings({
      ping_targets: pingTargets.value.trim(),
      dns_targets: dnsTargets.value.trim(),
    })
    toast.ok(t('sysinfo.toast.saved'))
  } catch (e) {
    toast.err(t('common.failed'), e instanceof Error ? e.message : String(e))
  }
}

// TS10：一键全部检测——连通性与 DNS 合并成一次目标端请求（最少 HTTP 包）。
async function runAllProbes(): Promise<void> {
  if (!cardName.value || probing.value) return
  probing.value = true
  try {
    const r = await api.egressTest(cardName.value, pingTargets.value, dnsTargets.value)
    if (r.ping) pingRes.value = r.ping
    if (r.dns) dnsRes.value = r.dns
  } finally {
    probing.value = false
  }
}

// ---- 系统信息后台预载 ----
// 系统信息读取在目标端通常要好几秒（尤其首次执行要现场编译/跑多条命令），
// 若进入会话就同步发出且占住目标通道，用户立刻切到命令执行/文件管理会
// 感觉界面被卡住。故自动读取改为后台调度：面板激活（或切卡后仍在本页）时
// 先登记，空闲时（requestIdleCallback，超时 1.2s 兜底）才真正发出请求；
// 调度发出前用户切走页面/切换卡片 → 取消本次调度、不发请求，回本页再补载。
// 已发出的请求不取消（KeepAlive 面板保留结果），结果按卡片缓存，切卡回来
// 直接显示；「读取系统信息」按钮始终是立即强制刷新。
const infoCache = new Map<string, SysInfoResult>()

/** 缓存键含 URL：卡片改了地址（换目标）不吃旧目标的系统信息。 */
function cacheKey(name: string): string {
  const c = cards.value.find((x) => x.name === name)
  return c ? `${name}|${c.url ?? ''}` : name
}
const inflightFor = ref('')
const scheduledFor = ref('')
let scheduledHandle = 0
let scheduledIdle = false

function cancelScheduled(): void {
  if (!scheduledHandle) return
  if (scheduledIdle && 'cancelIdleCallback' in window) window.cancelIdleCallback(scheduledHandle)
  else window.clearTimeout(scheduledHandle)
  scheduledHandle = 0
  scheduledIdle = false
  scheduledFor.value = ''
}

function scheduleLoad(): void {
  const name = cardName.value
  if (!name || infoCache.has(cacheKey(name)) || inflightFor.value === name || scheduledFor.value === name) return
  scheduledFor.value = name
  const fire = (): void => {
    scheduledHandle = 0
    scheduledIdle = false
    scheduledFor.value = ''
    if (tab.value !== 'sysinfo') return // 已切走：不发请求，回本页时 watch(tab) 会再调度
    if (cardName.value !== name) {
      scheduleLoad()
      return
    }
    void loadInfo(name)
  }
  if (typeof window.requestIdleCallback === 'function') {
    scheduledIdle = true
    scheduledHandle = window.requestIdleCallback(fire, { timeout: 1200 })
  } else {
    scheduledHandle = window.setTimeout(fire, 500)
  }
}

async function loadInfo(name?: string, force = false): Promise<void> {
  const target = name ?? cardName.value
  if (!target || inflightFor.value === target) return
  if (!force && infoCache.has(cacheKey(target))) {
    if (cardName.value === target) result.value = infoCache.get(cacheKey(target)) ?? null
    return
  }
  inflightFor.value = target
  if (cardName.value === target) {
    loading.value = true
    err.value = ''
  }
  try {
    const r = await api.sysinfo(target)
    infoCache.set(cacheKey(target), r)
    if (cardName.value === target) result.value = r
  } catch (e) {
    if (cardName.value === target) err.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (inflightFor.value === target) inflightFor.value = ''
    loading.value = inflightFor.value !== '' && inflightFor.value === cardName.value
  }
}

function reloadInfo(): void {
  cancelScheduled()
  void loadInfo(cardName.value, true)
}

watch(cardName, (name) => {
  cancelScheduled()
  result.value = infoCache.get(cacheKey(name)) ?? null
  err.value = ''
  loading.value = inflightFor.value === name
  if (tab.value === 'sysinfo') scheduleLoad()
})
watch(tab, (t) => {
  if (t === 'sysinfo') scheduleLoad()
  else cancelScheduled()
})
onMounted(() => {
  if (tab.value === 'sysinfo') scheduleLoad()
})
onBeforeUnmount(cancelScheduled)

async function runPing(): Promise<void> {
  if (!cardName.value || pingLoading.value) return
  pingLoading.value = true
  try {
    const r = await api.egressTest(cardName.value, pingTargets.value, '')
    if (r.ping) pingRes.value = r.ping
  } finally {
    pingLoading.value = false
  }
}

async function runDns(): Promise<void> {
  if (!cardName.value || dnsLoading.value) return
  dnsLoading.value = true
  try {
    const r = await api.egressTest(cardName.value, '', dnsTargets.value)
    if (r.dns) dnsRes.value = r.dns
  } finally {
    dnsLoading.value = false
  }
}

function copyText(text: string): void {
  void navigator.clipboard.writeText(text).then(() => toast.ok(t('sysinfo.toast.copied')))
}
</script>

<template>
  <div class="flex h-full min-h-0 flex-col">
    <!-- 工具栏 -->
    <div class="flex h-10 shrink-0 items-center gap-2 border-b border-line px-3">
      <Activity class="size-3.5 text-ink-3" />
      <span class="text-[12px] font-medium">{{ t('sysinfo.title') }}</span>
      <span v-if="cardName" class="text-[11px] text-ink-3">@ {{ cardName }}</span>
      <Badge v-else tone="warn">{{ t('common.noCard') }}</Badge>
      <span class="flex-1" />
      <Btn v-if="!isPHP && result?.info" variant="ghost" size="sm" @click="copyText(result?.info ?? '')">
        <Copy class="size-3" />{{ t('sysinfo.copy') }}
      </Btn>
      <Btn variant="primary" size="sm" :loading="loading" :disabled="!cardName" @click="reloadInfo">
        <RefreshCw class="size-3" />{{ t('sysinfo.read') }}
      </Btn>
    </div>

    <div class="flex min-h-0 flex-1 flex-col overflow-y-auto p-3">
      <!-- 未选择卡片 -->
      <div v-if="!cardName" class="flex h-full items-center justify-center text-[12px] text-ink-3">
        {{ t('common.pickCard') }}
      </div>

      <template v-else>
        <!-- 出网探测：放在系统信息上方，先确认目标能否出网，再看 phpinfo/文本 -->
        <div class="mb-3 grid grid-cols-1 gap-3 xl:grid-cols-2">
          <div class="rounded-lg border border-line bg-app p-3">
            <div class="flex items-center gap-2">
              <Globe class="size-3.5 text-ink-3" />
              <span class="text-[11.5px] font-medium text-ink-2">{{ t('sysinfo.pingTitle') }}</span>
              <span class="flex-1" />
              <Badge v-if="pingRes" :tone="pingRes.reachable ? 'ok' : 'danger'">
                {{ pingRes.reachable ? t('sysinfo.reachable') : t('sysinfo.unreachable') }}
              </Badge>
            </div>
            <div class="mt-2 flex items-center gap-2">
              <input
                v-model="pingTargets"
                :placeholder="t('sysinfo.pingPlaceholder')"
                class="h-7 min-w-0 flex-1 rounded-md border border-line bg-surface px-2 text-[12px] outline-none placeholder:text-ink-3 focus:border-accent/40"
                @keydown.enter="runPing"
              />
              <Btn variant="outline" size="sm" :loading="pingLoading" :disabled="!cardName" @click="runPing">
                <Play class="size-3" />{{ t('sysinfo.detect') }}
              </Btn>
            </div>
            <pre v-if="pingRes" class="mt-2 min-h-[52px] rounded border border-line/60 bg-surface p-2 font-mono text-[11.5px] whitespace-pre-wrap text-ink-2">{{ pingRes.message }}</pre>
            <div v-if="pingRes?.caps" class="mt-1 text-[10px] text-ink-3">
              {{ t('sysinfo.caps', { caps: pingRes.caps }) }}
            </div>
          </div>

          <div class="rounded-lg border border-line bg-app p-3">
            <div class="flex items-center gap-2">
              <Globe class="size-3.5 text-ink-3" />
              <span class="text-[11.5px] font-medium text-ink-2">{{ t('sysinfo.dnsTitle') }}</span>
              <span class="flex-1" />
              <Badge v-if="dnsRes" :tone="dnsRes.reachable ? 'ok' : 'danger'">
                {{ dnsRes.reachable ? t('sysinfo.dnsOk') : t('sysinfo.dnsFail') }}
              </Badge>
            </div>
            <div class="mt-2 flex items-center gap-2">
              <input
                v-model="dnsTargets"
                :placeholder="t('sysinfo.dnsPlaceholder')"
                class="h-7 min-w-0 flex-1 rounded-md border border-line bg-surface px-2 text-[12px] outline-none placeholder:text-ink-3 focus:border-accent/40"
                @keydown.enter="runDns"
              />
              <Btn variant="outline" size="sm" :loading="dnsLoading" :disabled="!cardName" @click="runDns">
                <Play class="size-3" />{{ t('sysinfo.detect') }}
              </Btn>
            </div>
            <pre v-if="dnsRes" class="mt-2 min-h-[52px] rounded border border-line/60 bg-surface p-2 font-mono text-[11.5px] whitespace-pre-wrap text-ink-2">{{ dnsRes.message }}</pre>
            <div v-if="dnsRes?.caps" class="mt-1 text-[10px] text-ink-3">
              {{ t('sysinfo.caps', { caps: dnsRes.caps }) }}
            </div>
          </div>
        </div>

        <!-- GL9/TS10：保存探测目标 + 一键全部检测（对齐 Java SysInfoPanel 的「保存配置」「🚀 全部检测」） -->
        <div class="mb-3 flex items-center gap-2">
          <Btn variant="soft" size="sm" :disabled="!cardName" @click="saveProbeTargets">
            <Save class="size-3" />{{ t('sysinfo.saveTargets') }}
          </Btn>
          <Btn variant="outline" size="sm" :loading="probing" :disabled="!cardName" @click="runAllProbes">
            <Play class="size-3" />{{ t('sysinfo.detectAll') }}
          </Btn>
        </div>

        <!-- 加载中（含后台调度等待：面板先行渲染，空闲时才真正发请求） -->
        <div v-if="loading || scheduledFor" class="flex items-center gap-2 py-6 text-[12px] text-ink-3">
          <RefreshCw class="size-3.5 anim-spin" />{{ t('sysinfo.loading') }}
        </div>

        <!-- 错误 -->
        <div v-else-if="err || (result && !result.success)" class="rounded-lg border border-danger/40 bg-danger/8 px-3 py-2 text-[12px] text-danger">
          {{ err || result?.message || t('sysinfo.loadFailed') }}
          <Btn variant="outline" size="sm" class="ml-2" @click="reloadInfo">{{ t('common.retry') }}</Btn>
        </div>

        <template v-else-if="result">
          <!-- PHP：只显示 phpinfo（所有 PHP 连接类型统一；拿不到 HTML 时明确提示，不回退自定义文本） -->
          <div v-if="isPHP" class="overflow-hidden rounded-lg border border-line bg-white">
            <iframe v-if="result.infoHtml" :srcdoc="result.infoHtml" sandbox="" class="h-[560px] w-full bg-white" />
            <div v-else class="bg-app px-3 py-6 text-center text-[12px] text-ink-3">
              {{ t('sysinfo.phpinfoEmpty') }}
            </div>
          </div>

          <!-- 文本视图（非 PHP 语言）：撑满剩余高度，避免底部白色空洞 -->
          <div v-else class="flex min-h-[320px] flex-1 flex-col overflow-hidden rounded-lg border border-line bg-term">
            <div class="flex shrink-0 items-center gap-2 border-b border-line px-3 py-2">
              <span class="text-[11.5px] font-medium text-ink-2">{{ t('sysinfo.textView') }}</span>
            </div>
            <pre class="min-h-0 flex-1 overflow-auto p-3 font-mono text-[12px] leading-[1.7] whitespace-pre-wrap text-term-ink">{{ result.info || t('sysinfo.empty') }}</pre>
          </div>
        </template>
      </template>
    </div>
  </div>
</template>
