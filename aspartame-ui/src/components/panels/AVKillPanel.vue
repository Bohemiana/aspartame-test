<script setup lang="ts">
/**
 * 关闭杀软页签：lsass 注入强杀杀软进程（AVKiller 思路）。
 * 探测运行中的杀软 → 上传注入器 → start /b 常驻 → 轮询日志/进程 → 停止与清理。
 */
import { Copy, Play, RefreshCw, ShieldOff, Square } from '@lucide/vue'
import { computed, onBeforeUnmount, ref, watch } from 'vue'

import { useAutoRun } from '../../composables/useAutoRun'
import { confirmAction } from '../../composables/useConfirm'
import { useToast } from '../../composables/useToast'
import { api } from '../../lib/api'
import { formatBytes } from '../../lib/format'
import { t } from '../../lib/i18n'
import { beginTransfer, transferById } from '../../lib/transfers'
import type { AVKillProbeResult, AVKillStartResult, AVKillStatusResult } from '../../lib/types'
import { selectedCard, tab } from '../../store'
import Badge from '../ui/Badge.vue'
import Btn from '../ui/Btn.vue'
import AppSelect from '../ui/AppSelect.vue'
import MiniBar from '../ui/MiniBar.vue'

const toast = useToast()
const cardName = computed(() => selectedCard.value?.name ?? '')

const probe = ref<AVKillProbeResult | null>(null)
const probing = ref(false)

const names = ref('')
const interval = ref(500)
const mode = ref('hijack')
const once = ref(false)
const dir = ref('')

const starting = ref(false)
const startInfo = ref<AVKillStartResult | null>(null)
const tid = ref('')
const transferInfo = computed(() => {
  const info = transferById(tid.value)
  return info && info.state === 'active' ? info : null
})

const status = ref<AVKillStatusResult | null>(null)
const statusLoading = ref(false)
const stopping = ref(false)
const cleanup = ref(true)

/** 前端本地等待上限：目标被 AV/通道阻塞时不再无限等后端。 */
const LOCAL_START_TIMEOUT_MS = 45_000

const job = computed(() => (startInfo.value?.success ? startInfo.value : null))
const running = computed(() => probe.value?.running ?? [])
const targetNames = computed(() => startInfo.value?.names ?? [])
const logText = computed(() => status.value?.log || startInfo.value?.output || '')
const busy = computed(() => starting.value || statusLoading.value || stopping.value)

let pollTimer: number | undefined
let pollGen = 0

function stopPolling(): void {
  if (pollTimer) {
    window.clearInterval(pollTimer)
    pollTimer = undefined
  }
}

function startPolling(): void {
  stopPolling()
  if (!job.value?.log) return
  pollTimer = window.setInterval(() => void pollStatus(), 3000)
  void pollStatus()
}

async function runProbe(): Promise<void> {
  const name = cardName.value
  if (!name || probing.value) return
  probing.value = true
  try {
    const r = await api.avkillProbe(name)
    if (cardName.value !== name) return
    probe.value = r
    if (!dir.value && r.dirs?.length) dir.value = r.dirs[0] ?? ''
  } catch (e) {
    probe.value = {
      success: false,
      windows: false,
      tool: '',
      toolSize: 0,
      user: '',
      isSystem: false,
      running: [],
      defaults: [],
      dirs: [],
      message: e instanceof Error ? e.message : String(e),
    }
    toast.err(t('avkill.probeFailed'), e instanceof Error ? e.message : String(e))
  } finally {
    probing.value = false
  }
}

async function startKill(): Promise<void> {
  const name = cardName.value
  if (!name || starting.value) return
  if (!(await confirmAction(t('avkill.confirm'), { danger: true, okText: t('avkill.start') }))) return
  const gen = ++pollGen
  starting.value = true
  startInfo.value = null
  status.value = null
  stopPolling()
  tid.value = beginTransfer('up')
  try {
    const r = await api.avkillStart({
      name,
      dir: dir.value.trim() || undefined,
      names: names.value.trim() || undefined,
      interval: Math.min(60000, Math.max(100, interval.value || 500)),
      mode: mode.value,
      once: once.value,
      transferId: tid.value,
    }, LOCAL_START_TIMEOUT_MS)
    if (gen !== pollGen || cardName.value !== name) return
    startInfo.value = r
    if (r.success) {
      toast.ok(
        t('avkill.started'),
        t('avkill.startedBody', { pid: r.pid ?? 0, n: r.names?.length ?? 0 }),
      )
      startPolling()
    } else {
      toast.err(t('avkill.startFailed'), r.message)
    }
  } catch (e) {
    if (gen !== pollGen) return
    const timedOut =
      (e instanceof DOMException && e.name === 'AbortError') ||
      (e instanceof Error && e.name === 'AbortError')
    toast.err(
      t('avkill.startFailed'),
      timedOut
        ? t('avkill.localTimeout', { s: Math.round(LOCAL_START_TIMEOUT_MS / 1000) })
        : e instanceof Error
          ? e.message
          : String(e),
    )
  } finally {
    if (gen === pollGen) {
      starting.value = false
      tid.value = ''
    }
  }
}

async function pollStatus(): Promise<void> {
  const name = cardName.value
  const log = job.value?.log
  if (!name || !log || statusLoading.value) return
  const gen = pollGen
  statusLoading.value = true
  try {
    const r = await api.avkillStatus({ name, log })
    if (gen !== pollGen || cardName.value !== name) return
    status.value = r
    if (r.killed || (r.ready && !r.alive)) stopPolling()
  } catch {
    /* 轮询失败静默，下一轮继续 */
  } finally {
    if (gen === pollGen) statusLoading.value = false
  }
}

async function stopKill(): Promise<void> {
  const name = cardName.value
  if (!name || stopping.value) return
  stopping.value = true
  try {
    const paths = [startInfo.value?.exe, startInfo.value?.bat, startInfo.value?.log].filter(
      (p): p is string => !!p,
    )
    const r = await api.avkillStop({
      name,
      log: startInfo.value?.log,
      cleanup: cleanup.value,
      paths,
    })
    if (r.success) {
      toast.ok(
        t('avkill.stopOk'),
        r.cleaned?.length ? t('avkill.cleaned', { n: r.cleaned.length }) : r.message,
      )
      if (r.cleaned?.length) {
        startInfo.value = null
        status.value = null
      }
    } else {
      toast.err(t('avkill.stopFailed'), r.message)
    }
    stopPolling()
  } catch (e) {
    toast.err(t('avkill.stopFailed'), e instanceof Error ? e.message : String(e))
  } finally {
    stopping.value = false
  }
}

function copyLog(): void {
  if (!logText.value) return
  void navigator.clipboard.writeText(logText.value).then(() => toast.ok(t('avkill.toast.copied')))
}

function resetJob(): void {
  pollGen++
  stopPolling()
  startInfo.value = null
  status.value = null
  starting.value = false
  stopping.value = false
}

watch(cardName, () => {
  resetJob()
  names.value = ''
  dir.value = ''
  probe.value = null
  if (tab.value === 'sec-avkill') void runProbe()
})

watch(tab, (v) => {
  if (v !== 'sec-avkill') {
    stopPolling()
    return
  }
  if (job.value?.log) startPolling()
})

useAutoRun('sec-avkill', () => void runProbe())

onBeforeUnmount(stopPolling)
</script>

<template>
  <div class="flex h-full min-h-0 flex-col">
    <div class="min-h-0 flex-1 overflow-y-auto p-3">
      <div v-if="!cardName" class="flex h-full items-center justify-center text-[12px] text-ink-3">
        {{ t('avkill.needCard') }}
      </div>

      <template v-else>
        <div class="flex flex-wrap items-center gap-2">
          <Btn variant="primary" size="sm" :loading="probing" @click="runProbe">
            <ShieldOff class="size-3" />{{ probing ? t('avkill.probing') : t('avkill.probe') }}
          </Btn>
          <Badge v-if="probe?.success" tone="muted">
            {{ t('avkill.user') }}: {{ probe.user || '?' }}
          </Badge>
          <Badge v-if="probe?.success && probe.isSystem" tone="ok">{{ t('avkill.systemUser') }}</Badge>
          <Badge v-if="probe?.toolSize" tone="muted">
            {{ t('avkill.tool') }}: {{ probe.tool }} · {{ formatBytes(probe.toolSize) }}
          </Badge>
          <span class="flex-1" />
          <MiniBar v-if="transferInfo" :info="transferInfo" bar-class="w-24" />
          <Btn
            v-if="job?.log"
            variant="ghost"
            size="sm"
            :loading="statusLoading"
            @click="pollStatus"
          >
            <RefreshCw class="size-3" />{{ t('avkill.refresh') }}
          </Btn>
        </div>

        <p class="mt-2 text-[10.5px] leading-relaxed text-ink-3">{{ t('avkill.subtitle') }}</p>
        <div class="mt-2 rounded-lg border border-warn/40 bg-warn/8 px-3 py-2 text-[11px] leading-relaxed text-warn">
          {{ t('avkill.warn') }}
        </div>
        <div
          v-if="probe?.success && !probe.isSystem"
          class="mt-1.5 rounded-lg border border-line bg-app px-3 py-2 text-[11px] leading-relaxed text-ink-2"
        >
          {{ t('avkill.needAdmin') }}
        </div>
        <div
          v-if="probe && !probe.windows"
          class="mt-1.5 rounded-lg border border-danger/40 bg-danger/8 px-3 py-2 text-[11px] text-danger"
        >
          {{ probe.message || t('avkill.notWindows') }}
        </div>

        <!-- 探测到的杀软进程 -->
        <template v-if="probe?.success">
          <div class="mt-3 flex items-center gap-2">
            <span class="text-[11.5px] font-medium text-ink-2">
              {{ t('avkill.running', { n: running.length }) }}
            </span>
            <span class="flex-1" />
            <span v-if="probe.defaults.length" class="text-[10px] text-ink-3">
              {{ t('avkill.namesPlaceholder', { n: probe.defaults.length }) }}
            </span>
          </div>
          <div v-if="running.length" class="mt-1.5 space-y-1.5">
            <div
              v-for="a in running"
              :key="a.name"
              class="rounded-lg border border-danger/30 bg-danger/5 px-3 py-2"
            >
              <div class="flex flex-wrap items-center gap-1.5">
                <Badge tone="danger">{{ a.name }}</Badge>
                <span
                  v-for="p in a.processes"
                  :key="p"
                  class="rounded border border-line bg-surface px-1.5 py-0.5 font-mono text-[10.5px] text-ink-2"
                >
                  {{ p }}
                </span>
              </div>
            </div>
          </div>
          <div v-else class="mt-1.5 rounded-lg border border-line bg-app px-3 py-2 text-[11px] leading-relaxed text-ink-3">
            {{ t('avkill.none') }}<br />{{ t('avkill.noneHint') }}
          </div>
        </template>

        <!-- 参数 -->
        <div class="mt-3 rounded-lg border border-line bg-app p-3">
          <label class="block">
            <span class="mb-1 block text-[11px] text-ink-3">{{ t('avkill.names') }}</span>
            <input
              v-model="names"
              :placeholder="t('avkill.namesPlaceholder', { n: probe?.defaults?.length ?? 0 })"
              class="h-7.5 w-full rounded-md border border-line bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-ink-3 focus:border-accent/40"
            />
          </label>
          <div class="mt-2 flex flex-wrap items-end gap-2">
            <label class="block w-32">
              <span class="mb-1 block text-[11px] text-ink-3">{{ t('avkill.interval') }}</span>
              <input
                v-model.number="interval"
                type="number"
                min="100"
                max="60000"
                step="100"
                class="h-7.5 w-full rounded-md border border-line bg-surface px-2 font-mono text-[11px] outline-none focus:border-accent/40"
              />
            </label>
            <label class="block w-44">
              <span class="mb-1 block text-[11px] text-ink-3">{{ t('avkill.mode') }}</span>
              <AppSelect
                v-model="mode"
                :options="[
                  { value: 'hijack', label: t('avkill.mode.hijack') },
                  { value: 'thread', label: t('avkill.mode.thread') },
                ]"
                class="h-7.5 w-full rounded-md border border-line bg-surface px-2 text-[11.5px] outline-none focus:border-accent/40"
              />
            </label>
            <label class="block min-w-[200px] flex-1">
              <span class="mb-1 block text-[11px] text-ink-3">{{ t('avkill.dir') }}</span>
              <input
                v-model="dir"
                :placeholder="t('avkill.dirPlaceholder', { dir: probe?.dirs?.[0] ?? 'C:/Windows/Temp' })"
                class="h-7.5 w-full rounded-md border border-line bg-surface px-2 font-mono text-[11px] outline-none placeholder:text-ink-3 focus:border-accent/40"
              />
            </label>
            <label class="flex h-7.5 items-center gap-1.5 text-[11px] text-ink-2" :title="t('avkill.onceHint')">
              <input v-model="once" type="checkbox" class="size-3.5 accent-[var(--accent)]" />
              {{ t('avkill.once') }}
            </label>
          </div>
          <div class="mt-2 flex flex-wrap items-center gap-2">
            <Btn
              variant="danger"
              size="sm"
              class="border border-danger/40 bg-danger/10"
              :loading="starting"
              :disabled="busy || probe?.windows === false"
              @click="startKill"
            >
              <Play class="size-3" />{{ starting ? t('avkill.starting') : t('avkill.start') }}
            </Btn>
            <Btn variant="outline" size="sm" :loading="stopping" :disabled="!job" @click="stopKill">
              <Square class="size-3" />{{ stopping ? t('avkill.stopping') : t('avkill.stop') }}
            </Btn>
            <label class="flex items-center gap-1.5 text-[10.5px] text-ink-3">
              <input v-model="cleanup" type="checkbox" class="size-3.5 accent-[var(--accent)]" />
              {{ t('avkill.cleanupFiles') }}
            </label>
            <span class="flex-1" />
            <span class="text-[10px] text-ink-3">{{ t('avkill.modeHint') }}</span>
          </div>
        </div>

        <!-- 启动结果 / 运行状态 -->
        <div v-if="startInfo" class="mt-3 rounded-lg border border-line bg-app p-3">
          <div class="flex flex-wrap items-center gap-2">
            <Badge :tone="startInfo.success ? 'ok' : 'danger'">
              {{ startInfo.success ? t('avkill.started') : t('avkill.startFailed') }}
            </Badge>
            <Badge v-if="startInfo.success && startInfo.pid" tone="muted">
              PID {{ startInfo.pid }}
            </Badge>
            <span v-if="startInfo.success" class="text-[10.5px] text-ink-3">
              {{ t('avkill.startedBody', { pid: startInfo.pid ?? 0, n: targetNames.length }) }}
            </span>
          </div>
          <p v-if="!startInfo.success" class="mt-1.5 break-all text-[11px] text-warn">
            {{ startInfo.message }}
          </p>
          <div v-if="startInfo.success && targetNames.length" class="mt-2 flex items-start gap-1.5">
            <span class="shrink-0 text-[10px] text-ink-3">{{ t('avkill.namesUsed') }}</span>
            <div class="flex min-w-0 flex-wrap gap-1">
              <span
                v-for="n in targetNames"
                :key="n"
                class="rounded border border-line bg-surface px-1.5 py-0.5 font-mono text-[10.5px] text-ink-2"
              >
                {{ n }}
              </span>
            </div>
          </div>

          <div v-if="job" class="mt-2 flex flex-wrap items-center gap-2">
            <Badge v-if="status?.killed" tone="ok">{{ t('avkill.killed') }}</Badge>
            <Badge v-if="status?.ready && status?.alive" tone="ok">
              {{ t('avkill.status.ready', { pid: status?.pid ?? 0 }) }}
            </Badge>
            <Badge v-else-if="status?.ready" tone="warn">{{ t('avkill.status.exited') }}</Badge>
            <Badge v-else tone="muted">{{ t('avkill.status.pending') }}</Badge>
            <span v-if="status?.error" class="break-all text-[10.5px] text-danger">{{ status.error }}</span>
            <span class="flex-1" />
            <span class="text-[10px] text-ink-3">{{ t('avkill.autoNote') }}</span>
          </div>
        </div>

        <!-- 日志 -->
        <div
          v-if="startInfo?.success || logText"
          class="mt-3 overflow-hidden rounded-lg border border-line bg-term"
        >
          <div class="flex items-center gap-2 border-b border-line/60 bg-surface px-3 py-1.5">
            <span class="font-mono text-[11px] text-ink-2">{{ t('avkill.log') }}</span>
            <span class="flex-1" />
            <Btn v-if="logText" variant="ghost" size="sm" @click="copyLog">
              <Copy class="size-3" />{{ t('avkill.copyLog') }}
            </Btn>
          </div>
          <pre class="max-h-[360px] min-h-[80px] overflow-auto p-3 font-mono text-[11px] leading-[1.7] whitespace-pre-wrap text-term-ink">{{ logText || t('avkill.noLog') }}</pre>
        </div>
      </template>
    </div>
  </div>
</template>
