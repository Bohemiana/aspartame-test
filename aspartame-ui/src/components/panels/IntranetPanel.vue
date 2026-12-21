<script setup lang="ts">
/**
 * 内网扫描页（Stage 7）：网段自动发现（IP/掩码/网关/ARP）、存活探测（TTL/OS 指纹）、端口扫描（20 常用端口）。
 */
import { Network, Play, Radar, RefreshCw, Search, Square, X } from '@lucide/vue'
import { computed, onBeforeUnmount, reactive, ref } from 'vue'

import { useAutoRun } from '../../composables/useAutoRun'
import { useToast } from '../../composables/useToast'
import { api } from '../../lib/api'
import { t } from '../../lib/i18n'
import type { ScanHost, SegmentInfo } from '../../lib/types'
import { selectedCard } from '../../store'
import Badge from '../ui/Badge.vue'
import IconBtn from '../ui/IconBtn.vue'
import Btn from '../ui/Btn.vue'

const toast = useToast()
const cardName = computed(() => selectedCard.value?.name ?? '')

const segment = ref('192.168.1.0/24')
const scanning = ref(false)
const hosts = ref<ScanHost[]>([])
const scanMsg = ref('')
// TS11：逐网段进度（x/y）+ 主机详情 / 端口结果弹窗
const segIndex = ref(0)
const segTotal = ref(0)
const currentSeg = ref('')
const hostDetail = ref<ScanHost | null>(null)
const portDialog = ref<{ ip: string; ports: number[]; message: string } | null>(null)
let scanCtrl: AbortController | null = null

const discovering = ref(false)
const segments = ref<SegmentInfo[]>([])
const discoverMsg = ref('')
const segChecked = reactive<Record<string, boolean>>({})

const checkedSegments = computed(() => segments.value.filter((s) => segChecked[s.full]).map((s) => s.full))

function toggleSegment(s: SegmentInfo): void {
  segChecked[s.full] = !segChecked[s.full]
  if (segChecked[s.full]) useSegment(s)
}

const portsByIp = reactive<Record<string, number[]>>({})
const portsLoading = ref('')
const portsMsg = reactive<Record<string, string>>({})

async function discover(): Promise<void> {
  if (!cardName.value || discovering.value) return
  discovering.value = true
  try {
    const res = await api.discoverSegments(cardName.value)
    segments.value = res.segments
    for (const key of Object.keys(segChecked)) {
      if (!res.segments.some((s) => s.full === key)) delete segChecked[key]
    }
    discoverMsg.value = res.message
  } finally {
    discovering.value = false
  }
}

// GL7：进面板/切换卡片自动跑网段发现（对齐 Java IntranetInfoPanel.autoRunCheck；失败静默可重试）
useAutoRun('intranet', discover)

async function scan(): Promise<void> {
  if (!cardName.value || scanning.value) return
  const targets = checkedSegments.value.length ? checkedSegments.value : [segment.value.trim()]
  if (!targets[0]) {
    scanMsg.value = t('inet.err.scanFailed')
    return
  }
  scanning.value = true
  scanMsg.value = ''
  hosts.value = []
  // TS11：逐网段进度（x/y）
  segIndex.value = 0
  segTotal.value = targets.length
  currentSeg.value = ''
  const ctrl = new AbortController()
  scanCtrl = ctrl
  const byIP = new Map<string, ScanHost>()
  try {
    for (const seg of targets) {
      if (ctrl.signal.aborted) break
      currentSeg.value = seg
      segIndex.value += 1
      const res = await api.intranetScan(cardName.value, seg, ctrl.signal)
      if (!res.success) {
        scanMsg.value = res.message || t('inet.err.scanFailed')
        continue
      }
      for (const h of res.hosts) byIP.set(h.ip, h)
      hosts.value = [...byIP.values()]
      scanMsg.value = res.message
    }
    if (targets.length > 1 && !ctrl.signal.aborted) {
      scanMsg.value = t('inet.scanSummary', { n: byIP.size, segs: targets.length })
    }
  } catch (err) {
    if (ctrl.signal.aborted) scanMsg.value = t('inet.stopped')
    else throw err
  } finally {
    if (scanCtrl === ctrl) scanCtrl = null
    scanning.value = false
  }
}

function stopScan(): void {
  scanCtrl?.abort()
}

async function scanPorts(h: ScanHost): Promise<void> {
  if (!cardName.value || portsLoading.value) return
  portsLoading.value = h.ip
  try {
    const res = await api.intranetPorts(cardName.value, h.ip)
    portsByIp[h.ip] = res.openPorts
    portsMsg[h.ip] = res.message
    // TS11：端口结果对话框（对齐 Java 的端口结果弹窗）
    portDialog.value = { ip: h.ip, ports: res.openPorts ?? [], message: res.message ?? '' }
    if (!res.success) toast.info(t('inet.toast.portFailed'), res.message)
  } finally {
    portsLoading.value = ''
  }
}

/** TS11：双击主机 → 详情弹窗（IP/TTL/OS/设备类型/端口）。 */
function openHostDetail(h: ScanHost): void {
  hostDetail.value = h
}

function useSegment(s: SegmentInfo): void {
  segment.value = s.full || s.network + s.cidr
}

onBeforeUnmount(() => scanCtrl?.abort())
</script>

<template>
  <div class="flex h-full min-h-0 flex-col">
    <div class="flex min-h-0 flex-1 flex-col p-3">
      <!-- 网段输入 -->
      <div class="flex shrink-0 items-center gap-2">
        <input
          v-model="segment"
          :placeholder="t('inet.placeholder')"
          class="h-7.5 min-w-0 flex-1 rounded-md border border-line bg-app px-2.5 font-mono text-[12px] outline-none placeholder:text-ink-3 focus:border-accent/40"
          @keydown.enter="scan"
        />
        <Btn variant="ghost" size="sm" :loading="discovering" :disabled="!cardName" @click="discover">
          <Network class="size-3" />{{ t('inet.discover') }}
        </Btn>
        <Btn variant="primary" size="sm" :loading="scanning" :disabled="!cardName" @click="scan">
          <Search class="size-3" />{{ t('inet.scan') }}
        </Btn>
        <Btn v-if="scanning" variant="danger" size="sm" @click="stopScan">
          <Square class="size-3" />{{ t('inet.stop') }}
        </Btn>
      </div>

      <!-- 发现的网段（TS9：6 列表格 + 多选） -->
      <div v-if="segments.length" class="mt-2 shrink-0 overflow-hidden rounded-lg border border-line bg-app">
        <table class="w-full border-collapse text-[11.5px]">
          <thead class="bg-surface">
            <tr class="text-left text-[10.5px] text-ink-3">
              <th class="w-10 border-b border-line px-2 py-1 font-medium">{{ t('inet.col.select') }}</th>
              <th class="border-b border-line px-2 py-1 font-medium">{{ t('inet.col.network') }}</th>
              <th class="border-b border-line px-2 py-1 font-medium">{{ t('inet.col.netmask') }}</th>
              <th class="border-b border-line px-2 py-1 font-medium">{{ t('inet.col.cidr') }}</th>
              <th class="border-b border-line px-2 py-1 font-medium">{{ t('inet.col.gateway') }}</th>
              <th class="border-b border-line px-2 py-1 font-medium">{{ t('inet.col.source') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="s in segments"
              :key="s.full"
              class="cursor-pointer odd:bg-app/40 hover:bg-hover"
              :class="segChecked[s.full] ? 'bg-accent/6' : ''"
              @click="useSegment(s)"
            >
              <td class="border-b border-line/60 px-2 py-1" @click.stop>
                <input
                  type="checkbox"
                  class="accent-(--accent)"
                  :checked="!!segChecked[s.full]"
                  :aria-label="s.full"
                  @change="toggleSegment(s)"
                />
              </td>
              <td class="border-b border-line/60 px-2 py-1 font-mono text-ink">{{ s.network }}</td>
              <td class="border-b border-line/60 px-2 py-1 font-mono text-ink-2">{{ s.netmask }}</td>
              <td class="border-b border-line/60 px-2 py-1 font-mono text-ink-2">{{ s.cidr }}</td>
              <td class="border-b border-line/60 px-2 py-1 font-mono text-ink-2">{{ s.gateway || '—' }}</td>
              <td class="border-b border-line/60 px-2 py-1 text-ink-3">{{ s.source }}</td>
            </tr>
          </tbody>
        </table>
        <p class="px-2 py-1 text-[10.5px] text-ink-3">{{ t('inet.segHint') }}</p>
      </div>

      <p v-if="discoverMsg" class="mt-1.5 shrink-0 text-[10.5px] text-ink-3">{{ discoverMsg }}</p>

      <!-- TS11：逐网段进度（x/y） -->
      <div v-if="scanning" class="mt-2 flex shrink-0 items-center gap-2 text-[11px] text-ink-3">
        <RefreshCw class="size-3.5 anim-spin" />
        <span>{{ t('inet.progress', { i: segIndex, n: segTotal, seg: currentSeg }) }}</span>
        <div class="h-1 w-40 overflow-hidden rounded-full bg-app">
          <div
            class="h-full rounded-full bg-accent transition-[width]"
            :style="{ width: `${segTotal ? Math.round((segIndex / segTotal) * 100) : 0}%` }"
          />
        </div>
      </div>

      <!-- 结果 -->
      <div class="mt-2 min-h-0 flex-1 overflow-auto rounded-lg border border-line bg-app">
        <table class="w-full border-collapse text-[12px]">
          <thead class="sticky top-0 z-1 bg-surface">
            <tr class="text-left text-[11px] text-ink-3">
              <th class="border-b border-line px-3 py-1.5 font-medium">{{ t('inet.col.ip') }}</th>
              <th class="border-b border-line px-3 py-1.5 font-medium">{{ t('inet.col.ttl') }}</th>
              <th class="border-b border-line px-3 py-1.5 font-medium">{{ t('inet.col.fingerprint') }}</th>
              <th class="border-b border-line px-3 py-1.5 font-medium">{{ t('inet.col.device') }}</th>
              <th class="border-b border-line px-3 py-1.5 font-medium">{{ t('inet.col.ports') }}</th>
              <th class="border-b border-line px-3 py-1.5 font-medium"></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="h in hosts" :key="h.ip" class="odd:bg-app/40" @dblclick="openHostDetail(h)">
              <td class="border-b border-line/60 px-3 py-1.5 font-mono text-ink">{{ h.ip }}</td>
              <td class="border-b border-line/60 px-3 py-1.5 font-mono text-ink-2">{{ h.ttl ?? '—' }}</td>
              <td class="border-b border-line/60 px-3 py-1.5">
                <Badge :tone="h.os === 'Windows' ? 'info' : h.os === 'Router' ? 'warn' : h.os === 'Linux' ? 'ok' : 'muted'">
                  {{ h.os }}
                </Badge>
              </td>
              <td class="border-b border-line/60 px-3 py-1.5 text-ink-2">{{ h.deviceType }}</td>
              <td class="border-b border-line/60 px-3 py-1.5 font-mono text-ink-2">
                {{ portsByIp[h.ip]?.length ? portsByIp[h.ip]?.join(', ') : '—' }}
              </td>
              <td class="border-b border-line/60 px-3 py-1.5 text-right">
                <Btn variant="ghost" size="sm" :loading="portsLoading === h.ip" @click="scanPorts(h)">
                  <Play class="size-3" />{{ t('inet.portBtn') }}
                </Btn>
              </td>
            </tr>
            <tr v-if="hosts.length === 0">
              <td colspan="6" class="px-3 py-6 text-center text-[11.5px] text-ink-3">
                <template v-if="scanning"><RefreshCw class="mr-1 inline size-3.5 anim-spin" />{{ t('inet.scanning') }}</template>
                <template v-else-if="scanMsg">{{ scanMsg }}</template>
                <template v-else>{{ t('inet.idle') }}</template>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <p v-if="hosts.length > 0 && scanMsg" class="mt-1.5 shrink-0 text-[10.5px] text-ink-3">{{ scanMsg }}</p>
    </div>

    <!-- TS11：主机详情弹窗（双击主机行） -->
    <div
      v-if="hostDetail"
      class="absolute inset-0 z-40 grid place-items-center bg-black/40"
      @click.self="hostDetail = null"
    >
      <div class="w-[420px] rounded-lg border border-line bg-surface p-4 shadow-pop">
        <div class="flex items-center gap-2">
          <Radar class="size-3.5 text-accent" />
          <span class="font-mono text-[13px] text-ink">{{ hostDetail.ip }}</span>
          <span class="flex-1" />
          <IconBtn size="sm" @click="hostDetail = null"><X class="size-3.5" /></IconBtn>
        </div>
        <div class="mt-3 space-y-1.5 text-[12px]">
          <div class="flex gap-3">
            <span class="w-20 shrink-0 text-ink-3">{{ t('inet.col.ip') }}</span>
            <span class="font-mono text-ink">{{ hostDetail.ip }}</span>
          </div>
          <div class="flex gap-3">
            <span class="w-20 shrink-0 text-ink-3">{{ t('inet.col.ttl') }}</span>
            <span class="font-mono text-ink">{{ hostDetail.ttl ?? '—' }}</span>
          </div>
          <div class="flex gap-3">
            <span class="w-20 shrink-0 text-ink-3">{{ t('inet.col.fingerprint') }}</span>
            <span class="text-ink">{{ hostDetail.os || '—' }}</span>
          </div>
          <div class="flex gap-3">
            <span class="w-20 shrink-0 text-ink-3">{{ t('inet.col.device') }}</span>
            <span class="text-ink">{{ hostDetail.deviceType || '—' }}</span>
          </div>
          <div class="flex gap-3">
            <span class="w-20 shrink-0 text-ink-3">{{ t('inet.col.ports') }}</span>
            <span class="font-mono text-ink">
              {{ portsByIp[hostDetail.ip]?.length ? portsByIp[hostDetail.ip]?.join(', ') : '—' }}
            </span>
          </div>
        </div>
        <div class="mt-3 flex items-center gap-2">
          <Btn
            variant="primary"
            size="sm"
            :loading="portsLoading === hostDetail.ip"
            @click="scanPorts(hostDetail)"
          >
            <Play class="size-3" />{{ t('inet.portBtn') }}
          </Btn>
          <span class="flex-1" />
          <Btn variant="ghost" size="sm" @click="hostDetail = null">{{ t('common.close') }}</Btn>
        </div>
      </div>
    </div>

    <!-- TS11：端口结果对话框 -->
    <div
      v-if="portDialog"
      class="absolute inset-0 z-40 grid place-items-center bg-black/40"
      @click.self="portDialog = null"
    >
      <div class="w-[360px] rounded-lg border border-line bg-surface p-4 shadow-pop">
        <div class="flex items-center gap-2">
          <Network class="size-3.5 text-accent" />
          <span class="font-mono text-[13px] text-ink">{{ portDialog.ip }}</span>
          <span class="flex-1" />
          <IconBtn size="sm" @click="portDialog = null"><X class="size-3.5" /></IconBtn>
        </div>
        <div class="mt-3 max-h-56 overflow-auto rounded-md border border-line bg-app p-2">
          <div v-if="portDialog.ports.length" class="flex flex-wrap gap-1">
            <Badge v-for="p in portDialog.ports" :key="p" tone="ok">{{ p }}</Badge>
          </div>
          <div v-else class="px-1 py-2 text-[11.5px] text-ink-3">{{ portDialog.message || t('inet.noOpenPorts') }}</div>
        </div>
        <div class="mt-3 flex justify-end">
          <Btn variant="ghost" size="sm" @click="portDialog = null">{{ t('common.close') }}</Btn>
        </div>
      </div>
    </div>
  </div>
</template>
