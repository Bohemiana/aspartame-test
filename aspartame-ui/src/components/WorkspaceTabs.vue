<script setup lang="ts">
import { Activity, Bug, Cpu, Crosshair, Database, FileCode2, Flame, FolderOpen, Key, KeyRound, KeySquare, Link2, LockKeyhole, Network, Package, Radar, Radio, ShieldAlert, ShieldOff, Terminal, Upload, Waypoints, Wifi } from '@lucide/vue'
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'

import type { TabKey } from '../lib/types'
import { t } from '../lib/i18n'
import { selected, selectedCard, tab, bypassStatusOf } from '../store'

// 当前连接专属页签（文字与顺序对齐 Java 详情窗）：系统信息 / 命令执行 /
// 文件管理 / 数据库管理 / 杀软识别 / 进程列表 / 网络连接 / 内网信息 /
// 反弹 Shell / PHP 绕过，另加提权信息、常用工具和页签内代理。
// 安全信息不再合并成一个页签里的二级子页，每个功能都是独立页签。
const CONNECTED_TABS: { key: TabKey; labelKey: string; icon: typeof FolderOpen }[] = [
  { key: 'sysinfo', labelKey: 'tab.sysinfo', icon: Activity },
  { key: 'terminal', labelKey: 'tab.terminal', icon: Terminal },
  { key: 'files', labelKey: 'tab.files', icon: FolderOpen },
  { key: 'database', labelKey: 'tab.database', icon: Database },
  { key: 'sec-av', labelKey: 'sec.sub.av', icon: ShieldAlert },
  { key: 'sec-avkill', labelKey: 'sec.sub.avkill', icon: ShieldOff },
  { key: 'sec-process', labelKey: 'sec.sub.process', icon: Cpu },
  { key: 'sec-netstat', labelKey: 'sec.sub.netstat', icon: Wifi },
  { key: 'intranet', labelKey: 'tab.intranet', icon: Radar },
  // 域信息只对 Windows 目标显示（域环境收集的命令不适用于 Linux 目标）。
  { key: 'domain', labelKey: 'tab.domain', icon: Network },
  { key: 'attack', labelKey: 'tab.attack', icon: Crosshair },
  { key: 'revshell', labelKey: 'tab.revshell', icon: Radio },
  { key: 'sec-bypass', labelKey: 'sec.sub.bypass', icon: Bug },
  { key: 'privesc', labelKey: 'tab.privesc', icon: KeyRound },
  { key: 'collect', labelKey: 'tab.collect', icon: KeySquare },
  { key: 'creds', labelKey: 'tab.creds', icon: Key },
  { key: 'potato', labelKey: 'tab.potato', icon: Flame },
  { key: 'toolbox', labelKey: 'tab.toolbox', icon: Package },
  // 卡片内的「WebShell 上传」：只上传到当前 WebShell，和右上角外部生成器完全分开。
  { key: 'webupload', labelKey: 'tab.webupload', icon: Upload },
  // 页签内的「代理」只针对当前 WebShell：上传 + 隧道，不显示生成。
  // 右上角「代理生成」是独立外部页：只生成/手动连接，不读写任何 WebShell。
  { key: 'agent', labelKey: 'tab.agent', icon: Waypoints },
]

const connected = computed(() => selected.value?.status === 'online')
const cardType = computed(() => selectedCard.value?.type || selected.value?.type || '')

// Windows 目标判定：OS 字段优先，其次按 Webshell 语言（ASP/ASPX/ASHX/ASMX 只能跑在 Windows）。
const isWindows = computed(() => {
  const os = selectedCard.value?.os || selected.value?.os || ''
  if (/win/i.test(os)) return true
  if (/linux|unix|darwin/i.test(os)) return false
  const type = cardType.value.trim().toUpperCase()
  return type === 'ASP' || type === 'ASPX' || type === 'ASHX' || type === 'ASMX'
})

// Potato 提权只对 Windows 有意义：OS 已明确是非 Windows 时不显示页签。
// OS 未知（例如刚建的 PHP/JSP 卡片）仍保留，用户可以进面板探测后再判断。
const isKnownNonWindows = computed(() => {
  const os = selectedCard.value?.os || selected.value?.os || ''
  return /linux|unix|darwin|macos|bsd|aix|solaris/i.test(os)
})

// PHP disable_functions 绕过只对 PHP 有效；其它语言不显示该页签。
// 域信息只对 Windows 目标有效。
// 未连接时也不显示 HTTP 代理（它需要已连接目标才能上传/起隧道）。
const tabs = computed(() => {
  const type = cardType.value.trim().toUpperCase()
  return CONNECTED_TABS.filter((x) => {
    if (x.key === 'agent' || x.key === 'webupload') return connected.value
    if (x.key === 'sec-bypass') return type === 'PHP'
    if (x.key === 'domain') return isWindows.value
    if (x.key === 'attack') return !isKnownNonWindows.value
    if (x.key === 'potato' || x.key === 'creds' || x.key === 'sec-avkill') return !isKnownNonWindows.value
    return true
  })
})

const listRef = ref<HTMLElement | null>(null)
const rects = ref<Partial<Record<TabKey, { left: number; width: number; top: number; height: number }>>>({})
let resizeObserver: ResizeObserver | null = null

function measure(): void {
  const el = listRef.value
  if (!el) return
  const next: Partial<Record<TabKey, { left: number; width: number; top: number; height: number }>> = {}
  for (const t of tabs.value) {
    const btn = el.querySelector<HTMLElement>(`[data-tab="${t.key}"]`)
    if (btn) {
      next[t.key] = {
        left: btn.offsetLeft,
        width: btn.offsetWidth,
        top: btn.offsetTop,
        height: btn.offsetHeight,
      }
    }
  }
  rects.value = next
}

const indicator = computed(() => rects.value[tab.value] ?? { left: 0, width: 0, top: 0, height: 0 })

// 连接元信息：地址 + 加密协议（优先取真实卡片；离线演示回落到连接模型）。
const connUrl = computed(() => selectedCard.value?.url || selected.value?.url || '')
const encryptor = computed(() => {
  const raw = (selectedCard.value?.encryptor || '').trim()
  if (!raw || raw.toLowerCase() === 'none' || raw.toLowerCase() === 'none_eval') {
    return raw ? raw.toUpperCase() : 'NONE'
  }
  return raw.toUpperCase()
})
const webshellName = computed(() => selectedCard.value?.name || selected.value?.name || '')

// 当前卡片的绕过状态：终端 WS 实时更新；没有实时记录时回退到建卡时固定的手法。
const bypass = computed(() => bypassStatusOf(webshellName.value))
const bypassTitle = computed(() => {
  const b = bypass.value
  if (!b) return ''
  const kind = t(b.auto ? 'workspace.bypassAuto' : 'workspace.bypassFixed')
  return b.label && b.label !== b.method ? `${kind}: ${b.method}\n${b.label}` : `${kind}: ${b.method}`
})

watch(
  [tab, connected, cardType, isKnownNonWindows],
  () => {
    // 切换卡片后如果当前停在 PHP 绕过页，但新卡片不是 PHP，回到系统信息。
    // cardType 还没加载时先不动，等它到达后再判断，避免把 PHP 卡片的直达链接误切走。
    if (cardType.value && tab.value === 'sec-bypass' && cardType.value.trim().toUpperCase() !== 'PHP') {
      tab.value = 'sysinfo'
    }
    // 同理：非 Windows 目标停在域信息页时回到系统信息。
    if (cardType.value && tab.value === 'domain' && !isWindows.value) {
      tab.value = 'sysinfo'
    }
    // 已知非 Windows 目标不显示 Potato / 凭据提取 / 域攻击 / 关闭杀软页，回退到系统信息。
    if ((tab.value === 'potato' || tab.value === 'creds' || tab.value === 'attack' || tab.value === 'sec-avkill') && isKnownNonWindows.value) {
      tab.value = 'sysinfo'
    }
    requestAnimationFrame(measure)
  },
  { immediate: true },
)

// 页签集合变化（如 OS 探测后才出现的域信息页）需要重新测指示条位置。
watch(tabs, () => requestAnimationFrame(measure))

onMounted(() => {
  measure()
  window.addEventListener('resize', measure)
  if (typeof ResizeObserver !== 'undefined' && listRef.value) {
    resizeObserver = new ResizeObserver(() => measure())
    resizeObserver.observe(listRef.value)
  }
})
onBeforeUnmount(() => {
  window.removeEventListener('resize', measure)
  resizeObserver?.disconnect()
  resizeObserver = null
})
</script>

<template>
  <div class="shrink-0 border-b border-line">
    <div class="flex min-h-10 min-w-0 flex-wrap items-center gap-1 px-2 py-1">
      <div ref="listRef" class="relative flex w-full min-w-0 flex-wrap items-center gap-x-0.5 gap-y-1">
        <button
          v-for="item in tabs"
          :key="item.key"
          :data-tab="item.key"
          class="flex h-7 shrink-0 items-center gap-1.5 rounded-md px-2.5 text-[11.5px] font-medium whitespace-nowrap transition-colors duration-[120ms]"
          :class="
            tab === item.key ? 'bg-active text-ink' : 'text-ink-2 hover:bg-hover hover:text-ink'
          "
          :title="t(item.labelKey)"
          :aria-label="t(item.labelKey)"
          @click="tab = item.key"
        >
          <component :is="item.icon" class="size-3.5 shrink-0" />
          <span>{{ t(item.labelKey) }}</span>
        </button>

        <!-- 滑动指示条：跟随当前页签所在行 -->
        <span
          class="pointer-events-none absolute h-[2px] rounded-full bg-accent transition-[left,width,top] duration-[260ms]"
          :style="{
            left: `${indicator.left}px`,
            width: `${indicator.width}px`,
            top: `${indicator.top + indicator.height - 2}px`,
            transitionTimingFunction: 'var(--ease-out-soft)',
          }"
        />
      </div>
    </div>

    <!-- 连接后显示：Webshell 名字 / 目标地址 / 加密器 / 类型 -->
    <div
      v-if="connUrl || webshellName"
      class="flex h-6.5 min-w-0 items-center gap-3 border-t border-line/60 bg-app/30 px-3 text-[10.5px] text-ink-3"
    >
      <span class="flex min-w-0 shrink items-center gap-1.5">
        <FileCode2 class="size-3 shrink-0" />
        <span class="min-w-0 truncate font-medium text-ink" :title="webshellName">{{ webshellName }}</span>
      </span>
      <span class="flex min-w-0 flex-1 items-center gap-1.5">
        <Link2 class="size-3 shrink-0" />
        <span class="shrink-0">{{ t('workspace.address') }}</span>
        <span class="min-w-0 truncate font-mono text-ink-2" :title="connUrl">{{ connUrl }}</span>
      </span>
      <span class="flex shrink-0 items-center gap-1.5">
        <LockKeyhole class="size-3" />
        <span>{{ t('workspace.encryptor') }}</span>
        <span class="rounded border border-line bg-surface px-1.5 py-px font-mono text-[10px] font-medium text-accent">
          {{ encryptor }}
        </span>
      </span>
      <span v-if="cardType" class="shrink-0 rounded border border-line bg-surface px-1.5 py-px font-mono text-[10px]">
        {{ cardType.toUpperCase() }}
      </span>
      <span v-if="bypass" class="flex min-w-0 shrink-0 items-center gap-1.5" :title="bypassTitle">
        <Bug class="size-3 shrink-0" :class="bypass.auto ? 'text-accent' : 'text-ok'" />
        <span class="shrink-0">{{ t(bypass.auto ? 'workspace.bypassAuto' : 'workspace.bypassFixed') }}</span>
        <span class="max-w-[180px] truncate rounded border border-line bg-surface px-1.5 py-px font-mono text-[10px] text-ink-2">
          {{ bypass.method }}
        </span>
      </span>
    </div>
  </div>
</template>

<style scoped>
/* 页签在窄窗口自动换行；指示条按当前页签所在行定位。 */
</style>
