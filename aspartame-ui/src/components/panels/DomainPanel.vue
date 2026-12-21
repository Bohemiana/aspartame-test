<script setup lang="ts">
/**
 * 域信息页（Windows 专属）：10 层域环境信息收集（唯一只读入口）。
 *
 * 层级对齐需求：域基础信息 / 域内用户信息 / Kerberos 攻击面 / 相关服务信息 /
 * 票据 / logonSession / ACL / 委派 / Enterprise CA / Hybrid Identity。
 * 命令编排在后端 domain 包：优先原生命令，失败回退 PowerShell/.NET ADSI；
 * ACL / 委派 / CA / 混合身份同时给出推荐工具，方便后续上传工具深挖。
 * 「域攻击」页直接复用本页结果，不再重复执行 LDAP 查询。
 */
import {
  BadgeCheck,
  Building2,
  Cloud,
  Copy,
  KeyRound,
  Layers,
  Play,
  RefreshCw,
  Server,
  Share2,
  ShieldCheck,
  Ticket,
  UserCheck,
  Users,
} from '@lucide/vue'
import { computed, ref, watch } from 'vue'

import { useToast } from '../../composables/useToast'
import { api } from '../../lib/api'
import { t } from '../../lib/i18n'
import type { DomainSection } from '../../lib/types'
import { selectedCard } from '../../store'
import Badge from '../ui/Badge.vue'
import Btn from '../ui/Btn.vue'

const toast = useToast()
const cardName = computed(() => selectedCard.value?.name ?? '')

/** 10 层固定顺序，key 与后端 domain.Sections 一致。 */
const layers = [
  { key: 'basic', icon: Building2 },
  { key: 'users', icon: Users },
  { key: 'kerberos', icon: KeyRound },
  { key: 'services', icon: Server },
  { key: 'tickets', icon: Ticket },
  { key: 'logon', icon: UserCheck },
  { key: 'acl', icon: ShieldCheck },
  { key: 'delegation', icon: Share2 },
  { key: 'ca', icon: BadgeCheck },
  { key: 'hybrid', icon: Cloud },
] as const

const activeKey = ref<string>('basic')
const results = ref<Record<string, DomainSection>>({})
const domain = ref('')
const busy = ref(false)
const allMode = ref(false)
const errMsg = ref('')

const activeIndex = computed(() => Math.max(0, layers.findIndex((l) => l.key === activeKey.value)))
const current = computed(() => results.value[activeKey.value])

function layerTitle(key: string): string {
  return t(`domain.layer.${key}.title`)
}

async function collect(keys: string[]): Promise<void> {
  const name = cardName.value
  if (!name || busy.value || keys.length === 0) return
  busy.value = true
  allMode.value = keys.length > 1
  errMsg.value = ''
  try {
    const res = await api.domainCollect(name, keys)
    // 卡片切换后旧请求返回：丢弃过期结果。
    if (name !== cardName.value) return
    if (!res.success) {
      errMsg.value = res.message || t('domain.fail')
      return
    }
    domain.value = (res.domain ?? '').trim()
    const next = { ...results.value }
    for (const sec of res.sections) next[sec.key] = sec
    results.value = next
    if (keys.length > 1) toast.ok(t('domain.doneAll'), domain.value || undefined)
  } catch (e) {
    if (name !== cardName.value) return
    errMsg.value = e instanceof Error ? e.message : String(e)
    toast.err(t('domain.fail'), errMsg.value)
  } finally {
    if (name === cardName.value) {
      busy.value = false
      allMode.value = false
    }
  }
}

function collectCurrent(): void {
  void collect([activeKey.value])
}

function collectAll(): void {
  void collect(layers.map((l) => l.key))
}

/** 域攻击页只需要基础/委派/CA：一次少发十几条命令。 */
function collectAD(): void {
  void collect(['basic', 'delegation', 'ca'])
}

function copyCurrent(): void {
  const sec = current.value
  if (!sec) return
  void navigator.clipboard.writeText(sec.output).then(() => toast.ok(t('domain.copied')))
}

// 切换卡片：先清空旧卡片结果（监听器需早于 useAutoRun 注册，保证 busy 先复位）。
watch(cardName, () => {
  busy.value = false
  allMode.value = false
  results.value = {}
  domain.value = ''
  errMsg.value = ''
  activeKey.value = 'basic'
})

// 域查询（尤其 GetCurrentDomain/DomainControllers）在 DC 不可达时可能阻塞
// 10–20s，且会占用 MAGIC_XOR 单命令通道。这里不随页签/层级自动发包，
// 统一由用户点“收集当前层 / 收集全部”触发。
</script>

<template>
  <div class="flex h-full min-h-0">
    <!-- 左侧：10 层列表 -->
    <aside class="flex w-56 shrink-0 flex-col border-r border-line">
      <div class="shrink-0 border-b border-line px-3 py-2">
        <div class="truncate text-[12px] font-medium text-ink">{{ t('domain.title') }}</div>
        <div class="mt-0.5 truncate text-[10.5px] text-ink-3" :title="domain || t('domain.subtitle')">
          {{ domain || t('domain.subtitle') }}
        </div>
      </div>
      <div class="min-h-0 flex-1 overflow-y-auto p-1.5">
        <button
          v-for="l in layers"
          :key="l.key"
          class="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left transition-colors duration-[120ms]"
          :class="activeKey === l.key ? 'bg-active text-ink' : 'text-ink-2 hover:bg-hover hover:text-ink'"
          @click="activeKey = l.key"
        >
          <component :is="l.icon" class="size-3.5 shrink-0" />
          <span class="min-w-0 flex-1 truncate text-[12px] font-medium">{{ layerTitle(l.key) }}</span>
          <span
            v-if="results[l.key]"
            class="size-1.5 shrink-0 rounded-full"
            :class="results[l.key].warnings?.length ? 'bg-warn' : 'bg-ok'"
          />
          <span v-else class="size-1.5 shrink-0 rounded-full bg-line" />
        </button>
      </div>
    </aside>

    <!-- 右侧：当前层结果 -->
    <section class="flex min-w-0 flex-1 flex-col">
      <div class="flex h-10 shrink-0 items-center gap-2 border-b border-line px-3">
        <span class="shrink-0 text-[12.5px] font-medium text-ink">{{ layerTitle(activeKey) }}</span>
        <Badge tone="muted">{{ t('domain.layerN', { n: activeIndex + 1 }) }}</Badge>
        <span v-if="current" class="shrink-0 text-[10.5px] text-ink-3">
          {{ t('domain.items', { n: current.items.length }) }}
          <template v-if="current.warnings?.length">
            · {{ t('domain.failedCount', { n: current.warnings.length }) }}
          </template>
        </span>
        <div class="min-w-0 flex-1" />
        <Btn size="sm" :loading="busy && !allMode" :disabled="busy || !cardName" @click="collectCurrent">
          <Play class="size-3.5" />
          {{ t('domain.collectCurrent') }}
        </Btn>
        <Btn size="sm" variant="outline" :disabled="busy || !cardName" :title="t('domain.collectADHint')" @click="collectAD">
          <BadgeCheck class="size-3.5" />
          {{ t('domain.collectAD') }}
        </Btn>
        <Btn size="sm" variant="outline" :loading="allMode" :disabled="busy || !cardName" @click="collectAll">
          <Layers class="size-3.5" />
          {{ t('domain.collectAll') }}
        </Btn>
        <Btn size="sm" variant="ghost" :disabled="!current" :title="t('domain.copyCurrent')" @click="copyCurrent">
          <Copy class="size-3.5" />
        </Btn>
      </div>

      <div class="min-h-0 flex-1 overflow-y-auto p-3">
        <!-- 层说明 -->
        <div class="mb-3 rounded-lg border border-line bg-app/40 px-3 py-2 text-[11.5px] leading-relaxed text-ink-2">
          {{ t(`domain.layer.${activeKey}.goal`) }}
        </div>

        <div v-if="errMsg" class="mb-3 rounded-lg border border-danger/30 bg-danger/10 px-3 py-2 text-[11.5px] text-danger">
          {{ errMsg }}
        </div>

        <!-- 推荐工具 / 说明 -->
        <div v-if="current && (current.tools?.length || current.hints?.length)" class="mb-3 space-y-2">
          <div v-if="current.tools?.length" class="flex flex-wrap items-center gap-1.5">
            <span class="text-[11px] font-medium text-ink-3">{{ t('domain.tools') }}</span>
            <Badge v-for="tool in current.tools" :key="tool" tone="accent">{{ tool }}</Badge>
          </div>
          <ul v-if="current.hints?.length" class="space-y-1 rounded-lg border border-line bg-app/30 px-3 py-2">
            <li v-for="(h, i) in current.hints" :key="i" class="flex gap-1.5 text-[11px] leading-relaxed text-ink-3">
              <span class="mt-1.5 size-1 shrink-0 rounded-full bg-ink-3/60" />
              <span>{{ h }}</span>
            </li>
          </ul>
        </div>

        <!-- 收集中空态 -->
        <div v-if="!current && busy" class="flex h-40 items-center justify-center gap-2 text-[12px] text-ink-3">
          <RefreshCw class="size-4 anim-spin" />
          {{ t('domain.collecting') }}
        </div>
        <div v-else-if="!current" class="flex h-40 items-center justify-center px-6 text-center text-[12px] text-ink-3">
          {{ t('domain.empty') }}
        </div>

        <!-- 命令条目 -->
        <div v-else class="space-y-2">
          <div
            v-for="item in current.items"
            :key="item.key"
            class="overflow-hidden rounded-lg border border-line bg-surface"
          >
            <div class="flex min-w-0 items-center gap-2 border-b border-line/60 px-2.5 py-1.5">
              <span class="shrink-0 text-[12px] font-medium text-ink">{{ item.title }}</span>
              <Badge :tone="item.success ? 'ok' : 'muted'">{{ item.success ? t('domain.ok') : t('domain.none') }}</Badge>
              <div class="min-w-0 flex-1" />
              <span class="min-w-0 truncate font-mono text-[10.5px] text-ink-3" :title="item.command">
                {{ item.command }}
              </span>
            </div>
            <pre
              class="max-h-72 overflow-auto px-2.5 py-2 font-mono text-[11.5px] leading-relaxed break-all whitespace-pre-wrap text-ink-2"
            >{{ item.output }}</pre>
          </div>
        </div>
      </div>
    </section>
  </div>
</template>
