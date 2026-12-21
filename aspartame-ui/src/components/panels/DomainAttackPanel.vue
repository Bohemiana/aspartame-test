<script setup lang="ts">
/**
 * 域攻击页（唯一攻击面入口）：一键只读验证，不做利用、不传大工具。
 *
 * 每个技术给出 存在/可能/待确认/未发现 结论和依据；
 * 只有非“未发现”的项才显示对应 GitHub 项目链接，供操作者自行打开利用。
 * ZeroLogon 只做非破坏性握手；中继/ESC8 只判断可行性，不启动监听。
 */
import { Crosshair, Copy, ExternalLink, Play, RefreshCw } from '@lucide/vue'
import { computed, ref, watch } from 'vue'

import { useToast } from '../../composables/useToast'
import { api } from '../../lib/api'
import { t } from '../../lib/i18n'
import type { CertificateAuthorityInfo, DomainAttackResult, TechniqueResult, TechniqueStatus } from '../../lib/types'
import { selectedCard } from '../../store'
import Badge from '../ui/Badge.vue'
import Btn from '../ui/Btn.vue'

type Tone = 'muted' | 'ok' | 'warn' | 'danger'

const toast = useToast()
const cardName = computed(() => selectedCard.value?.name ?? '')
const data = ref<DomainAttackResult | null>(null)
const busy = ref(false)
const errMsg = ref('')

const verifyBusy = ref(false)

function hasFinding(id: string): boolean {
  return (data.value?.findings ?? []).some((f) => f.id === id)
}

const prereqKeys: Record<string, string> = {
  ms14068: 'attack.prereq.ms14068',
  zerologon: 'attack.prereq.zerologon',
  nopac: 'attack.prereq.nopac',
  printnightmare: 'attack.prereq.printnightmare',
  'cve-2019-1040': 'attack.prereq.cve20191040',
  delegation: 'attack.prereq.deleg',
  'ntlm-relay': 'attack.prereq.ntlmrelay',
  esc8: 'attack.prereq.esc8',
  certifried: 'attack.prereq.certifried',
}

const rows = computed<TechniqueResult[]>(() => data.value?.techniques ?? [])

function techName(r: TechniqueResult): string {
  if (r.id === 'delegation') return t('attack.tech.deleg')
  if (r.id === 'ntlm-relay') return t('attack.tech.ntlmrelay')
  return r.name
}

function prereqFor(id: string): string {
  const key = prereqKeys[id]
  return key ? t(key) : ''
}

const caList = computed<CertificateAuthorityInfo[]>(() => {
  const list = data.value?.cas ?? []
  if (list.length) return list
  return (data.value?.enterpriseCAs ?? []).map((host) => ({ host }))
})

const cacheText = computed(() => {
  const hits = data.value?.cacheHits ?? []
  return hits.map((k) => t(`attack.cache.${k}`)).join(' / ')
})

const role = computed(() => {
  if (!data.value) return t('attack.role.unknown')
  if (hasFinding('HOST-DC')) return t('attack.role.dc')
  if (hasFinding('HOST-MEMBER')) return t('attack.role.member')
  return t('attack.role.unknown')
})

const adcsStatus = computed(() => {
  const a = data.value?.adcs
  if (!a) return t('attack.notProbed')
  if (!a.webEnrollment) return t('attack.notFound')
  return `Web Enrollment${a.ntlm ? ' · NTLM' : ''}`
})

const exchangeStatus = computed(() => {
  const e = data.value?.exchange
  if (!e) return t('attack.notProbed')
  if (!e.status) return t('attack.notFound')
  return `${e.product || 'HTTP'} · ${e.status}`
})

function statusLabel(s: TechniqueStatus): string {
  return t(`attack.verifyStatus.${s}`)
}

function statusTone(s: TechniqueStatus): Tone {
  if (s === 'confirmed') return 'danger'
  if (s === 'possible') return 'warn'
  if (s === 'unknown') return 'muted'
  return 'ok'
}

async function copyRef(url: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(url)
    toast.success(t('attack.refCopied'), url)
  } catch {
    toast.err(t('attack.refCopyFailed'), url)
  }
}

function refLabel(url: string): string {
  const m = url.match(/github\.com\/([^/]+\/[^/#?]+)/)
  return m ? m[1] : 'GitHub'
}

function sevTone(s: string): Tone {
  if (s === 'high') return 'danger'
  if (s === 'medium') return 'warn'
  if (s === 'low') return 'ok'
  return 'muted'
}

async function run(): Promise<void> {
  const name = cardName.value
  if (!name || busy.value) return
  busy.value = true
  errMsg.value = ''
  try {
    const res = await api.domainAttacks(name)
    // 卡片切换后旧请求返回：丢弃过期结果。
    if (name !== cardName.value) return
    if (!res.success) {
      errMsg.value = res.message || t('attack.failed')
      data.value = null
      return
    }
    data.value = res
  } catch (e) {
    if (name !== cardName.value) return
    errMsg.value = e instanceof Error ? e.message : String(e)
    toast.err(t('attack.failed'), errMsg.value)
  } finally {
    if (name === cardName.value) busy.value = false
  }
}

async function verifyZeroLogon(): Promise<void> {
  const name = cardName.value
  if (!name || verifyBusy.value) return
  verifyBusy.value = true
  try {
    const res = await api.domainAttackVerify(name, 'zerologon')
    if (name !== cardName.value) return
    if (!res.success || !res.zeroLogon) {
      toast.err(t('attack.verifyZeroFailed'), res.message || t('attack.verifyZeroFailed'))
      return
    }
    if (data.value) {
      data.value.zeroLogon = res.zeroLogon
      const tr = data.value.techniques?.find((x) => x.id === 'zerologon')
      if (tr) {
        const status = res.zeroLogon.status
        const dc = res.zeroLogon.dc
        if (status === 'vulnerable') {
          tr.status = 'confirmed'
          tr.summary = '零凭据握手成功，DC 存在 ZeroLogon 漏洞'
          tr.evidence = [dc ? `DC=${dc}` : '', 'Netlogon 返回 STATUS_SUCCESS'].filter(Boolean)
          tr.reference = 'https://github.com/SecuraBV/CVE-2020-1472'
        } else if (status === 'patched') {
          tr.status = 'none'
          tr.summary = '零凭据握手被拒绝，DC 已修复'
          tr.evidence = [dc ? `DC=${dc}` : '', res.zeroLogon.code != null ? `0x${res.zeroLogon.code.toString(16)}` : ''].filter(Boolean)
          tr.reference = ''
        } else {
          tr.status = 'unknown'
          tr.summary = status === 'unavailable' ? '验证通道不可用' : '验证结果不确定'
          tr.evidence = res.zeroLogon.detail ? [res.zeroLogon.detail] : []
          tr.reference = 'https://github.com/SecuraBV/CVE-2020-1472'
        }
      }
    }
    const status = res.zeroLogon.status
    const desc = [status, res.zeroLogon.dc].filter(Boolean).join(' · ')
    if (status === 'vulnerable') toast.err(t('attack.verifyZeroDone'), desc)
    else toast.success(t('attack.verifyZeroDone'), desc)
    if (res.warnings?.length) toast.info(t('attack.verifyZeroDone'), res.warnings.join('；'))
  } catch (e) {
    if (name !== cardName.value) return
    toast.err(t('attack.verifyZeroFailed'), e instanceof Error ? e.message : String(e))
  } finally {
    if (name === cardName.value) verifyBusy.value = false
  }
}

watch(cardName, () => {
  data.value = null
  errMsg.value = ''
  busy.value = false
  verifyBusy.value = false
})
</script>

<template>
  <div class="flex h-full min-h-0 flex-col">
    <!-- 工具栏 -->
    <div class="flex h-10 shrink-0 items-center gap-2 border-b border-line px-3">
      <Crosshair class="size-3.5 shrink-0 text-ink-3" />
      <span class="shrink-0 text-[12px] font-medium text-ink">{{ t('tab.attack') }}</span>
      <Badge tone="muted">{{ t('attack.readonly') }}</Badge>
      <span class="min-w-0 flex-1" />
      <span class="min-w-0 truncate text-[10.5px] text-ink-3">{{ cardName }}</span>
      <Btn size="sm" :loading="busy" :disabled="busy || !cardName" @click="run">
        <RefreshCw class="size-3.5" />
        {{ busy ? t('attack.verifying') : t('attack.verify') }}
      </Btn>
    </div>

    <div class="min-h-0 flex-1 overflow-y-auto p-3">
      <div v-if="!cardName" class="flex h-40 items-center justify-center text-center text-[12px] text-ink-3">
        {{ t('attack.noCard') }}
      </div>

      <template v-else>
        <div v-if="errMsg" class="mb-3 rounded-lg border border-danger/30 bg-danger/10 px-3 py-2 text-[11.5px] text-danger">
          {{ errMsg }}
        </div>

        <div v-if="!data && !busy" class="flex h-40 items-center justify-center text-center text-[12px] text-ink-3">
          {{ t('attack.empty') }}
        </div>

        <div v-else-if="data" class="space-y-3">
          <!-- 概览 -->
          <div class="grid grid-cols-2 gap-2 md:grid-cols-5">
            <div class="rounded-lg border border-line bg-app/40 px-3 py-2">
              <div class="text-[10.5px] text-ink-3">{{ t('attack.domain') }}</div>
              <div class="truncate text-[12px] font-medium text-ink">{{ data.domain || '—' }}</div>
            </div>
            <div class="rounded-lg border border-line bg-app/40 px-3 py-2">
              <div class="text-[10.5px] text-ink-3">{{ t('attack.role') }}</div>
              <div class="truncate text-[12px] font-medium text-ink">{{ role }}</div>
            </div>
            <div class="rounded-lg border border-line bg-app/40 px-3 py-2">
              <div class="text-[10.5px] text-ink-3">{{ t('attack.maq') }}</div>
              <div class="truncate text-[12px] font-medium text-ink">{{ data.maq }}</div>
            </div>
            <div class="rounded-lg border border-line bg-app/40 px-3 py-2">
              <div class="text-[10.5px] text-ink-3">{{ t('attack.adcs') }}</div>
              <div class="truncate text-[12px] font-medium text-ink">{{ adcsStatus }}</div>
            </div>
            <div class="rounded-lg border border-line bg-app/40 px-3 py-2">
              <div class="text-[10.5px] text-ink-3">{{ t('attack.exchange') }}</div>
              <div class="truncate text-[12px] font-medium text-ink">{{ exchangeStatus }}</div>
            </div>
          </div>

          <div v-if="data.warnings?.length" class="rounded-lg border border-warn/40 bg-warn/10 px-3 py-2 text-[11px] text-warn">
            <div v-for="(w, i) in data.warnings" :key="i">· {{ w }}</div>
          </div>

          <div
            v-if="data.domainJoined === false"
            class="rounded-lg border border-warn/40 bg-warn/10 px-3 py-2 text-[11px] text-warn"
          >
            {{ t('attack.notDomain') }}
          </div>

          <div
            v-if="data.domainControllers?.length || data.domainSID"
            class="rounded-lg border border-line bg-app/30 px-3 py-2 text-[10.5px] leading-relaxed text-ink-3"
          >
            <div class="mb-1 flex flex-wrap items-center gap-2">
              <span class="text-[11px] font-medium text-ink-2">{{ t('attack.domainControllers') }}</span>
              <Badge tone="muted">{{ data.domainControllers?.length ?? 0 }}</Badge>
              <span v-if="data.domainSID" class="font-mono">SID {{ data.domainSID }}</span>
              <span v-if="data.domainLevel">· Level {{ data.domainLevel }}</span>
            </div>
            <div v-for="dc in data.domainControllers ?? []" :key="dc.name" class="flex flex-wrap items-center gap-2 py-0.5">
              <span class="font-mono text-ink-2">{{ dc.name }}</span>
              <span v-if="dc.dns" class="font-mono">{{ dc.dns }}</span>
              <span v-if="dc.os">{{ dc.os }}<template v-if="dc.version"> · {{ dc.version }}</template></span>
              <span v-if="dc.ip" class="font-mono">{{ dc.ip }}</span>
            </div>
          </div>

          <div class="rounded-lg border border-line bg-app/30 px-3 py-2 text-[10.5px] leading-relaxed text-ink-3">
            {{ t('attack.packet') }} · {{ t('attack.disclaimer') }}
            <span v-if="data.cacheHits?.length" class="text-ink-2"> · {{ t('attack.cache') }}：{{ cacheText }}</span>
          </div>

          <!-- 技术矩阵：验证结论 + 依据 + 仅风险项显示参考项目 -->
          <div class="overflow-hidden rounded-lg border border-line bg-surface">
            <div class="border-b border-line/60 px-3 py-2 text-[11.5px] font-medium text-ink-2">{{ t('attack.matrix') }}</div>
            <div class="overflow-x-auto">
              <table class="w-full min-w-[760px] border-collapse text-left">
                <thead>
                  <tr class="border-b border-line/60 text-[10.5px] text-ink-3">
                    <th class="px-3 py-1.5 font-medium">{{ t('attack.col.tech') }}</th>
                    <th class="px-3 py-1.5 font-medium">{{ t('attack.col.prereq') }}</th>
                    <th class="w-32 px-3 py-1.5 font-medium">{{ t('attack.col.result') }}</th>
                    <th class="px-3 py-1.5 font-medium">{{ t('attack.col.evidence') }}</th>
                    <th class="w-28 px-3 py-1.5 font-medium">{{ t('attack.col.reference') }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="r in rows" :key="r.id" class="border-b border-line/40 last:border-0">
                    <td class="px-3 py-1.5 text-[11.5px] text-ink">{{ techName(r) }}</td>
                    <td class="px-3 py-1.5 text-[10.5px] leading-relaxed text-ink-3">{{ prereqFor(r.id) }}</td>
                    <td class="px-3 py-1.5">
                      <Badge :tone="statusTone(r.status)">{{ statusLabel(r.status) }}</Badge>
                    </td>
                    <td
                      class="max-w-[320px] px-3 py-1.5 text-[10.5px] leading-relaxed text-ink-3"
                      :title="(r.evidence ?? []).join('\n')"
                    >
                      <div class="truncate">{{ r.summary || '—' }}</div>
                      <div v-if="r.evidence?.length" class="truncate text-[10px] text-ink-3/80">{{ r.evidence.join('；') }}</div>
                    </td>
                    <td class="px-3 py-1.5">
                      <div v-if="r.reference" class="flex items-center gap-1.5">
                        <button
                          type="button"
                          :title="t('link.copyHint')"
                          class="inline-flex items-center gap-1 text-[10.5px] text-ink-2 underline decoration-line underline-offset-2 hover:text-ink"
                          @click="copyRef(r.reference)"
                        >
                          {{ refLabel(r.reference) }}
                          <ExternalLink class="size-3" />
                        </button>
                        <button
                          type="button"
                          class="rounded p-0.5 text-ink-3 hover:bg-app hover:text-ink"
                          :title="t('attack.copyRef')"
                          @click="copyRef(r.reference)"
                        >
                          <Copy class="size-3" />
                        </button>
                      </div>
                      <span v-else class="text-[10.5px] text-ink-3">—</span>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div class="border-t border-line/60 px-3 py-1.5 text-[10px] text-ink-3">{{ t('attack.verifyHint') }}</div>
          </div>

          <!-- 主机 / 漏洞判定 -->
          <section>
            <div class="mb-1.5 text-[11.5px] font-medium text-ink-2">{{ t('attack.details.host') }}</div>
            <div v-for="f in data.findings ?? []" :key="f.id" class="mb-2 rounded-lg border border-line bg-app p-2.5">
              <div class="flex flex-wrap items-center gap-2">
                <Badge :tone="sevTone(f.severity)">{{ f.severity }}</Badge>
                <span class="text-[12px] font-medium text-ink">{{ f.title }}</span>
                <span class="font-mono text-[10px] text-ink-3">{{ f.id }}</span>
              </div>
              <div class="mt-1 text-[11px] text-ink-2">{{ f.detail }}</div>
              <div class="mt-0.5 text-[10.5px] text-ink-3">{{ f.advice }}</div>
            </div>
            <div v-if="!(data.findings?.length)" class="rounded-lg border border-line bg-app px-3 py-4 text-center text-[11px] text-ink-3">
              {{ t('attack.findings.empty') }}
            </div>
          </section>

          <!-- 委派 / CA -->
          <section v-if="data.domainJoined !== false">
            <div class="mb-1.5 text-[11.5px] font-medium text-ink-2">{{ t('attack.details.domain') }}</div>
            <div class="grid gap-2 md:grid-cols-2">
              <div class="rounded-lg border border-line bg-app p-2.5">
                <div class="mb-1 text-[11px] font-medium text-ink-2">{{ t('attack.delegPaths') }} · {{ data.delegPaths?.length ?? 0 }}</div>
                <div v-for="p in data.delegPaths ?? []" :key="p.technique + p.principal" class="mb-1 rounded-md border border-line/60 px-2 py-1.5">
                  <div class="flex items-center gap-1.5">
                    <Badge tone="warn">{{ p.technique }}</Badge>
                    <span class="font-mono text-[10.5px] text-ink">{{ p.principal }}</span>
                  </div>
                  <div class="mt-0.5 text-[10.5px] leading-relaxed text-ink-3">{{ p.path }}</div>
                </div>
                <div v-if="!(data.delegPaths?.length)" class="text-[10.5px] text-ink-3">{{ t('attack.notFound') }}</div>
              </div>
              <div class="rounded-lg border border-line bg-app p-2.5">
                <div class="mb-1 text-[11px] font-medium text-ink-2">{{ t('attack.adcs') }} · {{ caList.length }}</div>
                <div class="mb-1 flex flex-wrap gap-1">
                  <Badge v-for="ca in caList" :key="(ca.name ?? '') + (ca.host ?? '')" tone="muted">
                    {{ ca.name || ca.host || 'CA' }}
                    <template v-if="ca.name && ca.host"> · {{ ca.host }}</template>
                  </Badge>
                  <span v-if="!caList.length" class="text-[10.5px] text-ink-3">{{ t('attack.notFound') }}</span>
                </div>
                <div v-if="data.machineTemplate" class="mb-1">
                  <Badge tone="warn">{{ t('attack.machineTemplate') }} · {{ data.machineTemplate.name }}</Badge>
                </div>
                <div v-if="data.adcs" class="rounded-md border border-line/60 px-2 py-1.5 text-[10.5px] leading-relaxed text-ink-3">
                  <div class="break-all font-mono">{{ data.adcs.url }}</div>
                  <div>HTTP {{ data.adcs.status }} · Web Enrollment: {{ data.adcs.webEnrollment ? t('collect.attack.yes') : t('collect.attack.no') }} · NTLM: {{ data.adcs.ntlm ? t('collect.attack.yes') : t('collect.attack.no') }}</div>
                  <div v-if="data.adcs.server">Server: {{ data.adcs.server }}</div>
                </div>
                <div v-if="data.zeroLogon" class="mt-1 flex flex-wrap items-center gap-2 text-[10.5px] text-ink-3">
                  <span>ZeroLogon: {{ data.zeroLogon.status }}<template v-if="data.zeroLogon.dc"> · {{ data.zeroLogon.dc }}</template></span>
                  <Btn size="sm" variant="ghost" :loading="verifyBusy" :disabled="verifyBusy" @click="verifyZeroLogon">
                    <Play class="size-3.5" />
                    {{ verifyBusy ? t('attack.verifyingZero') : t('attack.verifyZero') }}
                  </Btn>
                </div>
              </div>
            </div>
          </section>

          <!-- Exchange / ADCS 探测 -->
          <section v-if="data.domainJoined !== false">
            <div class="mb-1.5 text-[11.5px] font-medium text-ink-2">{{ t('attack.details.probe') }}</div>
            <div class="grid gap-2 md:grid-cols-2">
              <div class="rounded-lg border border-line bg-app p-2.5">
                <div class="mb-1 text-[11px] font-medium text-ink-2">{{ t('attack.exchange') }}</div>
                <div v-if="data.exchange" class="space-y-0.5 text-[10.5px] leading-relaxed text-ink-3">
                  <div class="break-all font-mono text-ink-2">{{ data.exchange.url }}</div>
                  <div>HTTP {{ data.exchange.status }}<template v-if="data.exchange.server"> · {{ data.exchange.server }}</template></div>
                  <div v-if="data.exchange.product">{{ data.exchange.product }}<template v-if="data.exchange.version"> {{ data.exchange.version }}</template></div>
                  <div v-for="(e, i) in data.exchange.evidence ?? []" :key="i" class="break-all">{{ e }}</div>
                </div>
                <div v-else class="text-[10.5px] text-ink-3">{{ t('attack.notProbed') }}</div>
              </div>
              <div class="rounded-lg border border-line bg-app p-2.5">
                <div class="mb-1 text-[11px] font-medium text-ink-2">{{ t('attack.discovery') }}</div>
                <div v-if="data.discovery && (data.discovery.exchangeCandidates?.length || data.discovery.adcsCandidates?.length)" class="space-y-0.5 text-[10.5px] leading-relaxed text-ink-3">
                  <div v-for="u in data.discovery.exchangeCandidates ?? []" :key="u" class="break-all">Exchange: {{ u }}</div>
                  <div v-for="u in data.discovery.adcsCandidates ?? []" :key="u" class="break-all">ADCS: {{ u }}</div>
                </div>
                <div v-else class="text-[10.5px] text-ink-3">{{ t('attack.discovery.none') }}</div>
              </div>
            </div>
          </section>

        </div>
      </template>
    </div>
  </div>
</template>
