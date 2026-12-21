<!--
  Linux 服务版右上角审计标：
  - 显示当前登录 IP / 服务器时间；
  - 登录记录 + 平台同步记录；
  - 后端 audit_events 表带 SQLite 触发器禁止 UPDATE/DELETE，面板只读。
-->
<script setup lang="ts">
import { Clock, LogIn, LockKeyhole, RefreshCw, ShieldCheck, Waypoints, X } from '@lucide/vue'
import { computed, onMounted, ref } from 'vue'

import { api } from '../lib/api'
import { t } from '../lib/i18n'
import type { AuditStatus } from '../lib/types'
import IconBtn from './ui/IconBtn.vue'
import Tip from './ui/Tip.vue'

const status = ref<AuditStatus | null>(null)
const open = ref(false)
const loading = ref(false)
const err = ref('')
const tab = ref<'login' | 'sync'>('login')

const events = computed(() =>
  tab.value === 'login' ? (status.value?.logins ?? []) : (status.value?.syncs ?? []),
)

async function load(): Promise<void> {
  if (loading.value) return
  loading.value = true
  err.value = ''
  try {
    status.value = await api.audit()
  } catch (e) {
    err.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

function toggle(): void {
  open.value = !open.value
  if (open.value) void load()
}

onMounted(() => void load())
</script>

<template>
  <div v-if="status?.linux" class="relative" style="app-region: no-drag">
    <Tip :label="t('audit.badgeTip')">
      <button
        class="inline-flex h-7 items-center gap-1.5 rounded-full border border-line bg-surface px-2 text-[10.5px] text-ink-2 transition-colors hover:border-line-strong hover:bg-hover hover:text-ink"
        :class="open && 'border-accent/40 bg-active text-ink'"
        @click="toggle"
      >
        <ShieldCheck class="size-3.5 text-ok" />
        <span class="font-medium">{{ t('audit.badge') }}</span>
        <span
          v-if="status.currentIp"
          class="max-w-[120px] truncate font-mono text-[10px] text-ink-2"
          :title="`${t('audit.currentIp')}: ${status.currentIp}\n${status.serverTime}`"
        >{{ status.currentIp }}</span>
        <span v-if="status.serverTime" class="font-mono text-[9.5px] text-ink-3">
          {{ status.serverTime.slice(11, 19) }}
        </span>
        <span class="rounded bg-ok/10 px-1 font-mono text-[9.5px] text-ok">READ ONLY</span>
      </button>
    </Tip>
  </div>

  <div v-if="open" class="fixed inset-0 z-40" @click="open = false" />

  <div
    v-if="open && status?.linux"
    class="pop-in fixed top-12 right-3 z-50 flex max-h-[min(640px,calc(100vh-64px))] w-[560px] max-w-[calc(100vw-24px)] flex-col overflow-hidden rounded-xl border border-line bg-elevated shadow-pop"
    style="app-region: no-drag"
    @click.stop
  >
    <div class="flex items-start gap-2 border-b border-line px-4 py-3">
      <div class="grid size-8 shrink-0 place-items-center rounded-lg bg-ok/10 text-ok">
        <ShieldCheck class="size-4" />
      </div>
      <div class="min-w-0 flex-1">
        <div class="flex items-center gap-2">
          <span class="text-[13px] font-semibold">{{ t('audit.title') }}</span>
          <span class="inline-flex items-center gap-1 rounded border border-warn/35 bg-warn/10 px-1.5 py-px text-[9.5px] text-warn">
            <LockKeyhole class="size-2.5" />{{ t('audit.readonly') }}
          </span>
        </div>
        <div class="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10.5px] text-ink-3">
          <span class="inline-flex items-center gap-1">
            <LogIn class="size-3" />{{ t('audit.currentIp') }}
            <b class="font-mono font-medium text-ink-2">{{ status.currentIp || '—' }}</b>
          </span>
          <span class="inline-flex items-center gap-1">
            <Clock class="size-3" />{{ status.serverTime }}
          </span>
        </div>
      </div>
      <IconBtn size="sm" :title="t('audit.refresh')" :disabled="loading" @click="load">
        <RefreshCw class="size-3.5" :class="loading && 'anim-spin'" />
      </IconBtn>
      <IconBtn size="sm" :title="t('common.close')" @click="open = false">
        <X class="size-3.5" />
      </IconBtn>
    </div>

    <div class="flex h-9 shrink-0 items-center gap-1 border-b border-line px-3">
      <button
        class="flex h-7 items-center gap-1.5 rounded-md px-2.5 text-[11.5px] transition-colors"
        :class="tab === 'login' ? 'bg-active text-ink' : 'text-ink-2 hover:bg-hover hover:text-ink'"
        @click="tab = 'login'"
      >
        <LogIn class="size-3" />{{ t('audit.loginTab') }}
        <span class="rounded bg-app px-1 font-mono text-[9.5px] text-ink-3">{{ status.logins.length }}</span>
      </button>
      <button
        class="flex h-7 items-center gap-1.5 rounded-md px-2.5 text-[11.5px] transition-colors"
        :class="tab === 'sync' ? 'bg-active text-ink' : 'text-ink-2 hover:bg-hover hover:text-ink'"
        @click="tab = 'sync'"
      >
        <Waypoints class="size-3" />{{ t('audit.syncTab') }}
        <span class="rounded bg-app px-1 font-mono text-[9.5px] text-ink-3">{{ status.syncs.length }}</span>
      </button>
      <span class="flex-1" />
      <span class="text-[10px] text-ink-3">{{ t('audit.appendOnly') }}</span>
    </div>

    <div class="min-h-0 flex-1 overflow-y-auto p-2">
      <p v-if="err" class="m-2 rounded-md border border-danger/35 bg-danger/8 px-3 py-2 text-[11.5px] text-danger">
        {{ err }}
      </p>
      <div v-else-if="events.length === 0" class="grid place-items-center py-12 text-[11.5px] text-ink-3">
        {{ t('audit.empty') }}
      </div>
      <div v-else class="space-y-1">
        <div
          v-for="ev in events"
          :key="ev.id"
          class="rounded-lg border border-line/70 bg-app px-3 py-2"
        >
          <div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]">
            <span class="font-mono text-ink-2">{{ ev.time }}</span>
            <span class="rounded border border-line bg-surface px-1.5 py-px font-mono text-[10px] text-ink-2">
              {{ ev.ip || '—' }}
            </span>
            <span class="min-w-0 flex-1 text-ink">{{ ev.detail }}</span>
          </div>
          <p v-if="ev.userAgent" class="mt-1 truncate text-[9.5px] text-ink-3" :title="ev.userAgent">
            UA: {{ ev.userAgent }}
          </p>
        </div>
      </div>
    </div>

    <div class="flex shrink-0 items-center gap-1.5 border-t border-line bg-app/60 px-4 py-2 text-[10px] text-ink-3">
      <LockKeyhole class="size-3 shrink-0" />
      <span>{{ status.description || t('audit.description') }}</span>
    </div>
  </div>
</template>
