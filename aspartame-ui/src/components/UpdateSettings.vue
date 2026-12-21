<script setup lang="ts">
/**
 * 设置 → 更新：检查更新、显示新版本与说明、下载校验、一键替换重启。
 * 更新源固定在服务端（默认 github 仓库，可用 --update-url 覆盖），界面上不暴露配置。
 */
import { Download, RefreshCw, RotateCw } from '@lucide/vue'
import { computed, onMounted, ref } from 'vue'

import { confirmAction } from '../composables/useConfirm'
import { useToast } from '../composables/useToast'
import { api } from '../lib/api'
import { t } from '../lib/i18n'
import { addSavedFile } from '../lib/savedFiles'
import { beginTransfer, transferById } from '../lib/transfers'
import type { TransferInfo } from '../lib/types'
import { checkUpdates, updateInfo } from '../store'
import Btn from './ui/Btn.vue'
import MiniBar from './ui/MiniBar.vue'

const toast = useToast()
const state = computed(() => updateInfo.value)
const checking = ref(false)
const downloading = ref(false)
const applying = ref(false)
const restarting = ref(false)
const downloadedVer = ref('')
const message = ref('')
const tid = ref('')
const info = computed<TransferInfo | null>(() => {
  const v = transferById(tid.value)
  return v && v.state === 'active' ? v : null
})
const downloaded = computed(
  () => !!state.value?.latestVersion && downloadedVer.value === state.value.latestVersion,
)

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

async function check(): Promise<void> {
  if (checking.value) return
  checking.value = true
  message.value = ''
  try {
    const r = await checkUpdates(true)
    if (!r) message.value = t('update.checkFail')
  } finally {
    checking.value = false
  }
}

async function download(): Promise<void> {
  if (downloading.value) return
  downloading.value = true
  message.value = ''
  tid.value = beginTransfer('down')
  try {
    const r = await api.updateDownload(tid.value)
    if (!r.success) {
      message.value = r.message ?? t('update.downloadFail')
      return
    }
    downloadedVer.value = state.value?.latestVersion || ''
    if (r.path) addSavedFile({ path: r.path })
    toast.ok(t('update.downloaded'), r.message ?? '')
  } catch (e) {
    message.value = errText(e)
  } finally {
    downloading.value = false
    tid.value = ''
  }
}

async function apply(): Promise<void> {
  if (applying.value || !(await confirmAction(t('update.confirmApply')))) return
  applying.value = true
  message.value = ''
  try {
    const r = await api.updateApply()
    if (!r.success) {
      message.value = r.message ?? t('update.applyFail')
      return
    }
    restarting.value = true
    // 等待服务重启，恢复后自动刷新页面
    const startedAt = Date.now()
    const timer = window.setInterval(async () => {
      const h = await api.health()
      if (h.ok) {
        window.clearInterval(timer)
        window.location.reload()
      } else if (Date.now() - startedAt > 90_000) {
        window.clearInterval(timer)
        restarting.value = false
        message.value = t('update.applyFail')
      }
    }, 2000)
  } catch (e) {
    message.value = errText(e)
  } finally {
    applying.value = false
  }
}

function fmtSize(n?: number): string {
  if (!n || n <= 0) return ''
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`
  return `${(n / 1024 / 1024).toFixed(1)} MB`
}

onMounted(async () => {
  if (!state.value) {
    checking.value = true
    try {
      await checkUpdates(false)
    } finally {
      checking.value = false
    }
  }
})
</script>

<template>
  <div class="space-y-4">
    <!-- 当前版本 + 检查按钮 -->
    <div class="flex items-center gap-2 rounded-lg border border-line bg-app/60 px-3.5 py-3">
      <span class="text-[12.5px] font-medium">{{ t('update.title') }}</span>
      <span class="rounded border border-line bg-surface px-1.5 py-0.5 font-mono text-[10.5px] text-ink-3">
        {{ t('update.current') }} {{ state?.currentVersion || '—' }}
      </span>
      <span class="flex-1" />
      <Btn variant="outline" size="sm" :loading="checking" @click="check">
        <RefreshCw class="size-3" />{{ t('update.check') }}
      </Btn>
    </div>

    <!-- 状态 -->
    <div class="rounded-lg border border-line bg-app/60 p-3.5">
      <div v-if="restarting" class="flex items-center gap-2 text-[12px] text-ink-2">
        <RotateCw class="size-3.5 animate-spin text-accent" />{{ t('update.restarting') }}
      </div>
      <template v-else>
        <div v-if="!state?.configured" class="text-[12px] text-ink-3">{{ t('update.notConfigured') }}</div>
        <template v-else-if="state?.available">
          <div class="flex flex-wrap items-center gap-2">
            <span class="text-[12.5px] font-medium text-accent">
              {{ t('update.available') }} · {{ state.latestVersion }}
            </span>
            <span v-if="state.releasedAt" class="text-[10.5px] text-ink-3">{{ state.releasedAt }}</span>
            <span v-if="state.assetKey" class="rounded border border-line bg-surface px-1.5 text-[10px] text-ink-3">
              {{ state.assetKey }}{{ fmtSize(state.assetSize) ? ` · ${fmtSize(state.assetSize)}` : '' }}
            </span>
          </div>
          <div
            v-if="state.notes"
            class="mt-2 max-h-40 overflow-y-auto rounded-md border border-line bg-surface px-3 py-2 text-[11.5px] leading-relaxed whitespace-pre-wrap text-ink-2"
          >{{ state.notes }}</div>
          <div v-if="state.reason" class="mt-2 text-[11px] text-warn">{{ state.reason }}</div>
          <div class="mt-3 flex flex-wrap items-center gap-2">
            <Btn
              variant="outline"
              size="sm"
              :loading="downloading"
              :disabled="!state.assetUrl || !state.canSelfUpdate || downloaded"
              @click="download"
            >
              <Download class="size-3" />{{ downloaded ? t('update.downloadedTag') : t('update.download') }}
            </Btn>
            <Btn
              variant="primary"
              size="sm"
              :loading="applying"
              :disabled="!downloaded || !state.canSelfUpdate"
              @click="apply"
            >
              <RotateCw class="size-3" />{{ t('update.install') }}
            </Btn>
            <MiniBar v-if="info" :info="info" />
          </div>
        </template>
        <div v-else class="text-[12px] text-ink-2">{{ t('update.upToDate') }}</div>
        <div v-if="state?.message" class="mt-1 text-[11px] text-ink-3">{{ state.message }}</div>
        <p v-if="message" class="mt-2 text-[11px] leading-relaxed text-danger">{{ message }}</p>
      </template>
    </div>
  </div>
</template>
