<script setup lang="ts">
import { DialogContent, DialogOverlay, DialogPortal, DialogRoot, DialogTitle, VisuallyHidden } from 'reka-ui'
import { CloudUpload } from '@lucide/vue'
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'

import { looksLikeCards } from '../composables/useGlobalPaste'
import { useDialogWindow } from '../composables/useMiniWindow'
import { useToast } from '../composables/useToast'
import { api } from '../lib/api'
import type { SyncActionResult } from '../lib/types'
import { loadConnections, revealCreatedCard, syncOpen } from '../store'
import Btn from './ui/Btn.vue'
import Field from './ui/Field.vue'
import WindowControls from './WindowControls.vue'

/**
 * 平台数据同步对话框（Stage 3）：对等 Java GUI 的 SyncDialog。
 *  - 配置：同步地址 / 密钥标识 / 同步密钥（GET /api/sync-key 默认掩码，点「编辑密钥」才取明文）；
 *  - 动作：测试连接(ping) / 上传到平台(push) / 从平台拉取(pull)（POST /api/sync/remote/*）。
 *  - SH6：动作前自动保存表单配置（对齐 Java doPush/doPull 先 saveSettings）；
 *  - SH7：「复制同步配置」+ 对话框内 Ctrl+V 粘贴配置自动填表（对齐 Java copySyncConfigToClipboard / parseAndFillSyncConfig）。
 *  - 对端可以是 Java Web 版，也可以是另一台 Aspartame（两端填同一把密钥即可）。
 */

const toast = useToast()

const url = ref('')
const keyId = ref('default')
const key = ref('')
const enabled = ref(false)
const plainLoaded = ref(false)
const busy = ref(false)
const result = ref<SyncActionResult | null>(null)
/** server = Linux 服务端（平台）；desktop = Win/Mac 客户端（只粘贴拉取）。 */
const role = ref<'server' | 'desktop'>('server')
/** 本机作为平台对外可访问的地址（仅服务端）。复制配置固定用它。 */
const platformUrl = ref('')

const win = useDialogWindow({
  id: 'sync-dialog',
  title: () => '平台数据同步',
  icon: CloudUpload,
  open: syncOpen,
  close: () => {
    syncOpen.value = false
  },
})
const { maximized, minimize: minimizeWindow, toggleMaximize, isRestoreOpen } = win

const urlHint = computed(() => {
  if (role.value === 'desktop') return '服务端地址（粘贴同步配置会自动填入）'
  if (platformUrl.value) return `平台地址：${platformUrl.value}（复制配置会带上它；此框填对端地址）`
  return '对端 Aspartame / Java Web 版的地址（不含路径）'
})

watch(syncOpen, async (open) => {
  if (!open) return
  // 从底部恢复条还原时保留正在编辑的配置。
  if (isRestoreOpen()) return
  result.value = null
  plainLoaded.value = false
  try {
    const info = await api.syncKey()
    role.value = info.role === 'desktop' ? 'desktop' : 'server'
    platformUrl.value = info.platformUrl || ''
    url.value = info.webUrl
    keyId.value = info.keyId || 'default'
    key.value = info.key
    enabled.value = info.enabled
  } catch (e) {
    toast.err('读取同步配置失败', String(e))
  }
})

async function loadPlain(): Promise<void> {
  try {
    const info = await api.syncKey(true)
    key.value = info.key
    plainLoaded.value = true
  } catch (e) {
    toast.err('读取密钥失败', String(e))
  }
}

async function save(opts: { silent?: boolean } = {}): Promise<boolean> {
  busy.value = true
  try {
    const payload: { key?: string; keyId: string; webUrl: string } = {
      keyId: keyId.value.trim(),
      webUrl: url.value.trim(),
    }
    if (plainLoaded.value) payload.key = key.value.trim()
    const r = await api.saveSyncKey(payload)
    enabled.value = r.enabled
    if (r.success) {
      if (!opts.silent) toast.ok('同步配置已保存', r.message)
    } else {
      toast.err('保存失败', r.message)
    }
    return r.success
  } catch (e) {
    toast.err('保存失败', String(e))
    return false
  } finally {
    busy.value = false
  }
}

/** SH7：复制同步配置到剪贴板（对齐 Java copySyncConfigToClipboard 的文本格式）。
 *  仅服务端（平台）可用：客户端复制本机地址没有意义。 */
async function copySyncConfig(): Promise<void> {
  if (role.value === 'desktop') {
    toast.err('客户端无需复制配置', '请在服务端复制后粘贴到这里')
    return
  }
  if (!plainLoaded.value) await loadPlain()
  // 服务端复制固定用「平台地址」（本机对外地址），不受保存过的对端地址影响。
  const u = role.value === 'server' ? platformUrl.value || url.value.trim() || window.location.origin : url.value.trim()
  const k = plainLoaded.value ? key.value : ''
  if (!u) {
    toast.err('拿不到平台地址', '请用局域网地址打开服务端页面后再复制')
    return
  }
  if (!k) {
    toast.err('请先填写共享密钥')
    return
  }
  const config = `同步配置：\nWeb 地址：${u}\n密钥标识：${keyId.value.trim() || 'default'}\n共享密钥：${k}`
  try {
    await navigator.clipboard.writeText(config)
    toast.ok('同步配置已复制到剪贴板，可在客户端粘贴填入')
  } catch (e) {
    toast.err('复制失败', String(e))
  }
}

/** SH7：从配置文本填表（对齐 Java parseAndFillSyncConfig；标签冒号全/半角均兼容）。 */
function fillSyncConfig(text: string): void {
  const pick = (label: string): string => {
    const m = new RegExp(label + '[：:]\\s*([^\\r\\n]+)').exec(text)
    return m && m[1] ? m[1].trim() : ''
  }
  const u = pick('Web 地址')
  const id = pick('密钥标识')
  const k = pick('共享密钥')
  if (u) url.value = u
  if (id) keyId.value = id
  if (k) {
    key.value = k
    plainLoaded.value = true
  }
}

/** SH7：对话框内 Ctrl+V —— 卡片优先、其次同步配置（对齐 Java SyncDialog 自己的 paste 过滤器）。 */
function onPaste(e: ClipboardEvent): void {
  if (!syncOpen.value) return
  const el = document.activeElement as HTMLElement | null
  if (el && (el.isContentEditable || el.closest('input, textarea, [contenteditable="true"]'))) return
  const text = e.clipboardData?.getData('text') ?? ''
  e.preventDefault()
  if (!text) {
    toast.err('剪贴板里未识别到卡片或同步配置')
    return
  }
  if (looksLikeCards(text)) {
    void api
      .importShells(text)
      .then(async (r) => {
        if (!r.success) {
          toast.err('导入失败', r.message)
          return
        }
        toast.ok('导入完成', `新增 ${r.added ?? 0}，更新 ${r.updated ?? 0}`)
        await loadConnections()
        if ((r.added ?? 0) > 0) revealCreatedCard()
      })
      .catch((err) => toast.err('导入失败', String(err)))
    return
  }
  if (text.includes('Web 地址') && text.includes('共享密钥')) {
    fillSyncConfig(text)
    toast.ok('同步配置已自动填入，点击「测试连接」验证')
    return
  }
  toast.err('剪贴板里未识别到卡片或同步配置')
}

onMounted(() => window.addEventListener('paste', onPaste))
onBeforeUnmount(() => window.removeEventListener('paste', onPaste))

async function action(kind: 'ping' | 'push' | 'pull'): Promise<void> {
  const label = kind === 'ping' ? '测试连接' : kind === 'push' ? '上传到平台' : '从平台拉取'
  // SH6：动作前先保存当前表单配置（对齐 Java doPush/doPull 先 saveSettings；测试也用表单值）
  if (!(await save({ silent: true }))) return
  busy.value = true
  result.value = null
  try {
    const r = await api.syncRemote(kind)
    result.value = r
    if (r.success) {
      toast.ok(`${label}成功`, r.message)
      if (kind !== 'ping') {
        await loadConnections()
        if (kind === 'pull' && (r.added ?? 0) > 0) revealCreatedCard()
      }
    } else {
      toast.err(`${label}失败`, r.message)
    }
  } catch (e) {
    result.value = { success: false, message: String(e) }
    toast.err(`${label}失败`, String(e))
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <DialogRoot v-model:open="syncOpen">
    <DialogPortal>
      <DialogOverlay class="dialog-overlay" />
      <DialogContent
        class="dialog-content top-1/2 left-1/2 flex max-h-[min(720px,calc(100vh-48px))] w-[560px] max-w-[calc(100vw-48px)] -translate-x-1/2 -translate-y-1/2 flex-col outline-none"
        :class="maximized && 'win-maximized'"
      >
        <div class="pop-in min-h-0 flex-1 overflow-y-auto p-5">
          <VisuallyHidden><DialogTitle>平台数据同步</DialogTitle></VisuallyHidden>
          <div class="mb-4 flex items-center gap-2">
            <h2 class="text-[14.5px] font-semibold">平台数据同步</h2>
            <span class="text-[11.5px]" :class="enabled ? 'text-ok' : 'text-ink-3'">
              {{ role === 'desktop' ? '客户端' : enabled ? '服务端密钥已启用' : '未配置密钥（同步接口关闭）' }}
            </span>
            <span class="flex-1" />
            <WindowControls
              :maximized="maximized"
              @minimize="minimizeWindow"
              @maximize="toggleMaximize"
              @close="syncOpen = false"
            />
          </div>

          <div class="space-y-3.5">
            <Field
              v-model="url"
              label="同步地址"
              placeholder="http://127.0.0.1:9876"
              :hint="urlHint"
            />
            <div class="grid grid-cols-2 gap-3.5">
              <Field v-model="keyId" label="密钥标识（Key ID）" placeholder="default" />
              <label class="block">
                <span class="mb-1.5 flex items-center gap-2 text-[11.5px] font-medium text-ink-2">
                  同步密钥
                  <button
                    v-if="!plainLoaded"
                    class="text-[11px] text-accent hover:underline"
                    @click="loadPlain"
                  >
                    编辑密钥
                  </button>
                </span>
                <input
                  v-model="key"
                  type="password"
                  :readonly="!plainLoaded"
                  placeholder="两端填同一把"
                  class="h-8 w-full rounded-md border border-line bg-app px-2.5 font-mono text-[12.5px] text-ink outline-none placeholder:text-ink-3 focus:border-accent/50 read-only:text-ink-3"
                />
                <span class="mt-1 block text-[11px] text-ink-3">
                  {{ plainLoaded ? '已进入编辑模式（保存后生效）' : '默认掩码显示，点「编辑密钥」查看/修改' }}
                </span>
              </label>
            </div>

            <div class="flex items-center gap-2 pt-0.5">
              <Btn variant="soft" :loading="busy" @click="save()">保存配置</Btn>
              <Btn variant="outline" :disabled="busy" @click="action('ping')">测试连接</Btn>
              <Btn variant="outline" :disabled="busy" @click="action('push')">上传到平台</Btn>
              <Btn variant="outline" :disabled="busy" @click="action('pull')">从平台拉取</Btn>
              <Btn
                v-if="role !== 'desktop'"
                variant="outline"
                :disabled="busy"
                @click="copySyncConfig"
              >
                复制同步配置
              </Btn>
            </div>

            <div
              v-if="result"
              class="rounded-lg border px-3.5 py-2.5 text-[12px]"
              :class="result.success ? 'border-ok/30 bg-ok/10' : 'border-danger/30 bg-danger/10'"
            >
              <div class="font-medium">{{ result.message }}</div>
              <div
                v-if="result.added !== undefined || result.updated !== undefined"
                class="mt-0.5 text-[11.5px] text-ink-3"
              >
                新增 {{ result.added ?? 0 }} · 更新 {{ result.updated ?? 0 }}
                <template v-if="result.failed"> · 失败 {{ result.failed }}</template>
              </div>
              <div v-if="result.errors?.length" class="mt-1 space-y-0.5 text-[11.5px] text-ink-3">
                <div v-for="(e, i) in result.errors" :key="i">{{ e }}</div>
              </div>
            </div>

            <p class="text-[11px] text-ink-3">
              <template v-if="role === 'desktop'">
                客户端：把服务端的同步配置粘贴进来（Ctrl+V），「测试连接」后「从平台拉取」。
              </template>
              <template v-else>
                服务端（平台）：密钥自动生成，点「复制同步配置」发给客户端；客户端粘贴后拉取即可。
              </template>
              上传/拉取都按 name upsert，可反复执行。
            </p>
          </div>

          <div class="mt-5 flex items-center justify-end">
            <Btn variant="ghost" @click="syncOpen = false">关闭</Btn>
          </div>
        </div>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>
