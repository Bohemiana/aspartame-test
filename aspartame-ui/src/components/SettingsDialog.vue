<script setup lang="ts">
import { Eraser, Pencil, Plus, Settings2, Trash2 } from '@lucide/vue'
import {
  DialogContent,
  DialogOverlay,
  DialogPortal,
  DialogRoot,
  DialogTitle,
  VisuallyHidden,
} from 'reka-ui'
import { onBeforeUnmount, ref, watch } from 'vue'

import { updateInfo } from '../store'
import UpdateSettings from './UpdateSettings.vue'

import { confirmAction } from '../composables/useConfirm'
import { pickLocalFile } from '../composables/useLocalFilePicker'
import { useDialogWindow } from '../composables/useMiniWindow'
import { useToast } from '../composables/useToast'
import { api } from '../lib/api'
import { t } from '../lib/i18n'
import type { ProxyTemplate, SettingsData } from '../lib/types'
import { applyZoom } from '../lib/zoom'
import { settingsOpen } from '../store'
import Btn from './ui/Btn.vue'
import Field from './ui/Field.vue'
import Toggle from './ui/Toggle.vue'
import WindowControls from './WindowControls.vue'

/**
 * 设置对话框（GL2/GL3，对等 Java `view/dialog/SettingsDialog.java`）：
 * - 代理模板页签：列表 + 表单 + 增/改/删（必填校验、重名失败、删除确认；写 /api/proxy-templates）；
 * - 通用设置页签：界面缩放（0.5–2.0 + 百分比）、Ping/DNS 探测目标、启动画面（开关 + 图片路径 + 浏览）。
 *
 * 与 Java 的两点差异：代理模板操作即时生效（Java 的「对话框保存顺带提交表单里未点添加的模板」隐式行为未复刻）；
 * 「浏览…」选图后先上传到本机数据目录（WebView 不暴露文件绝对路径），再把落盘路径回填到输入框。
 */

const toast = useToast()

const tab = ref<'proxy' | 'general' | 'update'>('proxy')
const loading = ref(false)
const busy = ref(false)

const win = useDialogWindow({
  id: 'settings-dialog',
  title: () => t('settings.title'),
  icon: Settings2,
  open: settingsOpen,
  close: () => {
    settingsOpen.value = false
  },
})
const { maximized, minimize: minimizeWindow, toggleMaximize, isRestoreOpen } = win

// ---- 代理模板 ----
const templates = ref<ProxyTemplate[]>([])
const selectedTpl = ref<ProxyTemplate | null>(null)
const tplName = ref('')
const tplHost = ref('')
const tplPort = ref('')
const tplUsername = ref('')
const tplPassword = ref('')

// ---- 通用设置 ----
const zoom = ref(1)
const pingTargets = ref('')
const dnsTargets = ref('')
const splashEnabled = ref(true)
const splashImagePath = ref('')
const splashUploading = ref(false)
const splashPreviewUrl = ref('')

onBeforeUnmount(() => {
  splashPreviewUrl.value = ''
})

function pickTemplate(tpl: ProxyTemplate): void {
  selectedTpl.value = tpl
  tplName.value = tpl.name
  tplHost.value = tpl.host
  tplPort.value = tpl.port
  tplUsername.value = tpl.username
  tplPassword.value = tpl.password
}

function clearForm(): void {
  selectedTpl.value = null
  tplName.value = ''
  tplHost.value = ''
  tplPort.value = ''
  tplUsername.value = ''
  tplPassword.value = ''
}

async function loadTemplates(): Promise<void> {
  const r = await api.proxyTemplates()
  templates.value = r.templates
}

async function loadSettings(): Promise<void> {
  const st = await api.settings()
  zoom.value = typeof st.zoom_scale === 'number' ? st.zoom_scale : 1
  pingTargets.value = st.ping_targets ?? ''
  dnsTargets.value = st.dns_targets ?? ''
  splashEnabled.value = st.splash_enabled ?? true
  splashImagePath.value = st.splash_image_path ?? ''
}

watch(settingsOpen, async (open) => {
  if (!open) return
  // 从底部恢复条还原时保留正在编辑的表单，不重新拉取/清空。
  if (isRestoreOpen()) return
  tab.value = 'proxy'
  clearForm()
  loading.value = true
  try {
    await Promise.all([loadTemplates(), loadSettings()])
  } catch (e) {
    toast.err(t('settings.loadFail'), e instanceof Error ? e.message : String(e))
  } finally {
    loading.value = false
  }
})

function needFields(): boolean {
  if (!tplName.value.trim() || !tplHost.value.trim() || !tplPort.value.trim()) {
    toast.err(t('settings.proxy.needFields'))
    return true
  }
  return false
}

async function addTemplate(): Promise<void> {
  if (busy.value || needFields()) return
  busy.value = true
  try {
    const r = await api.createProxyTemplate({
      name: tplName.value.trim(),
      host: tplHost.value.trim(),
      port: tplPort.value.trim(),
      username: tplUsername.value.trim(),
      password: tplPassword.value,
      enabled: true,
    })
    if (!r.success) {
      toast.err(t('settings.proxy.addFail'), r.message)
      return
    }
    toast.ok(t('settings.proxy.addOk'))
    await loadTemplates()
    clearForm()
  } catch (e) {
    toast.err(t('settings.proxy.addFail'), e instanceof Error ? e.message : String(e))
  } finally {
    busy.value = false
  }
}

async function editTemplate(): Promise<void> {
  const sel = selectedTpl.value
  if (!sel) {
    toast.err(t('settings.proxy.pickEdit'))
    return
  }
  if (busy.value || needFields()) return
  busy.value = true
  try {
    const r = await api.updateProxyTemplate({
      id: sel.id,
      name: tplName.value.trim(),
      host: tplHost.value.trim(),
      port: tplPort.value.trim(),
      username: tplUsername.value.trim(),
      password: tplPassword.value,
      enabled: sel.enabled,
    })
    if (!r.success) {
      toast.err(t('settings.proxy.editFail'), r.message)
      return
    }
    toast.ok(t('settings.proxy.editOk'))
    await loadTemplates()
    clearForm()
  } catch (e) {
    toast.err(t('settings.proxy.editFail'), e instanceof Error ? e.message : String(e))
  } finally {
    busy.value = false
  }
}

async function deleteTemplate(): Promise<void> {
  const sel = selectedTpl.value
  if (!sel) {
    toast.err(t('settings.proxy.pickDelete'))
    return
  }
  if (!(await confirmAction(t('settings.proxy.confirmDelete', { name: sel.name }), { okText: t('common.delete') }))) return
  busy.value = true
  try {
    const r = await api.deleteProxyTemplate(sel.id)
    if (!r.success) {
      toast.err(t('settings.proxy.deleteFail'), r.message)
      return
    }
    toast.ok(t('settings.proxy.deleteOk'))
    await loadTemplates()
    clearForm()
  } catch (e) {
    toast.err(t('settings.proxy.deleteFail'), e instanceof Error ? e.message : String(e))
  } finally {
    busy.value = false
  }
}

async function saveGeneral(): Promise<void> {
  if (busy.value) return
  busy.value = true
  try {
    const patch: Partial<SettingsData> = {
      zoom_scale: zoom.value,
      ping_targets: pingTargets.value.trim(),
      dns_targets: dnsTargets.value.trim(),
      splash_enabled: splashEnabled.value,
      splash_image_path: splashImagePath.value.trim(),
    }
    const r = await api.saveSettings(patch)
    if (!r.success) {
      toast.err(t('settings.saveFail'), r.message)
      return
    }
    applyZoom(zoom.value) // GL6：保存成功后立即生效（并写本地缓存；下次启动服务端值优先）
    toast.ok(t('settings.savedToast'))
  } catch (e) {
    toast.err(t('settings.saveFail'), e instanceof Error ? e.message : String(e))
  } finally {
    busy.value = false
  }
}

async function browseSplash(): Promise<void> {
  if (splashUploading.value) return
  const localPath = await pickLocalFile({ accept: ['.png', '.jpg', '.jpeg', '.gif'] })
  if (!localPath) return
  splashUploading.value = true
  try {
    const r = await api.uploadSplashImage(localPath)
    splashImagePath.value = r.path
    // 服务端已落盘：预览直接用接口地址并带时间戳，避免缓存旧图。
    splashPreviewUrl.value = `/api/settings/splash-image?t=${Date.now()}`
  } catch (err) {
    toast.err(t('settings.splash.uploadFail'), err instanceof Error ? err.message : String(err))
  } finally {
    splashUploading.value = false
  }
}

function hasAuth(tpl: ProxyTemplate): boolean {
  // 对齐 Java ProxyTemplate.hasAuth()：用户名与密码都非空才算「认证: 是」
  return Boolean(tpl.username) && Boolean(tpl.password)
}
</script>

<template>
  <DialogRoot v-model:open="settingsOpen">
    <DialogPortal>
      <DialogOverlay class="dialog-overlay" />
      <DialogContent
        class="dialog-content top-1/2 left-1/2 flex max-h-[min(680px,calc(100vh-48px))] w-[680px] max-w-[calc(100vw-48px)] -translate-x-1/2 -translate-y-1/2 flex-col outline-none"
        :class="maximized && 'win-maximized'"
      >
        <div class="pop-in flex min-h-0 flex-1 flex-col p-5">
          <VisuallyHidden><DialogTitle>{{ t('settings.title') }}</DialogTitle></VisuallyHidden>

          <!-- 标题 -->
          <div class="mb-3 flex items-center gap-2">
            <Settings2 class="size-4 text-ink-3" />
            <h2 class="text-[14.5px] font-semibold">{{ t('settings.title') }}</h2>
            <span class="text-[11.5px] text-ink-3">{{ t('settings.subtitle') }}</span>
            <span class="flex-1" />
            <WindowControls
              :maximized="maximized"
              @minimize="minimizeWindow"
              @maximize="toggleMaximize"
              @close="settingsOpen = false"
            />
          </div>

          <!-- 页签 -->
          <div class="mb-4 flex w-fit items-center gap-1 rounded-lg border border-line bg-app p-0.5">
            <button
              class="h-6.5 rounded-md px-3 text-[12px] transition-colors"
              :class="tab === 'proxy' ? 'bg-active font-medium text-ink' : 'text-ink-3 hover:text-ink-2'"
              @click="tab = 'proxy'"
            >
              {{ t('settings.tab.proxy') }}
            </button>
            <button
              class="h-6.5 rounded-md px-3 text-[12px] transition-colors"
              :class="tab === 'general' ? 'bg-active font-medium text-ink' : 'text-ink-3 hover:text-ink-2'"
              @click="tab = 'general'"
            >
              {{ t('settings.tab.general') }}
            </button>
            <button
              class="relative h-6.5 rounded-md px-3 text-[12px] transition-colors"
              :class="tab === 'update' ? 'bg-active font-medium text-ink' : 'text-ink-3 hover:text-ink-2'"
              @click="tab = 'update'"
            >
              {{ t('settings.tab.update') }}
              <span
                v-if="updateInfo?.available"
                class="absolute top-1.5 right-1 size-1.5 rounded-full bg-danger"
                :title="t('update.available')"
              />
            </button>
          </div>

          <div class="min-h-0 flex-1 overflow-y-auto pr-0.5">
            <!-- ========== 自动更新 ========== -->
            <UpdateSettings v-if="tab === 'update'" />

            <!-- ========== 代理模板 ========== -->
            <div v-if="tab === 'proxy'" class="space-y-4">
              <div class="rounded-lg border border-line bg-app/60 p-3.5">
                <div class="mb-2.5 text-[12.5px] font-medium">{{ t('settings.proxy.header') }}</div>
                <div class="overflow-hidden rounded-md border border-line">
                  <div
                    class="grid grid-cols-[minmax(0,1.1fr)_minmax(0,1.3fr)_80px_56px] items-center gap-2 border-b border-line bg-elevated px-2.5 py-1.5 text-[11px] font-medium text-ink-3"
                  >
                    <span>{{ t('settings.proxy.name') }}</span>
                    <span>{{ t('settings.proxy.host') }}</span>
                    <span>{{ t('settings.proxy.port') }}</span>
                    <span>{{ t('settings.proxy.auth') }}</span>
                  </div>
                  <div v-if="loading" class="px-2.5 py-3 text-[12px] text-ink-3">
                    {{ t('common.loading') }}
                  </div>
                  <div v-else-if="templates.length === 0" class="px-2.5 py-3 text-[12px] text-ink-3">
                    {{ t('settings.proxy.empty') }}
                  </div>
                  <div v-else>
                    <button
                      v-for="item in templates"
                      :key="item.id"
                      class="grid w-full grid-cols-[minmax(0,1.1fr)_minmax(0,1.3fr)_80px_56px] items-center gap-2 border-b border-line/60 px-2.5 py-1.5 text-left text-[12px] transition-colors last:border-b-0"
                      :class="
                        selectedTpl?.id === item.id
                          ? 'bg-active text-ink'
                          : 'text-ink-2 hover:bg-hover hover:text-ink'
                      "
                      @click="pickTemplate(item)"
                    >
                      <span class="truncate">{{ item.name }}</span>
                      <span class="truncate font-mono text-[11.5px]">{{ item.host }}</span>
                      <span class="font-mono text-[11.5px]">{{ item.port }}</span>
                      <span class="text-[11.5px]">
                        {{ hasAuth(item) ? t('settings.proxy.yes') : t('settings.proxy.no') }}
                      </span>
                    </button>
                  </div>
                </div>
              </div>

              <div class="rounded-lg border border-line bg-app/60 p-3.5">
                <div class="mb-3 flex items-center justify-between">
                  <span class="text-[12.5px] font-medium">{{ t('settings.proxy.detail') }}</span>
                  <span v-if="selectedTpl" class="text-[11px] text-ink-3">#{{ selectedTpl.id }}</span>
                </div>
                <div class="grid grid-cols-2 gap-3.5">
                  <Field
                    v-model="tplName"
                    :label="t('settings.proxy.name')"
                    :placeholder="t('settings.proxy.namePlaceholder')"
                  />
                  <Field
                    v-model="tplHost"
                    :label="t('settings.proxy.host')"
                    :placeholder="t('settings.proxy.hostPlaceholder')"
                  />
                  <Field
                    v-model="tplPort"
                    :label="t('settings.proxy.port')"
                    :placeholder="t('settings.proxy.portPlaceholder')"
                  />
                  <div />
                  <Field
                    v-model="tplUsername"
                    :label="t('settings.proxy.username')"
                    :placeholder="t('settings.proxy.usernamePlaceholder')"
                  />
                  <Field
                    v-model="tplPassword"
                    :label="t('settings.proxy.password')"
                    type="password"
                    :placeholder="t('settings.proxy.passwordPlaceholder')"
                  />
                </div>
                <div class="mt-3.5 flex items-center gap-2">
                  <Btn variant="primary" size="sm" :loading="busy" @click="addTemplate">
                    <Plus class="size-3.5" />{{ t('settings.proxy.add') }}
                  </Btn>
                  <Btn variant="soft" size="sm" :disabled="!selectedTpl" @click="editTemplate">
                    <Pencil class="size-3.5" />{{ t('settings.proxy.edit') }}
                  </Btn>
                  <Btn variant="danger" size="sm" :disabled="!selectedTpl" @click="deleteTemplate">
                    <Trash2 class="size-3.5" />{{ t('settings.proxy.delete') }}
                  </Btn>
                  <span class="flex-1" />
                  <Btn variant="ghost" size="sm" @click="clearForm">
                    <Eraser class="size-3.5" />{{ t('settings.proxy.clear') }}
                  </Btn>
                </div>
              </div>
            </div>

            <!-- ========== 通用设置 ========== -->
            <div v-if="tab === 'general'" class="space-y-4">
              <div class="rounded-lg border border-line bg-app/60 p-3.5">
                <div class="mb-2.5 text-[12.5px] font-medium">{{ t('settings.zoom.title') }}</div>
                <div class="flex items-center gap-3">
                  <span class="shrink-0 text-[12px] text-ink-2">{{ t('settings.zoom.label') }}</span>
                  <input
                    v-model.number="zoom"
                    type="range"
                    min="0.5"
                    max="2"
                    step="0.05"
                    class="h-1.5 flex-1 accent-accent"
                  />
                  <span class="w-12 shrink-0 text-center text-[12.5px] font-semibold">
                    {{ Math.round(zoom * 100) }}%
                  </span>
                </div>
                <div class="mt-2 text-[11px] text-ink-3">{{ t('settings.zoom.hint') }}</div>
              </div>

              <div class="rounded-lg border border-line bg-app/60 p-3.5">
                <div class="mb-3 text-[12.5px] font-medium">{{ t('settings.net.title') }}</div>
                <div class="space-y-3.5">
                  <Field
                    v-model="pingTargets"
                    :label="t('settings.net.ping')"
                    :placeholder="t('settings.net.pingPlaceholder')"
                  />
                  <Field
                    v-model="dnsTargets"
                    :label="t('settings.net.dns')"
                    :placeholder="t('settings.net.dnsPlaceholder')"
                  />
                </div>
                <div class="mt-2 text-[11px] text-ink-3">{{ t('settings.net.hint') }}</div>
              </div>

              <div class="rounded-lg border border-line bg-app/60 p-3.5">
                <div class="mb-3 flex items-center justify-between">
                  <span class="text-[12.5px] font-medium">{{ t('settings.splash.title') }}</span>
                  <div class="flex items-center gap-2 text-[12px] text-ink-2">
                    {{ t('settings.splash.enable') }}
                    <Toggle v-model="splashEnabled" />
                  </div>
                </div>
                <div class="flex items-end gap-2">
                  <div class="min-w-0 flex-1">
                    <Field
                      v-model="splashImagePath"
                      :label="t('settings.splash.path')"
                      :placeholder="t('settings.splash.pathPlaceholder')"
                    />
                  </div>
                  <Btn variant="outline" :disabled="splashUploading" :loading="splashUploading" @click="browseSplash">
                    {{ t('settings.splash.browse') }}
                  </Btn>
                </div>
                <div v-if="splashPreviewUrl" class="mt-2.5">
                  <img
                    :src="splashPreviewUrl"
                    alt=""
                    class="max-h-24 rounded-md border border-line bg-white object-contain"
                  />
                </div>
                <div class="mt-2 text-[11px] text-ink-3">{{ t('settings.splash.hint') }}</div>
              </div>
            </div>
          </div>

          <!-- 底部 -->
          <div class="mt-4 flex items-center gap-2 border-t border-line pt-3.5">
            <span class="flex-1" />
            <Btn v-if="tab !== 'update'" variant="primary" :loading="busy" @click="saveGeneral">{{ t('settings.save') }}</Btn>
            <Btn variant="ghost" @click="settingsOpen = false">{{ t('settings.close') }}</Btn>
          </div>
        </div>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>
