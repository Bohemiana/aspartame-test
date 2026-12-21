<script setup lang="ts">
/**
 * 常用工具包页：把本机工具登记成清单（路径持久化），勾选后一键逐个上传到目标端。
 *
 * 浏览器无法直接读取本地绝对路径时，选文件会先调用 /api/tools/import 存到数据目录，
 * 再把该路径写进清单；因此桌面版、Web 版、远程 serve 三种形态都能用。
 */
import {
  AlertTriangle,
  Check,
  Eraser,
  FileUp,
  FolderOpen,
  LoaderCircle,
  Package,
  Pencil,
  Plus,
  RefreshCw,
  Save,
  Terminal,
  Trash2,
  Upload,
  X,
} from '@lucide/vue'
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'

import { useAutoRun } from '../../composables/useAutoRun'
import { pickLocalFile } from '../../composables/useLocalFilePicker'
import { confirmAction } from '../../composables/useConfirm'
import { useToast } from '../../composables/useToast'
import { api } from '../../lib/api'
import { formatBytes } from '../../lib/format'
import { t } from '../../lib/i18n'
import { addSavedFile } from '../../lib/savedFiles'
import { beginTransfer, transferById } from '../../lib/transfers'
import type { ToolItem, ToolUploadResult, TransferInfo } from '../../lib/types'
import { requestFilesCwd, requestTerminalCwd, selectedCard, tab } from '../../store'
import AppSelect from '../ui/AppSelect.vue'
import Badge from '../ui/Badge.vue'
import Btn from '../ui/Btn.vue'
import IconBtn from '../ui/IconBtn.vue'
import MiniBar from '../ui/MiniBar.vue'

type RowState = 'idle' | 'uploading' | 'done' | 'failed'

interface RowStatus {
  state: RowState
  message?: string
  remotePath?: string
  /** 上传成功的远端目录（命令执行 / 文件管理跳转用）。 */
  dir?: string
  /** 本次上传在进度注册表里的 id（工具可能是几十 MB，光有转圈看不出还要等多久）。 */
  tid?: string
}

const props = defineProps<{ mode?: 'inside' | 'outside' }>()

const toast = useToast()
/** 外部全局页（顶部「常用工具」）没有目标卡片：只管理清单，不提供上传。 */
const globalMode = computed(() => props.mode === 'outside')
const cardName = computed(() => (globalMode.value ? '' : (selectedCard.value?.name ?? '')))

/** 目标系统：ASP 家族必为 Windows；其余按卡片 OS 判定，未知时不隐藏任何工具。 */
const targetOS = computed<'linux' | 'windows' | 'unknown'>(() => {
  if (!cardName.value) return 'unknown'
  const c = selectedCard.value
  if (!c) return 'unknown'
  if (/^(ASP|ASPX|ASHX|ASMX)$/i.test(c.type ?? '')) return 'windows'
  const os = (c.os ?? '').trim()
  if (/win/i.test(os)) return 'windows'
  if (os) return 'linux'
  return 'unknown'
})

/** 只显示适用于当前目标的工具（os 为空 = 通用；目标 OS 未知时全部显示）。 */
const visibleTools = computed(() =>
  tools.value.filter((x) => {
    const os = (x.os ?? '').trim().toLowerCase()
    if (!os || os === 'all' || targetOS.value === 'unknown') return true
    return os === targetOS.value
  }),
)

const tools = ref<ToolItem[]>([])
const groups = ref<string[]>([])
const activeGroup = ref('')
const newGroup = ref('')
const dirLinux = ref('/tmp')
const dirWindows = ref('C:/Windows/Temp')
const uploadDirOverride = ref('')
const loading = ref(false)
const loadErr = ref('')

const statuses = ref<Record<string, RowStatus>>({})
const uploadingAll = ref(false)
const cleaning = ref(false)
const uploadedCount = computed(
  () => Object.values(statuses.value).filter((s) => s.state === 'done' && s.remotePath).length,
)

const groupDialogOpen = ref(false)
const groupInput = ref<HTMLInputElement | null>(null)

const formOpen = ref(false)
const editingId = ref<string | null>(null)
const formName = ref('')
const formPath = ref('')
const formRemote = ref('')
const formGroup = ref('')
const formOS = ref('')
const formSelected = ref(true)
const formErr = ref('')
const importing = ref(false)
const importTid = ref('')
const importProgress = computed<TransferInfo | null>(() => {
  const info = transferById(importTid.value)
  return info && info.state === 'active' ? info : null
})

const selected = computed(() => visibleTools.value.filter((x) => x.selected))
const selectedBytes = computed(() => selected.value.reduce((sum, x) => sum + (x.size ?? 0), 0))
const allSelected = computed(() => visibleTools.value.length > 0 && visibleTools.value.every((x) => x.selected))

/** 所有可选分组（显式分组 + 工具里出现过但清单漏掉的分组，兜底兼容旧数据）。 */
const groupOptions = computed(() => {
  const out = [...groups.value]
  for (const tool of visibleTools.value) {
    const g = (tool.group ?? '').trim()
    if (g && !out.includes(g)) out.push(g)
  }
  return out
})

/** 按分组渲染清单；空分组名统一显示为「未分组」。 */
const groupView = computed(() => {
  const buckets = new Map<string, ToolItem[]>()
  for (const tool of visibleTools.value) {
    const g = (tool.group ?? '').trim()
    if (activeGroup.value && g !== activeGroup.value) continue
    const list = buckets.get(g)
    if (list) list.push(tool)
    else buckets.set(g, [tool])
  }
  const out: { key: string; name: string; tools: ToolItem[] }[] = []
  const order = [...groupOptions.value, '']
  for (const g of order) {
    const list = buckets.get(g)
    if (!list) continue
    out.push({ key: g || '__ungrouped', name: g || t('toolbox.ungrouped'), tools: list })
    buckets.delete(g)
  }
  for (const [g, list] of buckets) {
    out.push({ key: g || '__ungrouped', name: g || t('toolbox.ungrouped'), tools: list })
  }
  return out
})

let saveTimer: ReturnType<typeof setTimeout> | undefined
let dirty = false
let saveChain: Promise<void> | null = null
let statusCard = ''
let refreshSeq = 0

async function load(): Promise<void> {
  if (loading.value) return
  loading.value = true
  loadErr.value = ''
  const name = cardName.value
  if (name !== statusCard) {
    statusCard = name
    statuses.value = {}
  }
  try {
    const r = await api.toolsCatalog()
    tools.value = r.tools.map((x) => ({ ...x }))
    groups.value = [...(r.groups ?? [])]
    dirLinux.value = r.dirLinux || '/tmp'
    dirWindows.value = r.dirWindows || 'C:/Windows/Temp'
    if (name) void refreshUploads()
  } catch (e) {
    loadErr.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

useAutoRun('toolbox', load)
// 顶部「常用工具」全局页没有选中卡片，useAutoRun 不会触发；这里显式加载清单。
onMounted(() => {
  if (props.mode === 'outside') void load()
})
watch(tab, (v) => {
  if (props.mode === 'outside' && v === 'toolbox-out') void load()
})

function setAll(v: boolean): void {
  for (const tool of visibleTools.value) tool.selected = v
  queueSave()
}

function openGroupDialog(): void {
  newGroup.value = ''
  groupDialogOpen.value = true
  void nextTick(() => groupInput.value?.focus())
}

function createGroup(): void {
  const g = newGroup.value.trim()
  if (!g) return
  if (groups.value.includes(g)) {
    toast.info(t('toolbox.groupExists'), g)
    return
  }
  groups.value.push(g)
  groupDialogOpen.value = false
  dirty = true
  void flushSave()
  toast.ok(t('toolbox.groupCreated'), g)
}

function toggleGroupFilter(g: string): void {
  activeGroup.value = activeGroup.value === g ? '' : g
}

async function removeGroup(g: string): Promise<void> {
  const affected = tools.value.filter((x) => (x.group ?? '').trim() === g)
  if (affected.length && !(await confirmAction(t('toolbox.confirmRemoveGroup', { name: g, n: affected.length })))) return
  for (const tool of affected) tool.group = ''
  groups.value = groups.value.filter((x) => x !== g)
  if (activeGroup.value === g) activeGroup.value = ''
  dirty = true
  await flushSave()
}

function queueSave(): void {
  dirty = true
  if (saveTimer) clearTimeout(saveTimer)
  saveTimer = setTimeout(() => void flushSave(), 400)
}

async function persist(): Promise<boolean> {
  try {
    await api.toolsSave({
      tools: tools.value,
      groups: groups.value,
      dirLinux: dirLinux.value.trim() || '/tmp',
      dirWindows: dirWindows.value.trim() || 'C:/Windows/Temp',
    })
    return true
  } catch (e) {
    toast.err(t('toolbox.saveFail'), e instanceof Error ? e.message : String(e))
    return false
  }
}

/** 把防抖中的选择/目录变更落库；上传前必须先调用，保证服务端拿到最新清单。 */
async function flushSave(): Promise<void> {
  if (saveTimer) {
    clearTimeout(saveTimer)
    saveTimer = undefined
  }
  if (saveChain) {
    await saveChain
    if (!dirty) return
  }
  if (!dirty) return
  dirty = false
  saveChain = (async () => {
    const ok = await persist()
    if (!ok) dirty = true
  })()
  try {
    await saveChain
  } finally {
    saveChain = null
  }
  if (dirty) await flushSave()
}

function resetForm(): void {
  formOpen.value = false
  editingId.value = null
  formName.value = ''
  formPath.value = ''
  formRemote.value = ''
  formGroup.value = ''
  formOS.value = ''
  formSelected.value = true
  formErr.value = ''
}

function openAdd(): void {
  resetForm()
  formGroup.value = activeGroup.value || groupOptions.value[0] || ''
  formOpen.value = true
}

function openEdit(tool: ToolItem): void {
  editingId.value = tool.id
  formName.value = tool.name
  formPath.value = tool.path
  formRemote.value = tool.remoteName ?? ''
  formGroup.value = tool.group ?? ''
  formOS.value = tool.os ?? ''
  formSelected.value = tool.selected
  formErr.value = ''
  formOpen.value = true
}

async function pickFile(): Promise<void> {
  if (importing.value) return
  const localPath = await pickLocalFile()
  if (!localPath) return
  const base = localPath.split(/[\\/]/).pop() || localPath
  importing.value = true
  importTid.value = beginTransfer('up')
  formErr.value = ''
  try {
    const r = await api.toolsImport(localPath, importTid.value)
    if (!r.success || !r.path) {
      formErr.value = r.message || t('toolbox.importFail')
      return
    }
    formPath.value = r.path
    if (!formName.value.trim()) formName.value = (r.name ?? base).replace(/\.[^.]+$/, '')
    if (!formRemote.value.trim()) formRemote.value = r.name ?? base
    addSavedFile({ path: r.path, name: r.name, size: r.size })
    toast.ok(t('toolbox.imported'), r.message)
  } catch (err) {
    formErr.value = err instanceof Error ? err.message : String(err)
  } finally {
    importing.value = false
    importTid.value = ''
  }
}

async function saveForm(): Promise<void> {
  formErr.value = ''
  const name = formName.value.trim()
  const path = formPath.value.trim()
  if (!name) {
    formErr.value = t('toolbox.needName')
    return
  }
  if (!path) {
    formErr.value = t('toolbox.needPath')
    return
  }
  const remote = formRemote.value.trim()
  const group = formGroup.value.trim()
  const os = formOS.value.trim().toLowerCase()
  if (group && !groups.value.includes(group)) groups.value.push(group)
  if (editingId.value) {
    const target = tools.value.find((x) => x.id === editingId.value)
    if (target) {
      target.name = name
      target.path = path
      target.remoteName = remote
      target.group = group
      target.os = os
      target.selected = formSelected.value
    }
  } else {
    tools.value.push({
      id: '',
      name,
      path,
      remoteName: remote,
      group,
      os,
      selected: formSelected.value,
    })
  }
  dirty = true
  const ok = await persist()
  if (!ok) return
  resetForm()
  await load()
  toast.ok(t('toolbox.saved'))
}

async function remove(tool: ToolItem): Promise<void> {
  if (!(await confirmAction(t('toolbox.confirmDelete', { name: tool.name }), { okText: t('common.delete') }))) return
  tools.value = tools.value.filter((x) => x.id !== tool.id)
  delete statuses.value[tool.id]
  dirty = true
  await flushSave()
  toast.ok(t('toolbox.deleted'), tool.name)
}

async function uploadOne(tool: ToolItem): Promise<ToolUploadResult | null> {
  if (!cardName.value) return null
  const tid = beginTransfer('up')
  statuses.value[tool.id] = { state: 'uploading', tid }
  try {
    const r = await api.toolsUpload(cardName.value, tool.id, uploadDirOverride.value.trim(), tid)
    statuses.value[tool.id] = {
      state: r.success ? 'done' : 'failed',
      message: r.message,
      remotePath: r.remotePath,
      dir: r.dir,
      tid,
    }
    return r
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e)
    statuses.value[tool.id] = { state: 'failed', message, tid }
    return { success: false, message }
  }
}

async function uploadSelected(): Promise<void> {
  if (!cardName.value || uploadingAll.value) return
  const list = [...selected.value]
  if (list.length === 0) {
    toast.info(t('toolbox.noSelection'), t('toolbox.noSelectionBody'))
    return
  }
  uploadingAll.value = true
  await flushSave()
  for (const tool of list) {
    const r = await uploadOne(tool)
    if (!r?.success) {
      toast.err(t('toolbox.uploadFail'), `${tool.name}: ${r?.message ?? t('common.failed')}`)
    }
  }
  uploadingAll.value = false
}

function stateOf(tool: ToolItem): RowStatus {
  return statuses.value[tool.id] ?? { state: 'idle' }
}

/** 这一行的实时进度（没有注册表记录时返回 null，界面退回原来的转圈）。 */
function rowProgress(tool: ToolItem): TransferInfo | null {
  const info = transferById(stateOf(tool).tid)
  return info && info.state === 'active' ? info : null
}

/** 从服务端恢复「已上传」状态（刷新页面 / 重启后仍然显示）。 */
async function refreshUploads(): Promise<void> {
  const name = cardName.value
  if (!name) return
  const seq = ++refreshSeq
  try {
    const r = await api.toolsUploads(name)
    if (seq !== refreshSeq || name !== cardName.value) return
    const next = { ...statuses.value }
    for (const [id, st] of Object.entries(next)) {
      if (st.state === 'done') delete next[id]
    }
    for (const rec of r.uploads ?? []) {
      if (next[rec.id]?.state === 'uploading') continue
      next[rec.id] = { state: 'done', remotePath: rec.remotePath, dir: rec.dir }
    }
    statuses.value = next
  } catch {
    /* 上传记录读取失败：保留当前状态，不影响清单 */
  }
}

/** 远端文件路径 → 所在目录（API 未返回 dir 时兜底）。 */
function dirOfRemote(remotePath?: string): string {
  const p = (remotePath ?? '').replace(/\\/g, '/')
  const i = p.lastIndexOf('/')
  if (i < 0) return ''
  if (i === 0) return '/'
  const head = p.slice(0, i)
  return /^[a-zA-Z]:$/.test(head) ? head + '/' : head
}

/** 最近一次成功上传的远端目录（顶部「终端」按钮用）。 */
const lastUploadDir = computed(() => {
  let dir = ''
  for (const st of Object.values(statuses.value)) {
    if (st.state !== 'done') continue
    const d = (st.dir || dirOfRemote(st.remotePath)).trim()
    if (d) dir = d
  }
  return dir
})

/** 一键在终端打开上传目录，上传完即可直接执行命令。 */
function openUploadDirTerminal(): void {
  const dir = lastUploadDir.value
  if (!cardName.value || !dir) return
  requestTerminalCwd(cardName.value, dir)
  tab.value = 'terminal'
}

/** 跳到命令执行 / 文件管理，并定位到工具上传目录。 */
function openAt(tool: ToolItem, dest: 'terminal' | 'files'): void {
  const st = stateOf(tool)
  const dir = (st.dir || dirOfRemote(st.remotePath)).trim()
  if (!cardName.value || !dir) return
  if (dest === 'terminal') requestTerminalCwd(cardName.value, dir)
  else requestFilesCwd(cardName.value, dir)
  tab.value = dest
}

/** 一键清理本目标上通过工具箱上传的全部文件。 */
async function cleanupUploads(): Promise<void> {
  const name = cardName.value
  if (!name || cleaning.value) return
  if (uploadedCount.value === 0) {
    toast.info(t('toolbox.cleanupNone'))
    return
  }
  if (!(await confirmAction(t('toolbox.confirmCleanup', { n: uploadedCount.value }), { okText: t('common.delete') }))) return
  cleaning.value = true
  try {
    const r = await api.toolsCleanup(name)
    if (r.success) toast.ok(t('toolbox.cleanupOk'), t('toolbox.cleanupOkBody', { n: r.deleted }))
    else toast.err(t('toolbox.cleanupPartial'), t('toolbox.cleanupPartialBody', { ok: r.deleted, fail: r.failed }))
    await refreshUploads()
  } catch (e) {
    toast.err(t('toolbox.cleanupFail'), e instanceof Error ? e.message : String(e))
  } finally {
    cleaning.value = false
  }
}

onBeforeUnmount(() => {
  if (saveTimer) clearTimeout(saveTimer)
  void flushSave()
})
</script>

<template>
  <div class="flex h-full min-h-0 flex-col">
    <!-- 工具栏 -->
    <div class="flex h-10 shrink-0 items-center gap-2 border-b border-line px-3">
      <Package class="size-3.5 text-ink-3" />
      <span class="text-[12px] font-medium">{{ t('toolbox.title') }}</span>
      <span class="flex-1" />
      <Badge tone="muted">{{ t('toolbox.selectedCount', { n: selected.length }) }}</Badge>
      <Btn variant="ghost" size="sm" :loading="loading" @click="load">
        <RefreshCw class="size-3" />{{ t('common.refresh') }}
      </Btn>
      <Btn
        variant="ghost"
        size="sm"
        :loading="cleaning"
        :disabled="!cardName || uploadedCount === 0"
        :title="t('toolbox.cleanupHint')"
        @click="cleanupUploads"
      >
        <Eraser class="size-3" /><span class="hidden xl:inline">{{ t('toolbox.cleanup') }}</span>
      </Btn>
      <Btn variant="outline" size="sm" @click="openAdd"><Plus class="size-3" />{{ t('toolbox.add') }}</Btn>
      <Btn
        variant="primary"
        size="sm"
        :loading="uploadingAll"
        :disabled="!cardName || selected.length === 0"
        @click="uploadSelected"
      >
        <Upload class="size-3" />{{ t('toolbox.uploadSelected', { n: selected.length }) }}
      </Btn>
      <Btn
        variant="outline"
        size="sm"
        :disabled="!cardName || !lastUploadDir"
        :title="t('toolbox.openTerminalDir')"
        @click="openUploadDirTerminal"
      >
        <Terminal class="size-3" />{{ t('toolbox.terminal') }}
      </Btn>
    </div>

    <div class="min-h-0 flex-1 overflow-y-auto p-3">
      <div
        v-if="!cardName"
        class="mb-2 rounded-lg border border-dashed border-line bg-app/50 px-3 py-2 text-[11.5px] text-ink-3"
      >
        {{ t('common.pickCard') }} · {{ t('toolbox.outsideHint') }}
      </div>

      <template v-if="cardName">
        <!-- 保存目录 / 本次覆盖目录 -->
        <div class="mb-2 grid grid-cols-1 gap-2 xl:grid-cols-4">
          <div class="rounded-lg border border-line bg-app p-2">
            <div class="mb-2 flex items-center gap-2">
              <FolderOpen class="size-3.5 text-ink-3" />
              <span class="text-[11.5px] font-medium text-ink-2">{{ t('toolbox.dirTitle') }}</span>
              <Badge tone="muted">{{ t('toolbox.autoPerOS') }}</Badge>
            </div>
            <label class="mb-2 block">
              <span class="mb-1 block text-[10.5px] text-ink-3">Linux</span>
              <input
                v-model="dirLinux"
                class="h-7 w-full rounded-md border border-line bg-surface px-2 font-mono text-[11.5px] outline-none focus:border-accent/50"
                placeholder="/tmp"
                @change="queueSave"
              />
            </label>
            <label class="block">
              <span class="mb-1 block text-[10.5px] text-ink-3">Windows</span>
              <input
                v-model="dirWindows"
                class="h-7 w-full rounded-md border border-line bg-surface px-2 font-mono text-[11.5px] outline-none focus:border-accent/50"
                placeholder="C:/Windows/Temp"
                @change="queueSave"
              />
            </label>
          </div>

          <div class="rounded-lg border border-line bg-app p-2 xl:col-span-3">
            <div class="mb-2 flex flex-wrap items-center gap-2">
              <FileUp class="size-3.5 text-ink-3" />
              <span class="text-[11.5px] font-medium text-ink-2">{{ t('toolbox.uploadTitle') }}</span>
              <span class="flex-1" />
              <Badge :tone="selected.length ? 'accent' : 'muted'">
                {{ t('toolbox.selectedSize', { size: formatBytes(selectedBytes) }) }}
              </Badge>
            </div>
            <label class="block">
              <span class="mb-1 block text-[10.5px] text-ink-3">{{ t('toolbox.overrideDir') }}</span>
              <input
                v-model="uploadDirOverride"
                class="h-7 w-full rounded-md border border-line bg-surface px-2 font-mono text-[11.5px] outline-none placeholder:text-ink-3 focus:border-accent/50"
                :placeholder="t('toolbox.overridePlaceholder')"
              />
            </label>
            <div class="mt-2 flex flex-wrap items-center gap-2">
              <Btn variant="soft" size="sm" @click="setAll(true)"><Check class="size-3" />{{ t('toolbox.selectAll') }}</Btn>
              <Btn variant="ghost" size="sm" @click="setAll(false)"><Eraser class="size-3" />{{ t('toolbox.selectNone') }}</Btn>
              <span class="text-[10.5px] text-ink-3">{{ t('toolbox.allSelected', { n: visibleTools.length }) }}</span>
            </div>
          </div>
        </div>
      </template>

        <!-- 分组管理：自定义常用分组，点击 chip 过滤清单 -->
        <div class="mb-2 rounded-lg border border-line bg-app p-2">
          <div class="flex flex-wrap items-center gap-2">
            <FolderOpen class="size-3.5 text-ink-3" />
            <span class="text-[11.5px] font-medium text-ink-2">{{ t('toolbox.groups') }}</span>
            <span class="flex-1" />
            <Btn variant="outline" size="sm" @click="openGroupDialog">
              <Plus class="size-3" />{{ t('toolbox.groupAdd') }}
            </Btn>
          </div>
          <div class="mt-2 flex flex-wrap items-center gap-1">
            <button
              class="rounded-full border px-2 py-0.5 text-[10.5px] transition-colors"
              :class="
                activeGroup === ''
                  ? 'border-accent/60 bg-accent/15 text-ink'
                  : 'border-line bg-surface text-ink-3 hover:text-ink-2'
              "
              @click="activeGroup = ''"
            >
              {{ t('toolbox.groupAll') }}
            </button>
            <span
              v-for="g in groupOptions"
              :key="g"
              class="group inline-flex items-center rounded-full border transition-colors"
              :class="
                activeGroup === g
                  ? 'border-accent/60 bg-accent/15 text-ink'
                  : 'border-line bg-surface text-ink-3 hover:text-ink-2'
              "
            >
              <button class="py-0.5 pr-1 pl-2 text-[10.5px]" @click="toggleGroupFilter(g)">{{ g }}</button>
              <button
                class="mr-1 grid size-3.5 place-items-center rounded-full text-ink-3 opacity-0 hover:bg-danger/15 hover:text-danger group-hover:opacity-100"
                :title="t('toolbox.groupRemove', { name: g })"
                @click="removeGroup(g)"
              >
                <X class="size-2.5" />
              </button>
            </span>
            <span v-if="groupOptions.length === 0" class="text-[10.5px] text-ink-3">
              {{ t('toolbox.noGroups') }}
            </span>
          </div>
        </div>

        <!-- 新增/编辑表单 -->
        <div v-if="formOpen" class="mb-3 rounded-lg border border-accent/35 bg-accent-soft/20 p-3">
          <div class="mb-2 flex items-center gap-2">
            <Package class="size-3.5 text-accent" />
            <span class="text-[12px] font-medium">{{ editingId ? t('toolbox.editTitle') : t('toolbox.addTitle') }}</span>
            <span class="flex-1" />
            <button class="rounded p-1 text-ink-3 hover:bg-hover hover:text-ink" @click="resetForm">
              <X class="size-3.5" />
            </button>
          </div>
          <div class="grid grid-cols-1 gap-3 xl:grid-cols-2">
            <label class="block">
              <span class="mb-1 block text-[11px] text-ink-2">{{ t('toolbox.name') }}</span>
              <input
                v-model="formName"
                :placeholder="t('toolbox.namePlaceholder')"
                class="h-8 w-full rounded-md border border-line bg-surface px-2.5 text-[12.5px] outline-none placeholder:text-ink-3 focus:border-accent/50"
              />
            </label>
            <label class="block">
              <span class="mb-1 block text-[11px] text-ink-2">{{ t('toolbox.group') }}</span>
              <input
                v-model="formGroup"
                :placeholder="t('toolbox.groupFormPlaceholder')"
                class="h-8 w-full rounded-md border border-line bg-surface px-2.5 text-[12.5px] outline-none placeholder:text-ink-3 focus:border-accent/50"
              />
            </label>
            <label class="block">
              <span class="mb-1 block text-[11px] text-ink-2">{{ t('toolbox.os') }}</span>
              <AppSelect
                v-model="formOS"
                :options="[{ value: '', label: t('toolbox.osAll') }, { value: 'linux', label: 'Linux' }, { value: 'windows', label: 'Windows' }]"
                class="h-8 w-full rounded-md border border-line bg-surface px-2 text-[12.5px] outline-none focus:border-accent/50"
              />
            </label>
            <label class="block">
              <span class="mb-1 block text-[11px] text-ink-2">{{ t('toolbox.remoteName') }}</span>
              <input
                v-model="formRemote"
                :placeholder="t('toolbox.remoteNamePlaceholder')"
                class="h-8 w-full rounded-md border border-line bg-surface px-2.5 font-mono text-[12px] outline-none placeholder:text-ink-3 focus:border-accent/50"
              />
            </label>
            <label class="block xl:col-span-2">
              <span class="mb-1 block text-[11px] text-ink-2">{{ t('toolbox.localPath') }}</span>
              <div class="flex items-center gap-2">
                <input
                  v-model="formPath"
                  :placeholder="t('toolbox.localPathPlaceholder')"
                  class="h-8 min-w-0 flex-1 rounded-md border border-line bg-surface px-2.5 font-mono text-[11.5px] outline-none placeholder:text-ink-3 focus:border-accent/50"
                />
                <Btn variant="outline" size="sm" :loading="importing" @click="pickFile">
                  <FileUp class="size-3" />{{ t('toolbox.pickFile') }}
                </Btn>
              </div>
              <MiniBar v-if="importProgress" :info="importProgress" bar-class="min-w-16 flex-1" class="mt-1" />
            </label>
          </div>
          <div class="mt-2 flex flex-wrap items-center gap-2">
            <label class="flex items-center gap-2 text-[11.5px] text-ink-2">
              <input v-model="formSelected" type="checkbox" class="size-3.5 accent-[var(--accent)]" />
              {{ t('toolbox.defaultSelected') }}
            </label>
            <span class="flex-1" />
            <Btn variant="ghost" size="sm" @click="resetForm">{{ t('common.cancel') }}</Btn>
            <Btn variant="primary" size="sm" :loading="importing" @click="saveForm">
              <Save class="size-3" />{{ t('common.save') }}
            </Btn>
          </div>
          <p v-if="formErr" class="mt-2 text-[11.5px] text-danger">{{ formErr }}</p>
        </div>

        <!-- 清单 -->
        <div v-if="loadErr" class="mb-3 flex items-center gap-2 rounded-lg border border-danger/35 bg-danger/8 px-3 py-2 text-[12px] text-danger">
          <AlertTriangle class="size-4" />
          <span class="flex-1">{{ t('toolbox.loadFail', { msg: loadErr }) }}</span>
          <Btn variant="outline" size="sm" @click="load">{{ t('common.retry') }}</Btn>
        </div>

        <div v-if="tools.length === 0 && !formOpen" class="rounded-lg border border-dashed border-line bg-app/50 p-8 text-center">
          <Package class="mx-auto mb-2 size-7 text-ink-3" />
          <p class="text-[12.5px] font-medium text-ink-2">{{ t('toolbox.empty') }}</p>
          <Btn class="mt-3" variant="primary" size="sm" @click="openAdd"><Plus class="size-3" />{{ t('toolbox.addFirst') }}</Btn>
        </div>

        <div v-else class="overflow-hidden rounded-lg border border-line bg-app">
          <div class="overflow-x-auto">
            <table class="w-full min-w-[760px] border-collapse text-[11.5px]">
              <thead class="bg-surface">
                <tr class="text-left text-[11px] text-ink-3">
                  <th class="w-9 border-b border-line px-2 py-1">
                    <input
                      type="checkbox"
                      class="size-3.5 accent-[var(--accent)]"
                      :checked="allSelected"
                      :title="t('toolbox.selectAll')"
                      @change="setAll(!allSelected)"
                    />
                  </th>
                  <th class="border-b border-line px-2 py-1 font-medium">{{ t('toolbox.name') }}</th>
                  <th class="border-b border-line px-2 py-1 font-medium">{{ t('toolbox.localPath') }}</th>
                  <th class="border-b border-line px-2 py-1 font-medium">{{ t('toolbox.remoteName') }}</th>
                  <th class="border-b border-line px-2 py-1 font-medium">{{ t('common.status') }}</th>
                  <th class="border-b border-line px-2 py-1 text-right font-medium">{{ t('common.action') }}</th>
                </tr>
              </thead>
              <tbody>
                <template v-for="g in groupView" :key="g.key">
                  <tr class="bg-surface/80">
                    <td colspan="6" class="border-b border-line px-2 py-0.5 text-[10.5px] font-medium tracking-[0.04em] text-ink-3">
                      {{ g.name }} · {{ g.tools.length }}
                    </td>
                  </tr>
                  <tr v-for="tool in g.tools" :key="tool.id || tool.path" class="odd:bg-app/40">
                  <td class="border-b border-line/60 px-2 py-1">
                    <input
                      v-model="tool.selected"
                      type="checkbox"
                      class="size-3.5 accent-[var(--accent)]"
                      @change="queueSave"
                    />
                  </td>
                  <td class="max-w-[180px] border-b border-line/60 px-2 py-1">
                    <div class="flex items-center gap-1">
                      <span class="truncate font-medium" :title="tool.name">{{ tool.name || '—' }}</span>
                      <span v-if="tool.os" class="shrink-0 rounded border border-line bg-surface px-1 text-[9px] leading-[14px] text-ink-3">{{ tool.os }}</span>
                    </div>
                    <div v-if="tool.sizeText" class="text-[10px] text-ink-3">{{ tool.sizeText }}</div>
                  </td>
                  <td class="max-w-[320px] border-b border-line/60 px-2 py-1">
                    <div class="truncate font-mono text-[10.5px] text-ink-2" :title="tool.path">{{ tool.path || '—' }}</div>
                    <div v-if="tool.error" class="mt-0.5 flex items-center gap-1 text-[10px] text-danger">
                      <AlertTriangle class="size-2.5" />{{ tool.error }}
                    </div>
                  </td>
                  <td class="max-w-[160px] border-b border-line/60 px-2 py-1 font-mono text-[10.5px] text-ink-3">
                    <span class="truncate" :title="tool.remoteName">{{ tool.remoteName || t('toolbox.autoName') }}</span>
                  </td>
                  <td class="max-w-[220px] border-b border-line/60 px-2 py-1">
                    <div class="flex items-center gap-1.5">
                      <LoaderCircle v-if="stateOf(tool).state === 'uploading'" class="size-3 anim-spin text-accent" />
                      <Check v-else-if="stateOf(tool).state === 'done'" class="size-3 text-ok" />
                      <AlertTriangle v-else-if="stateOf(tool).state === 'failed'" class="size-3 text-danger" />
                      <span
                        class="text-[10.5px]"
                        :class="{
                          'text-ink-3': stateOf(tool).state === 'idle',
                          'text-ok': stateOf(tool).state === 'done',
                          'text-danger': stateOf(tool).state === 'failed',
                        }"
                      >
                        {{
                          stateOf(tool).state === 'uploading'
                            ? t('toolbox.status.uploading')
                            : stateOf(tool).state === 'done'
                              ? t('toolbox.status.done')
                              : stateOf(tool).state === 'failed'
                                ? t('toolbox.status.failed')
                                : t('toolbox.status.idle')
                        }}
                      </span>
                    </div>
                    <MiniBar v-if="rowProgress(tool)" :info="rowProgress(tool)!" bar-class="min-w-10 flex-1" class="mt-1" />
                    <div
                      v-if="stateOf(tool).remotePath"
                      class="truncate font-mono text-[9.5px] text-ink-3"
                      :title="stateOf(tool).remotePath"
                    >
                      {{ stateOf(tool).remotePath }}
                    </div>
                    <div
                      v-else-if="stateOf(tool).message"
                      class="truncate text-[9.5px] text-ink-3"
                      :title="stateOf(tool).message"
                    >
                      {{ stateOf(tool).message }}
                    </div>
                  </td>
                  <td class="border-b border-line/60 px-2 py-1 text-right whitespace-nowrap">
                    <Btn
                      variant="ghost"
                      size="sm"
                      :loading="stateOf(tool).state === 'uploading'"
                      :disabled="uploadingAll || !tool.id || !cardName"
                      @click="uploadOne(tool)"
                    >
                      <Upload class="size-3" />{{ t('toolbox.uploadOne') }}
                    </Btn>
                    <Btn
                      v-if="cardName && stateOf(tool).state === 'done' && stateOf(tool).remotePath"
                      variant="ghost"
                      size="sm"
                      :title="t('toolbox.openTerminal')"
                      @click="openAt(tool, 'terminal')"
                    >
                      <Terminal class="size-3" />
                    </Btn>
                    <Btn
                      v-if="cardName && stateOf(tool).state === 'done' && stateOf(tool).remotePath"
                      variant="ghost"
                      size="sm"
                      :title="t('toolbox.openFiles')"
                      @click="openAt(tool, 'files')"
                    >
                      <FolderOpen class="size-3" />
                    </Btn>
                    <Btn variant="ghost" size="sm" :disabled="uploadingAll" @click="openEdit(tool)">
                      <Pencil class="size-3" />
                    </Btn>
                    <Btn variant="ghost" size="sm" :disabled="uploadingAll" @click="remove(tool)">
                      <Trash2 class="size-3" />
                    </Btn>
                  </td>
                </tr>
                </template>
                <tr v-if="groupView.length === 0">
                  <td colspan="6" class="px-3 py-6 text-center text-[11.5px] text-ink-3">{{ t('toolbox.noGroupTools') }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
    </div>
  </div>

  <!-- 新建分组：弹框输入，避免在分组栏里塞输入框 -->
  <Teleport to="body">
    <div
      v-if="groupDialogOpen"
      class="fixed inset-0 z-[130] grid place-items-center bg-black/35 p-4"
      @click.self="groupDialogOpen = false"
    >
      <div class="w-[360px] rounded-xl border border-line bg-elevated p-4 shadow-pop">
        <div class="flex items-center gap-2">
          <span class="min-w-0 flex-1 text-[13px] font-medium text-ink">{{ t('toolbox.groupAdd') }}</span>
          <IconBtn size="sm" :title="t('common.close')" @click="groupDialogOpen = false"><X class="size-4" /></IconBtn>
        </div>
        <input
          ref="groupInput"
          v-model="newGroup"
          class="mt-2 h-8 w-full rounded-md border border-line bg-surface px-2.5 text-[12px] outline-none placeholder:text-ink-3 focus:border-accent/50"
          :placeholder="t('toolbox.groupPlaceholder')"
          @keydown.enter.prevent="createGroup"
          @keydown.esc="groupDialogOpen = false"
        />
        <div class="mt-3 flex justify-end gap-2">
          <Btn variant="ghost" size="sm" @click="groupDialogOpen = false">{{ t('common.cancel') }}</Btn>
          <Btn variant="primary" size="sm" :disabled="!newGroup.trim()" @click="createGroup">{{ t('common.save') }}</Btn>
        </div>
      </div>
    </div>
  </Teleport>
</template>
