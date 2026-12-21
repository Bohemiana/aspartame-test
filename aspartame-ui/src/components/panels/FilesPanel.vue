<script setup lang="ts">
import {
  Archive,
  ArrowUp,
  ArrowUpDown,
  ChevronRight,
  ClipboardPaste,
  Copy,
  Download,
  Eye,
  FileCode2,
  FilePlus,
  FolderCheck,
  FolderPlus,
  HardDrive,
  Home,
  Info,
  LoaderCircle,
  PanelLeft,
  Pencil,
  RefreshCw,
  Scissors,
  Search,
  SearchCheck,
  Star,
  Trash2,
  Upload,
} from '@lucide/vue'
import { useVirtualizer } from '@tanstack/vue-virtual'
import { computed, nextTick, onBeforeUnmount, onMounted, provide, reactive, ref, watch } from 'vue'

import { pickLocalFiles } from '../../composables/useLocalFilePicker'
import { useFileClipboard } from '../../composables/useFileClipboard'
import { useFileFavorites } from '../../composables/useFileFavorites'
import { useToast } from '../../composables/useToast'
import { api } from '../../lib/api'
import { fakeFiles } from '../../lib/fake'
import { extOf } from '../../lib/fileIcons'
import { isBinaryExt, looksBinary, TEXT_EXTS } from '../../lib/fileKinds'
import { STAT_LABEL_KEYS, statDisplay } from '../../lib/fileStat'
import { formatBytes, formatNumber } from '../../lib/format'
import { saveRemoteLocally } from '../../lib/saveLocal'
import { t } from '../../lib/i18n'
import { baseName, joinRemote, normalizeRemotePath, parentPath, pathCrumbs } from '../../lib/remotePath'
import { beginTransfer, transferById } from '../../lib/transfers'
import type { DiskInfoItem, FileEntry, TreeDirNode } from '../../lib/types'
import { cards, fileCwd, filesNavReq, requestFilesCwd, requestTerminalCwd, selected, selectedCard } from '../../store'
import Btn from '../ui/Btn.vue'
import IconBtn from '../ui/IconBtn.vue'
import Tip from '../ui/Tip.vue'
import FileEditorDrawer from './FileEditorDrawer.vue'
import FileTreeNode from './FileTreeNode.vue'
import MiniBar from '../ui/MiniBar.vue'
import FileBlankMenu from './files/FileBlankMenu.vue'
import FileModalLayer from './files/FileModalLayer.vue'
import type { FileModal } from './files/modal'
import FileRows from './files/FileRows.vue'

/**
 * 文件管理（Stage 4，真实接口）：
 *  - 惰性目录树 + 虚拟滚动列表 + 面包屑 / 可编辑路径 + 收藏（localStorage asp.favs.<卡片名>）；
 *  - 真实 CRUD：新建文件夹/文件、上传（拖拽 + 选择）、下载、重命名、压缩 ZIP、属性（MD5/SHA1）、chmod、删除；
 *  - CodeMirror 编辑器 + HEX 抽屉；内容搜索（grep/findstr）与磁盘容量弹窗；
 *  - 离线（无卡片）时回落本地假数据演示，写操作给出明确提示。
 */

type SortKey = 'name' | 'size' | 'mtime'

const toast = useToast()

// ---- 卡片 / 路径 / 列表 ----
const cardName = computed(() => selectedCard.value?.name ?? '')
const demo = computed(() => !cardName.value)

const path = ref('/')
/** Webshell 目录（FM4）：卡片 workspace 探测结果；可把当前目录手动指定为本卡 Webshell 目录。 */
const wsPath = ref(normalizeRemotePath(selectedCard.value?.webshellDir || ''))
const settingWs = ref(false)

/** 当前路径是否在 Webshell 目录之外（越界时后端会使用 Shell 文件模式）。 */
function outsideWebshell(p: string): boolean {
  const root = normalizeRemotePath(wsPath.value || selectedCard.value?.webshellDir || '')
  if (!root || root === '/' || root === '.') return false
  const q = normalizeRemotePath(p)
  const r = root.replace(/\/+$/, '')
  return q !== r && !q.startsWith(r + '/')
}

const shellWriteHint = computed(() => (outsideWebshell(path.value) ? t('files.shellPromptHint') : ''))

/** Windows 目标：目录树不显示伪造的 "/" 根，直接把 C:/、D:/ 等盘符铺在顶层。 */
const isWindowsTarget = computed(() => {
  const os = selectedCard.value?.os || selected.value?.os || ''
  if (/win/i.test(os)) return true
  if (/linux|unix|darwin/i.test(os)) return false
  const type = (selectedCard.value?.type || selected.value?.type || '').toUpperCase()
  if (type === 'ASP' || type === 'ASPX' || type === 'ASHX' || type === 'ASMX') return true
  const savedDir = selectedCard.value?.webshellDir || ''
  return (
    /^[a-zA-Z]:/.test(path.value) ||
    /^[a-zA-Z]:/.test(wsPath.value) ||
    /^[a-zA-Z]:/.test(savedDir)
  )
})
const entries = ref<FileEntry[]>([])
const loading = ref(false)
const loadErr = ref('')

const filter = ref('')
const sortKey = ref<SortKey>('name')
const sortAsc = ref(true)
const picked = ref<Set<string>>(new Set())
const scrollRef = ref<HTMLElement | null>(null)

// ---- 目录树 / 收藏 ----
const treeOpen = ref(true)
const rootNode = computed<TreeDirNode>(() => ({
  // 始终从 "/" 起树：Windows 是盘符列表（虚拟根，name 为空不渲染根行），
  // Linux 是 "/"。当前目录（webshell 目录）由 FileTreeNode 的 FM10
  // 自动展开逻辑逐层展开并高亮，不再从壳目录直接起树——那样第一层
  // 子目录会直接铺在“文件系统”标题下，看起来像文件系统根，层级不对。
  // PHP open_basedir 导致 "/" 不可读时，后端 /api/tree 会回退到卡片
  // 缓存的 webshellDir 并返回 resolvedPath。
  name: isWindowsTarget.value ? '' : '/',
  path: '/',
  hasChildren: true,
  children: [],
}))
const { favs, loadFavs, toggleFav } = useFileFavorites(() => cardName.value)

provide('fileTreeCard', () => cardName.value)
provide('fileTreeNav', (p: string) => void load(p))
provide('fileTreeActive', () => path.value)
// FM9/FM10：树的刷新 / 展开全部 / 折叠全部（计数器广播，节点各自响应）
provide('fileTreeRefresh', (p: string) => void load(p))
const treeExpandAll = ref(0)
const treeCollapseAll = ref(0)
provide('fileTreeExpandAll', treeExpandAll)
provide('fileTreeCollapseAll', treeCollapseAll)
// FM10：写操作（新建/重命名/删除/上传/压缩）后整体重拉目录树（对齐 Java 刷新重建树）
const treeVersion = ref(0)
function reloadTree(): void {
  treeVersion.value += 1
}

// ---- 编辑器抽屉（多 Tab；经 ref.open(path, mode) 打开文件）----
const editorOpen = ref(false)
const editorRef = ref<{ open: (path: string, mode: 'text' | 'hex') => void } | null>(null)

// ---- 弹窗状态机 ----
const modal = ref<FileModal>(null)
const modalBusy = ref(false)
const modalError = ref('')

const promptValue = ref('')

const statPath = ref('')
const statFields = ref<Record<string, string>>({})
const statRaw = ref('')
const statLoading = ref(false)
const statHashing = ref(false)
const statHashWanted = ref(false)
const chmodMode = ref('')
const chmodBusy = ref(false)

// 小文件自动算哈希；大文件先展示基础属性，哈希改为用户点击后按需计算，
// 避免打开属性弹窗就把整个大文件读一遍、占用目标站磁盘/JVM。
const STAT_HASH_AUTO_MAX = 8 << 20
let statSeq = 0

const searchKeyword = ref('')
const searchBusy = ref(false)
const searchHits = ref<string[]>([])
const searchDone = ref(false)

const disks = ref<DiskInfoItem[]>([])
const diskRaw = ref('')
const diskLoading = ref(false)

// ---- 上传 ----
// 进度数字来自服务端注册表（本机→目标那一程浏览器看不见），本地只留"在传哪个"。
const uploading = ref(false)
const uploadAbort = ref<AbortController | null>(null)
const uploadIds = ref<string[]>([])
const uploadIndex = ref(0)
const currentUploadId = computed(() => uploadIds.value[uploadIndex.value] ?? '')
const currentUploadInfo = computed(() => transferById(currentUploadId.value))
const uploadQueue = computed(() => {
  const info = currentUploadInfo.value
  if (!info || !uploading.value) return null
  return { info, total: uploadIds.value.length, index: uploadIndex.value + 1, name: info.name }
})
const dragOver = ref(false)

const msg = (e: unknown): string => (e instanceof Error ? e.message : String(e))

// ---- 路径工具 ----
const fullPath = (name: string): string => joinRemote(path.value, name)

const upPath = computed(() => parentPath(path.value))

const crumbs = computed(() => pathCrumbs(path.value))

const pathEditing = ref(false)
const pathDraft = ref('')
const pathInput = ref<HTMLInputElement | null>(null)

watch(pathEditing, async (v) => {
  if (!v) return
  pathDraft.value = path.value
  await nextTick()
  pathInput.value?.focus()
  pathInput.value?.select()
})

function applyPath(): void {
  const p = pathDraft.value.trim()
  pathEditing.value = false
  if (p && p !== path.value) void load(p)
}

// ---- 收藏 ----
// 见 useFileFavorites：localStorage `asp.favs.<卡片名>`

// ---- 加载列表 / 初始化 ----
async function load(p: string, preserveScroll = false): Promise<void> {
  p = normalizeRemotePath(p)
  const previousScrollTop = scrollRef.value?.scrollTop ?? 0
  path.value = p
  picked.value = new Set()
  loading.value = true
  loadErr.value = ''
  try {
    if (demo.value) {
      const res = await api.files(p)
      entries.value = Array.isArray(res.entries) ? res.entries : fakeFiles(p).entries
    } else {
      const res = (await api.listFiles(cardName.value, p)) as { entries?: FileEntry[]; message?: string }
      if (!Array.isArray(res.entries)) throw new Error(res.message || t('files.err.dirRead'))
      entries.value = res.entries
    }
    fileCwd.value = p // 记住文件面板自己的位置（不参与终端同步）
    await nextTick()
    const scroller = scrollRef.value
    if (!scroller) return
    if (!preserveScroll) {
      scroller.scrollTo({ top: 0 })
      return
    }
    const maxScrollTop = Math.max(0, scroller.scrollHeight - scroller.clientHeight)
    const scrollTop = Math.max(0, Math.min(previousScrollTop, maxScrollTop))
    scroller.scrollTo({ top: scrollTop })
  } catch (e) {
    entries.value = []
    loadErr.value = msg(e)
  } finally {
    loading.value = false
  }
}

async function init(): Promise<void> {
  editorOpen.value = false
  pathEditing.value = false
  resetClipboard()
  favs.value = loadFavs()
  // 先用上次探测并落库的 webshell 目录，避免工作目录请求超时/失败时
  // 目录树从 "/" 开始、无法自动定位到目标目录。
  // 显式导航请求（传输面板“定位到文件”等）优先于文件面板自己的历史位置。
  const nav = normalizeRemotePath(fileCwd.value || '')
  const savedDir = normalizeRemotePath(selectedCard.value?.webshellDir || '')
  let start = nav || savedDir || '/'
  const req = filesNavReq.value
  if (req && req.card === cardName.value) {
    start = normalizeRemotePath(req.cwd)
    filesNavReq.value = null
  }
  wsPath.value = savedDir
  // 目录已落库时直接用它，省掉一次完整 ECDH 往返；只有从未探测过才现场探测。
  if (!demo.value && (!savedDir || savedDir === '/')) {
    try {
      const ws = await api.workspace(cardName.value)
      if (ws.success && ws.workspace) {
        const wsDir = normalizeRemotePath(ws.workspace)
        wsPath.value = wsDir
        // 同步回 store 卡片：树根节点路径与后续面板都据此定位，不再停留在 "/"。
        const target = cards.value.find((c) => c.name === cardName.value)
        if (target && !target.webshellDirManual) target.webshellDir = wsDir
        if (!nav) start = wsDir
      }
    } catch {
      /* 探测失败：保留已落库的 webshell 目录；没有则回落 "/" */
    }
  }
  await load(start)
}

/** 复制 Webshell 目录（FM4，对齐 Java「复制」按钮 + 提示）。 */
function copyWsPath(): void {
  const p = wsPath.value
  if (!p) return
  void navigator.clipboard.writeText(p).then(() => toast.ok(t('files.toast.pathCopied'), p))
}

/** 回到 Webshell 目录（FM4，对齐 Java homeBtn）。 */
function backToWs(): void {
  if (wsPath.value) void load(wsPath.value)
}

/** 把当前浏览目录持久化为“本卡”的 Webshell 目录；不修改其他卡片，也不重新探测覆盖。 */
async function setCurrentAsWs(): Promise<void> {
  const sourceCard = selectedCard.value
  const sourceName = sourceCard?.name ?? ''
  if (!sourceCard || !sourceName || settingWs.value || demo.value) return

  // `path` 已是可读取目录；不要再套 normalizeRemotePath，否则名为 x.asp / x.php 的目录会被误当壳文件剥离。
  const p = path.value.trim()
  if (!p) {
    toast.err(t('files.err.wsSetFailed'), t('files.err.dirRead'))
    return
  }

  settingWs.value = true
  try {
    // 整体更新 API 需要先带齐原卡片；只覆盖 webshellDir + 手动标记，其余字段原样保留。
    const result = await api.updateShell(
      { ...sourceCard, webshellDir: p, webshellDirManual: true },
      sourceName,
    )
    if (!result.success) throw new Error(result.message || t('files.err.wsSetFailed'))

    const target = cards.value.find((c) => c.name === sourceName)
    if (target) {
      target.webshellDir = p
      target.webshellDirManual = true
    }

    // 用户可能在请求返回前切换卡片；只更新仍属于原卡的当前视图，磁盘上的原卡仍已更新。
    if (cardName.value === sourceName) {
      wsPath.value = p
      path.value = p
      fileCwd.value = p
      reloadTree()
    }
    // 已打开的命令会话：cd 到用户明确指定的目录；未打开的会话后续会从本卡 webshellDir 初始化。
    requestTerminalCwd(sourceName, p)
    // 文件上传 / 文件管理入口：让已打开的面板回到本卡明确指定的目录。
    requestFilesCwd(sourceName, p)
    toast.ok(t('files.toast.wsSet'), p)
  } catch (e) {
    toast.err(t('files.err.wsSetFailed'), msg(e))
  } finally {
    settingWs.value = false
  }
}

onMounted(() => {
  void init()
  window.addEventListener('click', closeBlankCtx)
})

onBeforeUnmount(() => {
  window.removeEventListener('click', closeBlankCtx)
})

watch(cardName, () => {
  // fileCwd 是全局的：换卡后不能把上一张卡的 "/" 或旧目录带给新卡，
  // 否则会覆盖新卡已落库的 webshellDir，触发 / 的 open_basedir 报错。
  fileCwd.value = ''
  wsPath.value = normalizeRemotePath(selectedCard.value?.webshellDir || '')
  void init()
})

// 工作目录探测/显式设置写回卡片后自动跟随：树根路径与文件列表一起定位过去。
// init() 自己已经处理过的情况（wsPath 同值）跳过，避免重复发一次列表请求；
// 用户已手动浏览到别处时只让树重建，不抢走当前浏览位置。
watch(
  () => selectedCard.value?.webshellDir,
  (dir) => {
    if (!dir) return
    const p = normalizeRemotePath(dir)
    if (p === wsPath.value) return
    wsPath.value = p
    if (!path.value || path.value === '/' || path.value === '.') void load(p)
    else reloadTree()
  },
)

// 显式导航请求（“定位到文件”等）；文件面板不再跟随终端 cd。
watch(filesNavReq, (r) => {
  if (!r || r.card !== cardName.value) return
  if (r.cwd === path.value) return
  void load(r.cwd)
})

// ---- 视图：过滤 / 排序 / 虚拟滚动 ----
const view = computed(() => {
  const q = filter.value.trim().toLowerCase()
  const list = q ? entries.value.filter((e) => e.name.toLowerCase().includes(q)) : [...entries.value]
  const dir = sortAsc.value ? 1 : -1
  list.sort((a, b) => {
    if (a.dir !== b.dir) return a.dir ? -1 : 1
    if (sortKey.value === 'name') return a.name.localeCompare(b.name) * dir
    if (sortKey.value === 'size') return (a.size - b.size) * dir
    return a.mtime.localeCompare(b.mtime) * dir
  })
  return list
})

const stats = computed(() => {
  const dirs = view.value.filter((e) => e.dir).length
  const size = view.value.reduce((s, e) => s + (e.dir ? 0 : e.size), 0)
  return { dirs, files: view.value.length - dirs, size }
})

const pickedEntries = computed(() => view.value.filter((e) => picked.value.has(e.name)))
const single = computed(() => (pickedEntries.value.length === 1 ? pickedEntries.value[0]! : null))
const multi = computed(() => pickedEntries.value.length > 1)

// ---- 内部剪贴板（FM1；对等 Java FileClipboard：跨目录保留、重启丢失；切卡片清空防误跨目标粘贴）----
const { clipboard, setClipboard, pasteInto, resetClipboard } = useFileClipboard({
  pickedEntries: () => pickedEntries.value,
  fullPath,
  cardName: () => cardName.value,
  demo: () => demo.value,
  path: () => path.value,
  load,
})

/** 粘贴（移动/复制）前：源或目标在 Webshell 目录之外时二次确认。 */
function pasteHere(): void {
  if (!clipboard.value) return
  if (demo.value) {
    void pasteInto(path.value)
    return
  }
  const outside = outsideWebshell(path.value) || clipboard.value.paths.some((p) => outsideWebshell(p))
  if (!outside) {
    void pasteInto(path.value)
    return
  }
  askConfirm(t('files.shellConfirmTitle'), t('files.shellConfirmBody'), () => pasteInto(path.value), true)
}

const virtualizer = useVirtualizer(
  computed(() => ({
    count: view.value.length,
    getScrollElement: () => scrollRef.value,
    estimateSize: () => 30,
    overscan: 14,
  })),
)

const rows = computed(() => virtualizer.value.getVirtualItems())
const totalSize = computed(() => virtualizer.value.getTotalSize())

watch([sortKey, sortAsc], () => virtualizer.value.scrollToOffset(0))

function toggleSort(key: SortKey): void {
  if (sortKey.value === key) sortAsc.value = !sortAsc.value
  else {
    sortKey.value = key
    sortAsc.value = true
  }
}

// ---- 选择 / 打开 ----
function onClick(e: MouseEvent, entry: FileEntry): void {
  const next = new Set(picked.value)
  if (e.metaKey || e.ctrlKey) {
    if (next.has(entry.name)) next.delete(entry.name)
    else next.add(entry.name)
  } else if (e.shiftKey && picked.value.size > 0) {
    const names = view.value.map((x) => x.name)
    const last = [...picked.value].pop() ?? entry.name
    const a = names.indexOf(last)
    const b = names.indexOf(entry.name)
    names.slice(Math.min(a, b), Math.max(a, b) + 1).forEach((n) => next.add(n))
  } else {
    next.clear()
    next.add(entry.name)
  }
  picked.value = next
}

function selectIfNeeded(entry: FileEntry): void {
  if (!picked.value.has(entry.name)) picked.value = new Set([entry.name])
}

function openEntry(entry: FileEntry): void {
  if (entry.dir) {
    void load(fullPath(entry.name))
    return
  }
  if (demo.value) {
    toast.info(t('files.toast.demoTitle'), t('files.toast.demoBody'))
    return
  }
  if (!checkFileSizeForOpen(entry)) return
  // FM16：二进制文件自动转 HEX（对齐 Java MainController：NUL/不可打印 >30% → HEX）
  if (isBinaryName(entry.name)) {
    openHex(entry)
    return
  }
  void openTextOrHex(entry)
}

function isBinaryName(name: string): boolean {
  return isBinaryExt(extOf({ name }))
}

/** FM16：文本扩展名之外，嗅探首块字节；不可打印（含 NUL）>30% → HEX。 */
async function openTextOrHex(entry: FileEntry): Promise<void> {
  const ext = extOf(entry)
  if (TEXT_EXTS.includes(ext) || ext === '') {
    editorRef.value?.open(fullPath(entry.name), 'text')
    return
  }
  try {
    const res = await api.fileBytes(cardName.value, fullPath(entry.name), 4096)
    if (!res.success) throw new Error(res.message || '')
    const bin = atob(res.bytes || '')
    if (!bin.length) {
      editorRef.value?.open(fullPath(entry.name), 'text')
      return
    }
    if (looksBinary(bin)) openHex(entry)
    else editorRef.value?.open(fullPath(entry.name), 'text')
  } catch {
    editorRef.value?.open(fullPath(entry.name), 'text')
  }
}

// ---- 大文件打开策略（FM7，对齐 Java checkFileSizeForEdit）----
const SIZE_1MB = 1024 * 1024
const SIZE_10MB = 10 * 1024 * 1024

/** 打开/编辑前按大小分流：>10MB 拒绝并引导 HEX/下载；>1MB 二次确认；否则放行。
 *  返回 false 表示已弹窗（继续动作由弹窗回调触发）。 */
function checkFileSizeForOpen(entry: FileEntry): boolean {
  const size = entry.size ?? 0
  if (size > SIZE_10MB) {
    askConfirm(
      t('files.bigFile.tooBigTitle'),
      t('files.bigFile.tooBigBody', { name: entry.name, size: formatBytes(size) }),
      async () => {
        openHex(entry)
      },
      false,
      t('files.hexCtx'),
    )
    return false
  }
  if (size > SIZE_1MB) {
    askConfirm(
      t('files.bigFile.largeTitle'),
      t('files.bigFile.largeBody', { name: entry.name, size: formatBytes(size) }),
      async () => {
        editorRef.value?.open(fullPath(entry.name), 'text')
      },
      false,
      t('files.bigFile.continue'),
    )
    return false
  }
  return true
}

function openHex(entry: FileEntry): void {
  if (demo.value) {
    toast.info(t('files.toast.demoTitle'), t('files.toast.demoBody'))
    return
  }
  editorRef.value?.open(fullPath(entry.name), 'hex')
}

function onSaved(): void {
  void load(path.value)
}

function copyPath(name: string | undefined): void {
  if (!name) return
  const full = fullPath(name)
  void navigator.clipboard.writeText(full).then(() => toast.ok(t('files.toast.pathCopied'), full))
}

const statRows = computed<{ key: string; label: string; value: string }[]>(() =>
  Object.entries(statFields.value).map(([k, v]) => ({
    key: k,
    label: STAT_LABEL_KEYS[k] ? t(STAT_LABEL_KEYS[k]!) : k,
    value: statDisplay(k, v),
  })),
)

/** FM14：整段复制属性（中文标签 + 值）。 */
function copyStatAll(): void {
  const text = statRows.value.map((r) => `${r.label}：${r.value}`).join('\n')
  void navigator.clipboard.writeText(text).then(() => toast.ok(t('files.toast.pathCopied')))
}

// ---- 弹窗辅助 ----
function closeModal(): void {
  statSeq++
  statHashing.value = false
  statHashWanted.value = false
  modal.value = null
  modalBusy.value = false
  modalError.value = ''
}

function askPrompt(title: string, value: string, confirmText: string, action: (v: string) => Promise<void>, hint?: string): void {
  promptValue.value = value
  modalError.value = ''
  modalBusy.value = false
  modal.value = { kind: 'prompt', title, hint, confirmText, action }
}

function askConfirm(title: string, message: string, action: () => Promise<void>, danger = false, confirmText = ''): void {
  modalError.value = ''
  modalBusy.value = false
  modal.value = { kind: 'confirm', title, message, danger, confirmText, action }
}

async function runPrompt(): Promise<void> {
  const m = modal.value
  if (!m || m.kind !== 'prompt') return
  const v = promptValue.value.trim()
  if (!v) {
    modalError.value = t('files.err.nameEmpty')
    return
  }
  modalBusy.value = true
  modalError.value = ''
  try {
    await m.action(v)
    closeModal()
  } catch (e) {
    modalError.value = msg(e)
  } finally {
    modalBusy.value = false
  }
}

async function runConfirm(): Promise<void> {
  const m = modal.value
  if (!m || m.kind !== 'confirm') return
  modalBusy.value = true
  modalError.value = ''
  try {
    await m.action()
    closeModal()
  } catch (e) {
    modalError.value = msg(e)
  } finally {
    modalBusy.value = false
  }
}

// ---- 操作：新建 / 重命名 / 删除 / 下载 / 压缩 ----
function askMkdir(): void {
  askPrompt(t('files.mkdir'), t('files.mkdir'), t('files.prompt.create'), async (v) => {
    const target = joinRemote(path.value, v)
    const res = await api.mkdir(cardName.value, target)
    if (!res.success) throw new Error(res.message || t('files.err.createFailed'))
    toast.ok(t('files.toast.folderCreated'), target)
    reloadTree()
    await load(path.value)
  }, t('files.prompt.hintUnder', { path: path.value }) + (shellWriteHint.value ? `\n${shellWriteHint.value}` : ''))
}

function askNewFile(): void {
  askPrompt(t('files.newFile'), 'new.txt', t('files.prompt.create'), async (v) => {
    const target = joinRemote(path.value, v)
    const res = await api.saveFile(cardName.value, target, '')
    if (!res.success) throw new Error(res.message || t('files.err.createFailed'))
    toast.ok(t('files.toast.fileCreated'), target)
    reloadTree()
    await load(path.value)
  }, t('files.prompt.hintUnder', { path: path.value }) + (shellWriteHint.value ? `\n${shellWriteHint.value}` : ''))
}

function askRename(): void {
  const e = single.value
  if (!e) return
  askPrompt(t('files.rename'), e.name, t('files.rename'), async (v) => {
    if (v === e.name) return
    const res = await api.renamePath(cardName.value, fullPath(e.name), joinRemote(path.value, v))
    if (!res.success) throw new Error(res.message || t('files.err.renameFailed'))
    toast.ok(t('files.toast.renamed'), `${e.name} → ${v}`)
    reloadTree()
    await load(path.value)
  }, t('files.prompt.renameHint') + (outsideWebshell(joinRemote(path.value, e.name)) ? `\n${t('files.shellPromptHint')}` : ''))
}

function deletePicked(): void {
  const items = pickedEntries.value
  if (!items.length) return
  const label = items.length === 1 ? t('files.listItem', { name: items[0]!.name }) : t('files.nItems', { n: items.length })
  const outside = items.some((it) => outsideWebshell(fullPath(it.name)))
  const body = t('files.confirm.deleteBody', { label }) + (outside ? `\n\n${t('files.shellConfirmBody')}` : '')
  askConfirm(t('files.confirm.deleteTitle'), body, async () => {
    // 多选一次删完（目标端一个包循环删除），不再逐项发请求。
    let failed = 0
    try {
      const res = await api.fsBatchDelete(
        cardName.value,
        items.map((it) => ({ path: fullPath(it.name), isDirectory: it.dir })),
      )
      failed = (res.results ?? []).filter((r) => !r.success).length
      if (!res.results?.length && !res.success) failed = items.length
    } catch {
      failed = items.length
    }
    if (failed) toast.err(t('files.toast.deleteFailed'), t('files.toast.deleteFailedBody', { failed, total: items.length }))
    else toast.ok(t('files.toast.deleted'), items.length === 1 ? items[0]!.name : t('files.nItems', { n: items.length }))
    if (items.some((it) => it.dir)) reloadTree()
    await load(path.value, true)
  }, true)
}

/** 下载指定远端文件名（FM5「压缩并下载」复用）。
 *  改为服务端直接转存到本机导出目录：不触发浏览器下载面板，进度看传输托盘。 */
async function downloadName(name: string): Promise<void> {
  if (demo.value) return
  const tid = beginTransfer('down')
  await saveRemoteLocally(cardName.value, fullPath(name), tid)
}

function downloadEntry(entry: FileEntry): void {
  if (demo.value) return
  void downloadName(entry.name)
}

/** zip 名归一化：缺扩展名自动补 .zip（对齐 Java `toLowerCase().endsWith(".zip")`）。 */
function normalizeZipName(v: string): string {
  const n = v.trim()
  return n.toLowerCase().endsWith('.zip') ? n : `${n}.zip`
}

async function doCompress(entry: FileEntry, zipName: string): Promise<void> {
  toast.info(t('files.toast.compressing'), entry.name)
  const res = await api.compressPath(cardName.value, fullPath(entry.name), zipName)
  if (!res.success) throw new Error(res.message || t('files.err.compressFailed'))
  toast.ok(t('files.toast.compressDone'), zipName)
  reloadTree()
  await load(path.value)
}

/** 创建压缩（FM5，对齐 Java handleCompress：弹窗预填 `<name>.zip`、自动补扩展名）。 */
function compressEntry(entry: FileEntry): void {
  if (demo.value) return
  askPrompt(
    t('files.zipTitle'),
    `${entry.name}.zip`,
    t('files.prompt.create'),
    async (v) => {
      await doCompress(entry, normalizeZipName(v))
    },
    t('files.zipHint') + (outsideWebshell(fullPath(entry.name)) ? `\n${t('files.shellPromptHint')}` : ''),
  )
}

/** 压缩并下载（FM5，对齐 Java handleCompressAndDownload：先 zip、成功后再触发浏览器下载；zip 留在服务端）。 */
function compressAndDownloadEntry(entry: FileEntry): void {
  if (demo.value) return
  askPrompt(
    t('files.zipDl'),
    `${entry.name}.zip`,
    t('files.prompt.create'),
    async (v) => {
      const zipName = normalizeZipName(v)
      await doCompress(entry, zipName)
      void downloadName(zipName)
    },
    t('files.zipDlHint'),
  )
}

// ---- 上传 ----
interface UploadTask {
  name: string
  send: (tid: string, signal: AbortSignal) => Promise<{ success: boolean; message?: string; size?: number }>
}

async function runUploads(tasks: UploadTask[]): Promise<void> {
  if (!tasks.length) return
  if (demo.value) {
    toast.err(t('files.toast.demoTitle'), t('files.toast.demoBody'))
    return
  }
  const ctrl = new AbortController()
  uploadAbort.value = ctrl
  uploading.value = true
  uploadIds.value = tasks.map(() => beginTransfer('up'))
  uploadIndex.value = 0
  let okCount = 0
  let canceled = false
  try {
    for (const [i, task] of tasks.entries()) {
      if (ctrl.signal.aborted) {
        canceled = true
        break
      }
      uploadIndex.value = i
      try {
        const res = await task.send(uploadIds.value[i]!, ctrl.signal)
        if (res.success) {
          okCount++
          toast.ok(t('files.toast.uploadOk'), `${task.name} · ${formatBytes(res.size ?? 0)}`)
        } else {
          toast.err(t('files.toast.uploadFailed'), `${task.name}: ${res.message}`)
        }
      } catch (e) {
        if ((e as { name?: string }).name === 'AbortError') {
          canceled = true
          break
        }
        toast.err(t('files.toast.uploadFailed'), `${task.name}: ${msg(e)}`)
      }
    }
    if (canceled) toast.info(t('files.toast.uploadCanceled'), t('files.toast.uploadCanceledBody'))
    if (okCount) {
      reloadTree()
      await load(path.value)
    }
  } finally {
    uploading.value = false
    uploadIds.value = []
    uploadIndex.value = 0
    uploadAbort.value = null
  }
}

/** 越界目录上传前二次确认；确认后只对当前文件/目录路径写入，不递归扫描。 */
function startUploads(tasks: UploadTask[]): void {
  if (!tasks.length) return
  if (outsideWebshell(path.value)) {
    askConfirm(
      t('files.shellConfirmTitle'),
      t('files.shellConfirmBody'),
      () => runUploads(tasks),
      true,
    )
    return
  }
  void runUploads(tasks)
}

/** 拖拽上传：文件字节直接走 multipart（不涉及任何弹层）。 */
async function uploadFiles(files: FileList | File[]): Promise<void> {
  startUploads(
    Array.from(files).map((f) => ({
      name: f.name,
      send: (tid, signal) => api.uploadFile(cardName.value, path.value, f, tid, signal),
    })),
  )
}

/** 自绘选择器上传：只把本机路径交给服务端，由服务端读盘并上传。 */
async function uploadLocalPaths(paths: string[]): Promise<void> {
  startUploads(
    paths.map((p) => ({
      name: p.split(/[\\/]/).pop() || p,
      send: (tid, signal) => api.uploadLocalFile(cardName.value, path.value, p, tid, signal),
    })),
  )
}

async function pickUploads(): Promise<void> {
  if (demo.value || uploading.value) return
  const paths = await pickLocalFiles({ multiple: true })
  if (paths?.length) await uploadLocalPaths(paths)
}

function onDragOver(): void {
  if (!demo.value) dragOver.value = true
}

function onDragLeave(ev: DragEvent): void {
  const el = ev.currentTarget as HTMLElement | null
  if (!ev.relatedTarget || !el?.contains(ev.relatedTarget as Node)) dragOver.value = false
}

function onDrop(ev: DragEvent): void {
  dragOver.value = false
  const files = ev.dataTransfer?.files
  if (files?.length) void uploadFiles(files)
}

// ---- 属性 / chmod ----
async function openStat(entry: FileEntry): Promise<void> {
  const seq = ++statSeq
  statPath.value = fullPath(entry.name)
  statFields.value = {}
  statRaw.value = ''
  chmodMode.value = ''
  statLoading.value = true
  statHashing.value = false
  statHashWanted.value = false
  modalError.value = ''
  modal.value = { kind: 'stat' }
  try {
    // 先只取基础属性：大文件不在这里读内容，弹窗可以立即打开。
    const res = await api.fileStat(cardName.value, statPath.value, false)
    if (seq !== statSeq) return
    if (!res.success) throw new Error(res.message || t('files.err.statFailed'))
    statFields.value = res.fields
    statRaw.value = res.raw
    const m = res.fields.MODE ?? ''
    chmodMode.value = /^0?[0-7]{3}$/.test(m) ? m.replace(/^0/, '') : ''
    const isDir = (res.fields.ISDIR ?? '').toLowerCase() === 'true'
    const size = Number(res.fields.SIZE ?? 0)
    if (!isDir && Number.isFinite(size)) {
      if (size <= STAT_HASH_AUTO_MAX) {
        // 小文件仍然自动补 MD5/SHA1，体验和以前一致。
        void loadStatHash()
      } else {
        statHashWanted.value = true
      }
    }
  } catch (e) {
    if (seq === statSeq) modalError.value = msg(e)
  } finally {
    if (seq === statSeq) statLoading.value = false
  }
}

/** 按需计算大文件哈希：单独一次请求，期间弹窗已可查看基础属性。 */
async function loadStatHash(): Promise<void> {
  if (statHashing.value) return
  const seq = statSeq
  const target = statPath.value
  if (!target) return
  statHashing.value = true
  try {
    const res = await api.fileStat(cardName.value, target, true)
    if (seq !== statSeq) return
    if (!res.success) throw new Error(res.message || t('files.err.statFailed'))
    statFields.value = { ...statFields.value, ...res.fields }
    statRaw.value = res.raw
    statHashWanted.value = false
    toast.ok(t('files.statHashDone'))
  } catch (e) {
    if (seq === statSeq) {
      statHashWanted.value = true
      toast.err(t('files.statHashFailed'), msg(e))
    }
  } finally {
    if (seq === statSeq) statHashing.value = false
  }
}

async function applyChmod(): Promise<void> {
  chmodBusy.value = true
  try {
    const res = await api.chmodPath(cardName.value, statPath.value, chmodMode.value)
    if (!res.success) throw new Error(res.message || t('files.err.chmodFailed'))
    toast.ok(t('files.toast.chmodOk'), `${statPath.value} → ${chmodMode.value}`)
    // FM6：成功提示后关窗（对齐 Java PermissionDialog：apply 成功 alert 后 stage.close()）
    closeModal()
  } catch (e) {
    toast.err(t('files.err.chmodFailed'), msg(e))
  } finally {
    chmodBusy.value = false
  }
}

// ---- 内容搜索 ----
function openSearch(): void {
  searchKeyword.value = ''
  searchHits.value = []
  searchDone.value = false
  modalError.value = ''
  modal.value = { kind: 'search' }
}

async function runSearch(): Promise<void> {
  const kw = searchKeyword.value.trim()
  if (!kw) return
  searchBusy.value = true
  modalError.value = ''
  try {
    const res = await api.searchContent(cardName.value, path.value, kw)
    if (!res.success) throw new Error(res.message || t('files.err.searchFailed'))
    searchHits.value = res.hits
    searchDone.value = true
  } catch (e) {
    modalError.value = msg(e)
  } finally {
    searchBusy.value = false
  }
}

function jumpToHit(hit: string): void {
  closeModal()
  const dir = parentPath(hit) ?? '/'
  void load(dir).then(() => {
    picked.value = new Set([baseName(hit)])
  })
}

// ---- 磁盘容量 ----
async function openDisk(): Promise<void> {
  disks.value = []
  diskRaw.value = ''
  diskLoading.value = true
  modalError.value = ''
  modal.value = { kind: 'disk' }
  try {
    const res = await api.diskInfo(cardName.value)
    if (!res.success) throw new Error(res.message || t('files.err.diskFailed'))
    disks.value = res.disks
    diskRaw.value = res.raw
  } catch (e) {
    modalError.value = msg(e)
  } finally {
    diskLoading.value = false
  }
}

// ---- 空白区右键菜单（FM3，对齐 Java `createFileTableBlankContextMenu`）----
// Java：粘贴 / 新建文件 / 新建文件夹 / 上传文件到当前目录 / 刷新；点空白清空选择。
const blankCtx = reactive({ open: false, x: 0, y: 0 })

function openBlankCtx(ev: MouseEvent): void {
  const el = ev.target as HTMLElement | null
  if (el?.closest('[data-file-row]')) return // 行上右键 → 交给该行的 ContextMenuRoot
  ev.preventDefault()
  // 底边钳制按菜单高度粗估（5 项 + 2 分隔线）
  blankCtx.x = Math.min(ev.clientX, window.innerWidth - 210)
  blankCtx.y = Math.min(ev.clientY, window.innerHeight - 190)
  blankCtx.open = true
}

function closeBlankCtx(): void {
  blankCtx.open = false
}

/** 点列表空白清空选择（对齐 Java：空白区域点击不保留选中）。 */
function onClickBlank(ev: MouseEvent): void {
  const el = ev.target as HTMLElement | null
  if (!el?.closest('[data-file-row]')) picked.value = new Set()
}

function blankPaste(): void {
  closeBlankCtx()
  pasteHere()
}
function blankNewFile(): void {
  closeBlankCtx()
  askNewFile()
}
function blankNewFolder(): void {
  closeBlankCtx()
  askMkdir()
}
function blankUpload(): void {
  closeBlankCtx()
  void pickUploads()
}
function blankRefresh(): void {
  closeBlankCtx()
  void load(path.value)
}

const GRID = 'grid grid-cols-[minmax(0,1fr)_96px_150px_92px_140px] items-center gap-2'
</script>

<template>
  <div class="relative flex h-full min-h-0">
    <!-- 左：收藏 + 目录树 -->
    <aside v-if="treeOpen && !demo" class="flex w-52 shrink-0 flex-col border-r border-line bg-app/40">
      <div class="flex h-8 shrink-0 items-center justify-between border-b border-line px-2">
        <span class="text-[10.5px] tracking-[0.05em] text-ink-3 uppercase">{{ t('files.tree') }}</span>
        <Tip :label="t('files.treeCollapse')">
          <IconBtn size="sm" @click="treeOpen = false"><PanelLeft class="size-3.5" /></IconBtn>
        </Tip>
      </div>
      <div class="min-h-0 flex-1 overflow-y-auto p-1">
        <div v-if="favs.length" class="mb-1.5">
          <div class="px-2 py-1 text-[10.5px] tracking-[0.05em] text-ink-3 uppercase">{{ t('files.favs') }}</div>
          <button
            v-for="f in favs"
            :key="f"
            class="flex h-6.5 w-full items-center gap-1.5 rounded-md px-2 text-left text-[12px] text-ink-2 transition-colors hover:bg-hover"
            @click="load(f)"
          >
            <Star class="size-3 shrink-0 fill-current text-warn/80" />
            <span class="truncate">{{ f }}</span>
          </button>
        </div>
        <div class="px-2 py-1 text-[10.5px] tracking-[0.05em] text-ink-3 uppercase">{{ t('files.fs') }}</div>
        <FileTreeNode
          :key="`${cardName}-${treeVersion}-${wsPath}-${isWindowsTarget ? 'win' : 'unix'}`"
          :node="rootNode"
          :depth="0"
        />
      </div>
    </aside>

    <!-- 右：主区 -->
    <div
      class="relative flex min-w-0 flex-1 flex-col"
      @dragover.prevent="onDragOver"
      @dragleave="onDragLeave"
      @drop.prevent="onDrop"
    >
      <!-- Webshell 目录行（FM4，对齐 Java FilePanelComponents 第一行：只读框 + 复制 + 回到 Webshell 目录） -->
      <div class="flex h-8 shrink-0 items-center gap-1.5 border-b border-line bg-app/40 px-2.5">
        <span class="shrink-0 text-[11px] font-medium text-ink-2">{{ t('files.wsPath') }}</span>
        <div
          class="min-w-0 flex-1 truncate rounded border border-line bg-app px-2 py-[3px] font-mono text-[11.5px] text-ink-2"
          :title="wsPath"
        >
          {{ wsPath || '…' }}
        </div>
        <Btn variant="outline" size="sm" :disabled="demo || !wsPath" @click="copyWsPath">
          <Copy class="size-3" />{{ t('common.copy') }}
        </Btn>
        <Btn variant="outline" size="sm" :disabled="demo || !wsPath || wsPath === path" @click="backToWs">
          <Home class="size-3" />{{ t('files.wsBack') }}
        </Btn>
        <Btn
          variant="outline"
          size="sm"
          :disabled="demo || !path || settingWs"
          :title="t('files.wsSetCurrentTip')"
          @click="setCurrentAsWs"
        >
          <FolderCheck class="size-3" />{{ t('files.wsSetCurrent') }}
        </Btn>
      </div>
      <!-- 工具条：导航 -->
      <div class="flex h-10 shrink-0 items-center gap-1 border-b border-line px-2.5">
        <Tip v-if="!treeOpen && !demo" :label="t('files.treeExpand')">
          <IconBtn size="sm" @click="treeOpen = true"><PanelLeft class="size-3.5" /></IconBtn>
        </Tip>
        <Tip :label="t('files.up')">
          <IconBtn size="sm" :disabled="!upPath" @click="upPath && load(upPath)">
            <ArrowUp class="size-3.5" />
          </IconBtn>
        </Tip>
        <Tip :label="t('files.refresh')">
          <IconBtn size="sm" :disabled="loading" @click="load(path)">
            <RefreshCw class="size-3.5" :class="loading && 'anim-spin'" />
          </IconBtn>
        </Tip>

        <div class="flex min-w-0 flex-1 items-center gap-0.5 overflow-hidden">
          <HardDrive class="mr-1 size-3.5 shrink-0 text-ink-3" />
          <input
            v-if="pathEditing"
            ref="pathInput"
            v-model="pathDraft"
            class="h-6 min-w-0 flex-1 rounded border border-accent/40 bg-app px-1.5 font-mono text-[11.5px] text-ink outline-none"
            @keydown.enter="applyPath"
            @keydown.esc="pathEditing = false"
            @blur="applyPath"
          />
          <template v-else>
            <template v-for="(c, i) in crumbs" :key="c.p">
              <ChevronRight v-if="i > 0" class="size-3 shrink-0 text-ink-3" />
              <button
                class="shrink-0 rounded px-1.5 py-0.5 font-mono text-[11.5px] transition-colors hover:bg-hover"
                :class="i === crumbs.length - 1 ? 'text-ink' : 'text-ink-3'"
                @click="load(c.p)"
              >
                {{ c.label }}
              </button>
            </template>
          </template>
        </div>

        <Tip :label="t('files.pathEdit')">
          <IconBtn size="sm" @click="pathEditing = !pathEditing"><Pencil class="size-3" /></IconBtn>
        </Tip>
        <Tip :label="favs.includes(path) ? t('files.favRemove') : t('files.favAdd')">
          <IconBtn size="sm" :active="favs.includes(path)" @click="toggleFav(path)">
            <Star class="size-3.5" :class="favs.includes(path) && 'fill-current text-warn'" />
          </IconBtn>
        </Tip>
        <span v-if="selected" class="max-w-[130px] shrink-0 truncate text-[11px] text-ink-3">@ {{ selected.name }}</span>

        <div
          class="flex h-7 w-[170px] shrink-0 items-center gap-1.5 rounded-md border border-line bg-app px-2 focus-within:border-accent/40"
        >
          <Search class="size-3 shrink-0 text-ink-3" />
          <input
            v-model="filter"
            :placeholder="t('files.filterPlaceholder')"
            class="w-full bg-transparent text-[12px] outline-none placeholder:text-ink-3"
          />
        </div>
      </div>

      <!-- 工具条：操作 -->
      <div class="flex h-9 shrink-0 items-center gap-0.5 border-b border-line px-2.5">
        <Tip :label="t('files.mkdir')">
          <IconBtn size="sm" :disabled="demo" @click="askMkdir"><FolderPlus class="size-3.5" /></IconBtn>
        </Tip>
        <Tip :label="t('files.newFile')">
          <IconBtn size="sm" :disabled="demo" @click="askNewFile"><FilePlus class="size-3.5" /></IconBtn>
        </Tip>
        <Tip :label="t('files.upload')">
          <IconBtn size="sm" :disabled="demo || uploading" @click="pickUploads()">
            <Upload class="size-3.5" />
          </IconBtn>
        </Tip>
        <Tip :label="t('files.download')">
          <IconBtn size="sm" :disabled="demo || !single || single.dir" @click="single && downloadEntry(single)">
            <Download class="size-3.5" />
          </IconBtn>
        </Tip>
        <Tip :label="t('files.clipCopy')">
          <IconBtn size="sm" :disabled="demo || picked.size === 0" @click="setClipboard('copy')">
            <Copy class="size-3.5" />
          </IconBtn>
        </Tip>
        <Tip :label="t('files.clipCut')">
          <IconBtn size="sm" :disabled="demo || picked.size === 0" @click="setClipboard('cut')">
            <Scissors class="size-3.5" />
          </IconBtn>
        </Tip>

        <span class="mx-1 h-4 w-px shrink-0 bg-line" />

        <Tip :label="t('files.edit')">
          <IconBtn size="sm" :disabled="!single || single.dir" @click="single && openEntry(single)">
            <FileCode2 class="size-3.5" />
          </IconBtn>
        </Tip>
        <Tip :label="t('files.hexTip')">
          <IconBtn size="sm" :disabled="!single || single.dir" @click="single && openHex(single)">
            <Eye class="size-3.5" />
          </IconBtn>
        </Tip>
        <Tip :label="t('files.rename')">
          <IconBtn size="sm" :disabled="demo || !single" @click="askRename"><Pencil class="size-3.5" /></IconBtn>
        </Tip>
        <Tip :label="t('files.zip')">
          <IconBtn size="sm" :disabled="demo || !single" @click="single && compressEntry(single)">
            <Archive class="size-3.5" />
          </IconBtn>
        </Tip>
        <Tip :label="t('files.stat')">
          <IconBtn size="sm" :disabled="demo || !single" @click="single && openStat(single)">
            <Info class="size-3.5" />
          </IconBtn>
        </Tip>
        <Tip :label="t('files.delete')">
          <IconBtn size="sm" :disabled="demo || picked.size === 0" @click="deletePicked">
            <Trash2 class="size-3.5" />
          </IconBtn>
        </Tip>

        <span class="flex-1" />

        <div v-if="uploadQueue" class="mr-1 flex min-w-0 items-center gap-2 text-[11px] text-ink-3">
          <LoaderCircle class="size-3.5 shrink-0 anim-spin text-accent" />
          <span class="max-w-[110px] truncate" :title="uploadQueue.name">{{ uploadQueue.name }}</span>
          <MiniBar :info="uploadQueue.info" />
          <span v-if="uploadQueue.total > 1" class="nums shrink-0">
            {{ t('tray.queue', { a: uploadQueue.index, b: uploadQueue.total }) }}
          </span>
          <button class="shrink-0 rounded px-1 text-[11px] text-danger hover:bg-danger/12" @click="uploadAbort?.abort()">
            {{ t('files.cancel') }}
          </button>
        </div>
        <Tip :label="t('files.clipPaste')">
          <IconBtn size="sm" :disabled="demo || !clipboard" @click="pasteHere">
            <ClipboardPaste class="size-3.5" />
          </IconBtn>
        </Tip>
        <Tip :label="t('files.search')">
          <IconBtn size="sm" :disabled="demo" @click="openSearch"><SearchCheck class="size-3.5" /></IconBtn>
        </Tip>
        <Tip :label="t('files.disk')">
          <IconBtn size="sm" :disabled="demo" @click="openDisk"><HardDrive class="size-3.5" /></IconBtn>
        </Tip>
      </div>

      <!-- 表头 -->
      <div
        :class="GRID"
        class="h-7 shrink-0 border-b border-line bg-app pr-4 pl-3.5 text-[10.5px] tracking-[0.05em] text-ink-3 uppercase"
      >
        <button class="flex items-center gap-1 text-left font-medium hover:text-ink-2" @click="toggleSort('name')">
          {{ t('files.col.name') }}
          <ArrowUpDown class="size-3" :class="sortKey === 'name' ? 'text-accent' : 'opacity-40'" />
        </button>
        <button class="flex items-center justify-end gap-1 font-medium hover:text-ink-2" @click="toggleSort('size')">
          {{ t('files.col.size') }}
          <ArrowUpDown class="size-3" :class="sortKey === 'size' ? 'text-accent' : 'opacity-40'" />
        </button>
        <span class="font-medium">{{ t('files.col.perms') }}</span>
        <span class="font-medium">{{ t('files.col.owner') }}</span>
        <button class="flex items-center gap-1 font-medium hover:text-ink-2" @click="toggleSort('mtime')">
          {{ t('files.col.mtime') }}
          <ArrowUpDown class="size-3" :class="sortKey === 'mtime' ? 'text-accent' : 'opacity-40'" />
        </button>
      </div>

      <!-- 表体 -->
      <div ref="scrollRef" class="min-h-0 flex-1 overflow-y-auto" data-ctx-menu @click="onClickBlank" @contextmenu="openBlankCtx">
        <!-- 加载态：列表保持旧内容，只显示一个轻量提示；首次加载（无内容）时居中显示，不再铺灰色骨架条 -->
        <div
          v-if="loading && entries.length === 0"
          class="flex h-full items-center justify-center gap-2 text-[12px] text-ink-3"
        >
          <RefreshCw class="size-3.5 anim-spin" />
          {{ t('files.loading') }}
        </div>

        <div
          v-else-if="loadErr"
          class="m-3 rounded-md border border-danger/30 bg-danger/8 p-3 text-[12px] text-danger"
        >
          {{ t('files.loadFailed', { msg: loadErr }) }}
          <Btn variant="ghost" size="sm" class="ml-2" @click="load(path)">{{ t('files.retry') }}</Btn>
        </div>

        <FileRows
          v-else
          :view="view"
          :rows="rows"
          :total-size="totalSize"
          :picked="picked"
          :demo="demo"
          :multi="multi"
          :has-clipboard="!!clipboard"
          :entries-count="entries.length"
          :filter-active="!!filter"
          :grid="GRID"
          @row-click="onClick"
          @row-dbl-click="openEntry"
          @row-context="selectIfNeeded"
          @open="openEntry"
          @hex="openHex"
          @download="downloadEntry"
          @clip-copy="setClipboard('copy')"
          @clip-cut="setClipboard('cut')"
          @paste="pasteHere"
          @rename="askRename"
          @copy-path="copyPath"
          @zip="compressEntry"
          @zip-dl="compressAndDownloadEntry"
          @stat="openStat"
          @refresh="load(path)"
          @delete="deletePicked"
        />
      </div>

      <!-- 拖拽上传覆盖层 -->
      <div
        v-if="dragOver"
        class="pointer-events-none absolute inset-0 z-20 grid place-items-center bg-accent/10 backdrop-blur-[1px]"
      >
        <div class="rounded-lg border border-dashed border-accent/60 bg-surface/95 px-6 py-4 text-[13px] text-ink shadow-pop">
          {{ t('files.dropHint') }} <span class="font-mono">{{ path }}</span>
        </div>
      </div>

      <!-- 底部统计 -->
      <div class="flex h-7 shrink-0 items-center gap-3 border-t border-line px-3.5 text-[11px] text-ink-3">
        <span class="nums">
          {{ t('files.summary', { n: formatNumber(view.length), d: formatNumber(stats.dirs), f: formatNumber(stats.files) }) }}
        </span>
        <span class="nums">· {{ formatBytes(stats.size) }}</span>
        <span v-if="picked.size > 0" class="nums text-accent">· {{ t('files.selected', { n: picked.size }) }}</span>
        <span class="flex-1" />
        <span v-if="filter" class="text-ink-3">{{ t('files.filtering', { q: filter }) }}</span>
        <Btn v-if="picked.size > 0" variant="ghost" size="sm" @click="picked = new Set()">{{ t('files.clearSelection') }}</Btn>
      </div>
    </div>

    <!-- 编辑器 / HEX 抽屉（多 Tab） -->
    <FileEditorDrawer ref="editorRef" v-model="editorOpen" :card="cardName" @saved="onSaved" />


    <FileBlankMenu
      :open="blankCtx.open"
      :x="blankCtx.x"
      :y="blankCtx.y"
      :demo="demo"
      :can-paste="!!clipboard"
      :uploading="uploading"
      @paste="blankPaste"
      @new-file="blankNewFile"
      @new-folder="blankNewFolder"
      @upload="blankUpload"
      @refresh="blankRefresh"
    />

    <FileModalLayer
      v-model:prompt-value="promptValue"
      v-model:chmod-mode="chmodMode"
      v-model:search-keyword="searchKeyword"
      :modal="modal"
      :busy="modalBusy"
      :error="modalError"
      :stat-path="statPath"
      :stat-rows="statRows"
      :stat-loading="statLoading"
      :stat-raw="statRaw"
      :stat-hashing="statHashing"
      :stat-hash-wanted="statHashWanted"
      :show-chmod="chmodMode !== '' || !!statFields.MODE"
      :chmod-busy="chmodBusy"
      :search-busy="searchBusy"
      :search-hits="searchHits"
      :search-done="searchDone"
      :disks="disks"
      :disk-raw="diskRaw"
      :disk-loading="diskLoading"
      :path="path"
      @close="closeModal"
      @run-prompt="runPrompt"
      @run-confirm="runConfirm"
      @apply-chmod="applyChmod"
      @run-search="runSearch"
      @jump-to-hit="jumpToHit"
      @copy-stat="copyStatAll"
      @hash-stat="loadStatHash"
    />
  </div>
</template>

<style scoped>
/* 行由子组件 FileRows 渲染，scoped 选择器默认够不到子组件内部，必须 :deep() */
:deep([data-picked]) {
  background: var(--t-accent-soft);
}
</style>
