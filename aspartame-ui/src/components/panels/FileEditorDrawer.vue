<script setup lang="ts">
import { basicSetup } from 'codemirror'
import { openSearchPanel, search } from '@codemirror/search'
import { Compartment, EditorState, type Extension } from '@codemirror/state'
import { EditorView, keymap } from '@codemirror/view'
import { oneDark } from '@codemirror/theme-one-dark'
import { Copy, Eye, FileCode2, GripHorizontal, Maximize2, Minimize2, Minus, MoveDiagonal, RefreshCw, Search, WrapText, X } from '@lucide/vue'
import { useVirtualizer } from '@tanstack/vue-virtual'
import { computed, nextTick, onBeforeUnmount, reactive, ref, watch } from 'vue'

import { useToast } from '../../composables/useToast'
import { api } from '../../lib/api'
import { formatBytes } from '../../lib/format'
import { t } from '../../lib/i18n'
import { beginTransfer, transferById } from '../../lib/transfers'
import type { FileBytesResult, FileContentResult } from '../../lib/types'
import Btn from '../ui/Btn.vue'
import MiniBar from '../ui/MiniBar.vue'
import IconBtn from '../ui/IconBtn.vue'
import Tip from '../ui/Tip.vue'

/**
 * 文件查看/编辑抽屉（多 Tab）：
 *  - text：CodeMirror 6（basicSetup + 按扩展名动态加载语言包，dark 主题跟随全局）；
 *  - hex：读前 1MB（服务端截断），虚拟滚动渲染经典十六进制 dump；
 *  - 父组件通过 ref.open(path, mode) 开新 Tab；同路径同模式自动激活已有 Tab；
 *  - 关闭/重载有未保存修改的 Tab 需要点两次（3 秒内）。
 */
const props = defineProps<{ modelValue: boolean; card: string }>()
const emit = defineEmits<{
  (e: 'update:modelValue', v: boolean): void
  (e: 'saved'): void
}>()

const toast = useToast()

interface TabMeta {
  id: number
  path: string
  mode: 'text' | 'hex'
  dirty: boolean
  size: number
  encoding: string
  error: string
  loading: boolean
}

let seq = 0
const tabs = ref<TabMeta[]>([])
const activeId = ref(0)
const active = computed(() => tabs.value.find((t) => t.id === activeId.value) ?? null)
const busy = ref(false)
// 保存 = 往目标端写文件；大文件（或 MAGIC 卡的 16KB 帧）不是一瞬间的事。
const saveTid = ref('')
const saveInfo = computed(() => {
  const info = transferById(saveTid.value)
  return info && info.state === 'active' ? info : null
})
const armedTabId = ref(0)

// 每个 Tab 的非响应式状态：CM state / 原始文本 / HEX 数据
const states = new Map<number, EditorState>()
const initials = new Map<number, string>()
const hexData = new Map<number, { bytes: Uint8Array; truncated: boolean }>()

const msg = (e: unknown): string => (e instanceof Error ? e.message : String(e))

// ---- 浮动窗口：可拖动标题栏移动、右下角缩放、X 关闭（布局持久化到 localStorage）----
const LAYOUT_KEY = 'asp.fileFloatLayout'
const drawerRef = ref<HTMLElement | null>(null)
const float = reactive({ x: 0, y: 0, w: 0, h: 0, ready: false })
// 最小化：只隐藏窗口，Tab / 未保存内容 / 编辑器实例都保留；右下角留一个恢复条。
const minimized = ref(false)
const maximized = ref(false)
let resizeCleanup: (() => void) | null = null
let viewportResizeBound = false

const MIN_W = 360
const MIN_H = 220

interface FloatLayout {
  x: number
  y: number
  w: number
  h: number
}

const clampNum = (v: number, min: number, max: number): number => Math.min(max, Math.max(min, v))

function readLayout(): Partial<FloatLayout> | null {
  try {
    const raw = localStorage.getItem(LAYOUT_KEY)
    if (!raw) return null
    const v = JSON.parse(raw) as Partial<FloatLayout>
    return v && typeof v === 'object' ? v : null
  } catch {
    return null
  }
}

function persistLayout(): void {
  if (!float.ready) return
  try {
    localStorage.setItem(
      LAYOUT_KEY,
      JSON.stringify({ x: float.x, y: float.y, w: float.w, h: float.h }),
    )
  } catch {
    /* 隐私模式/无 localStorage 时忽略 */
  }
}

function parentRect(): DOMRect | null {
  return drawerRef.value?.parentElement?.getBoundingClientRect() ?? null
}

/** 打开/窗口尺寸变化时，把窗口限制在文件面板内。 */
function initFloat(force = false): void {
  const pr = parentRect()
  if (!pr) return
  const saved = force ? null : readLayout()
  const maxW = Math.max(320, pr.width - 16)
  const maxH = Math.max(200, pr.height - 16)
  const defW = Math.min(860, Math.max(MIN_W, Math.round(pr.width * 0.55)))
  const defH = Math.max(MIN_H, pr.height - 24)
  float.w = clampNum(Math.round(saved?.w ?? defW), Math.min(MIN_W, maxW), maxW)
  float.h = clampNum(Math.round(saved?.h ?? defH), Math.min(MIN_H, maxH), maxH)
  float.x = clampNum(
    Math.round(saved?.x ?? pr.width - float.w - 12),
    8,
    Math.max(8, pr.width - float.w - 8),
  )
  float.y = clampNum(
    Math.round(saved?.y ?? 12),
    8,
    Math.max(8, pr.height - float.h - 8),
  )
  float.ready = true
}

const floatStyle = computed(() => {
  if (maximized.value) {
    // 文件窗口的定位容器是文件面板本身（absolute），铺满时留一圈边距。
    return { left: '8px', top: '8px', width: 'calc(100% - 16px)', height: 'calc(100% - 16px)' }
  }
  if (!float.ready) {
    return { right: '12px', top: '12px', bottom: '12px', width: 'min(860px, 55%)' }
  }
  return {
    left: `${float.x}px`,
    top: `${float.y}px`,
    width: `${float.w}px`,
    height: `${float.h}px`,
  }
})

function toggleMaximize(): void {
  maximized.value = !maximized.value
  void nextTick(() => {
    clampFloat()
    view?.requestMeasure()
  })
}

function clampFloat(): void {
  const pr = parentRect()
  if (!pr || !float.ready) return
  const maxW = Math.max(320, pr.width - 16)
  const maxH = Math.max(200, pr.height - 16)
  float.w = clampNum(float.w, Math.min(MIN_W, maxW), maxW)
  float.h = clampNum(float.h, Math.min(MIN_H, maxH), maxH)
  float.x = clampNum(float.x, 8, Math.max(8, pr.width - float.w - 8))
  float.y = clampNum(float.y, 8, Math.max(8, pr.height - float.h - 8))
}

function onViewportResize(): void {
  clampFloat()
}

function resetFloat(): void {
  try {
    localStorage.removeItem(LAYOUT_KEY)
  } catch {
    /* ignore */
  }
  float.ready = false
  void nextTick(() => initFloat(true))
}

/** 统一的 pointer 拖动收尾（拖拽移动 / 右下角缩放共用）。 */
function beginPointer(ev: PointerEvent, cursor: string, onMove: (e: PointerEvent) => void): void {
  ev.preventDefault()
  resizeCleanup?.()
  const move = (e: PointerEvent): void => onMove(e)
  const up = (): void => {
    resizeCleanup?.()
    persistLayout()
  }
  resizeCleanup = () => {
    window.removeEventListener('pointermove', move)
    window.removeEventListener('pointerup', up)
    window.removeEventListener('pointercancel', up)
    document.body.style.cursor = ''
    document.body.style.userSelect = ''
    resizeCleanup = null
  }
  document.body.style.cursor = cursor
  document.body.style.userSelect = 'none'
  window.addEventListener('pointermove', move)
  window.addEventListener('pointerup', up)
  window.addEventListener('pointercancel', up)
}

/** 拖动标题栏移动整个窗口。按钮/输入框等交互元素上按下时不启动拖动。 */
function startFloatDrag(ev: PointerEvent): void {
  if (ev.button !== 0 || !float.ready || maximized.value) return
  const target = ev.target as HTMLElement | null
  if (target?.closest('button, input, textarea, select, a, [contenteditable="true"], .cm-editor')) return
  const pr = parentRect()
  if (!pr) return
  const sx = ev.clientX
  const sy = ev.clientY
  const ox = float.x
  const oy = float.y
  beginPointer(ev, 'move', (e) => {
    float.x = clampNum(ox + e.clientX - sx, 4, Math.max(4, pr.width - float.w - 4))
    float.y = clampNum(oy + e.clientY - sy, 4, Math.max(4, pr.height - float.h - 4))
  })
}

/** 拖动右下角缩放窗口。 */
function startFloatResize(ev: PointerEvent): void {
  if (ev.button !== 0 || !float.ready || maximized.value) return
  ev.stopPropagation()
  const pr = parentRect()
  if (!pr) return
  const sx = ev.clientX
  const sy = ev.clientY
  const sw = float.w
  const sh = float.h
  const minW = Math.min(MIN_W, pr.width - float.x - 4)
  const minH = Math.min(MIN_H, pr.height - float.y - 4)
  beginPointer(ev, 'nwse-resize', (e) => {
    float.w = clampNum(sw + e.clientX - sx, minW, Math.max(minW, pr.width - float.x - 4))
    float.h = clampNum(sh + e.clientY - sy, minH, Math.max(minH, pr.height - float.y - 4))
  })
}

// ---- CodeMirror 基础设施 ----
const editorHost = ref<HTMLElement | null>(null)
let view: EditorView | null = null
let viewTabId = 0
const themeComp = new Compartment()
const wrapComp = new Compartment() // FM17：自动换行开关
const isDark = (): boolean => document.documentElement.classList.contains('dark')

async function languageFor(p: string): Promise<Extension> {
  const ext = p.split('.').pop()?.toLowerCase() ?? ''
  switch (ext) {
    case 'php': {
      const m = await import('@codemirror/lang-php')
      return m.php()
    }
    case 'js': case 'mjs': case 'cjs': case 'ts': case 'tsx': case 'jsx': case 'vue': {
      const m = await import('@codemirror/lang-javascript')
      return m.javascript({ jsx: true, typescript: ext.startsWith('ts') || ext === 'vue' })
    }
    case 'html': case 'htm': {
      const m = await import('@codemirror/lang-html')
      return m.html()
    }
    case 'css': case 'scss': case 'less': {
      const m = await import('@codemirror/lang-css')
      return m.css()
    }
    case 'json': {
      const m = await import('@codemirror/lang-json')
      return m.json()
    }
    case 'sql': {
      const m = await import('@codemirror/lang-sql')
      return m.sql()
    }
    case 'md': case 'markdown': {
      const m = await import('@codemirror/lang-markdown')
      return m.markdown()
    }
    case 'xml': case 'svg': case 'xhtml': {
      const m = await import('@codemirror/lang-xml')
      return m.xml()
    }
    case 'py': {
      const m = await import('@codemirror/lang-python')
      return m.python()
    }
    default:
      return []
  }
}

function baseExtensions(): Extension[] {
  return [
    basicSetup,
    search({ top: true }), // FM17：查找/替换面板置顶，工具栏「查找」按钮用 openSearchPanel 打开
    wrapComp.of(wrapEnabled.value ? EditorView.lineWrapping : []), // FM17：默认不自动换行（对齐 Java）
    keymap.of([
      {
        key: 'Mod-f',
        preventDefault: true,
        run: () => {
          openFind()
          return true
        },
      },
      {
        key: 'Mod-s',
        preventDefault: true,
        run: () => {
          void save()
          return true
        },
      },
      {
        key: 'Escape',
        run: () => {
          // FM17：ESC 关闭当前抽屉（对齐 Java EditorTabPane 的 ESC 语义）
          closeActive()
          return true
        },
      },
    ]),
    themeComp.of(isDark() ? oneDark : []),
    EditorView.theme({
      '&': { height: '100%', fontSize: '12.5px' },
      '.cm-scroller': { fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace' },
    }),
    EditorView.updateListener.of((u) => {
      if (!u.docChanged) return
      const meta = tabs.value.find((t) => t.id === activeId.value)
      if (!meta || meta.mode !== 'text') return
      meta.dirty = u.state.doc.toString() !== (initials.get(meta.id) ?? '')
    }),
  ]
}

/** FM17：自动换行开关（默认关，工具栏可切）。 */
const wrapEnabled = ref(false)

function toggleWrap(): void {
  wrapEnabled.value = !wrapEnabled.value
  view?.dispatch({ effects: wrapComp.reconfigure(wrapEnabled.value ? EditorView.lineWrapping : []) })
}

/** FM17：工具栏「搜索」按钮 → 打开 CodeMirror 查找面板。 */
function openFind(): void {
  if (!view) return
  openSearchPanel(view)
  view.focus()
}

async function buildState(meta: TabMeta): Promise<EditorState> {
  // 语言包是动态 import；缺块/网络卡住时不能让整个 Tab 永远停在「加载中」。
  const lang = await Promise.race<Extension>([
    languageFor(meta.path),
    new Promise<Extension>((resolve) => setTimeout(() => resolve([]), 3000)),
  ])
  return EditorState.create({ doc: initials.get(meta.id) ?? '', extensions: [...baseExtensions(), lang] })
}

function applyTheme(): void {
  view?.dispatch({ effects: themeComp.reconfigure(isDark() ? oneDark : []) })
}

/** 保证编辑器实例存在，并把当前 Tab 的 state 装进去。 */
function syncView(): void {
  const meta = active.value
  if (!meta || meta.mode !== 'text' || !editorHost.value) return
  if (!view) view = new EditorView({ state: EditorState.create({ extensions: baseExtensions() }), parent: editorHost.value })
  if (viewTabId && viewTabId !== meta.id) states.set(viewTabId, view.state)
  const st = states.get(meta.id)
  if (st) {
    view.setState(st)
    viewTabId = meta.id
    applyTheme()
    view.requestMeasure()
  } else {
    viewTabId = 0
  }
}

// ---- HEX ----
// FM15：HEX 读取上限对齐 Java（6MB；服务端另有 8MB 兜底）
const hexLimit = 6 << 20
const hexScroll = ref<HTMLElement | null>(null)
const hexTick = ref(0)

/** FM15：复制完整 HEX dump（不依赖可见行；对齐 Java HexViewerWindow 的 TextArea 全选复制）。 */
function copyHexAll(): void {
  const { bytes } = activeHex.value
  if (!bytes.length) return
  const lines: string[] = []
  for (let i = 0; i < bytes.length; i += 16) {
    const slice = bytes.subarray(i, i + 16)
    let hex = ''
    let ascii = ''
    for (let j = 0; j < 16; j++) {
      hex += j < slice.length ? slice[j]!.toString(16).padStart(2, '0') + ' ' : '   '
      const b = slice[j]
      ascii += b === undefined ? ' ' : b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.'
    }
    lines.push(`${i.toString(16).padStart(8, '0')}  ${hex.trimEnd().padEnd(47)}  ${ascii}`)
  }
  void navigator.clipboard.writeText(lines.join('\n')).then(() => toast.ok(t('editor.hexCopied')))
}

const activeHex = computed(() => {
  hexTick.value
  const meta = active.value
  if (!meta || meta.mode !== 'hex') return { bytes: new Uint8Array(0), truncated: false }
  const d = hexData.get(meta.id)
  return { bytes: d?.bytes ?? new Uint8Array(0), truncated: d?.truncated ?? false }
})

const hexRows = computed(() => {
  const bytes = activeHex.value.bytes
  const rows: { off: string; hex: string; ascii: string }[] = []
  for (let i = 0; i < bytes.length; i += 16) {
    const slice = bytes.subarray(i, i + 16)
    let hex = ''
    let ascii = ''
    for (let j = 0; j < 16; j++) {
      hex += j < slice.length ? slice[j]!.toString(16).padStart(2, '0') + ' ' : '   '
      const b = slice[j]
      ascii += b === undefined ? ' ' : b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.'
    }
    rows.push({ off: i.toString(16).padStart(8, '0'), hex: hex.trimEnd(), ascii })
  }
  return rows
})

const hexVirt = useVirtualizer(
  computed(() => ({
    count: hexRows.value.length,
    getScrollElement: () => hexScroll.value,
    estimateSize: () => 20,
    overscan: 24,
  })),
)
const hexVirtualRows = computed(() => hexVirt.value.getVirtualItems())
const hexTotalSize = computed(() => hexVirt.value.getTotalSize())

// ---- Tab 生命周期 ----
async function loadTab(meta: TabMeta): Promise<void> {
  meta.loading = true
  meta.error = ''
  // 读取大文件/目标无响应时兜底：最多等 65s（API 自身 60s 超时），不让标题栏一直转。
  const watchdog = setTimeout(() => {
    if (!meta.loading) return
    meta.loading = false
    meta.error = t('editor.loadTimeout')
  }, 65_000)
  try {
    if (meta.mode === 'hex') {
      const res: FileBytesResult = await api.fileBytes(props.card, meta.path, hexLimit)
      if (!res.success) throw new Error(res.message || '读取失败')
      const bin = atob(res.bytes || '')
      const arr = new Uint8Array(bin.length)
      for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i)
      hexData.set(meta.id, { bytes: arr, truncated: res.truncated })
      meta.size = res.size
      meta.encoding = 'HEX'
      meta.error = ''
      hexTick.value++
    } else {
      const res: FileContentResult = await api.fileContent(props.card, meta.path)
      if (!res.success) throw new Error(res.message || '读取失败')
      initials.set(meta.id, res.content)
      meta.size = res.size
      meta.encoding = res.encoding || 'UTF-8'
      meta.dirty = false
      const st = await buildState(meta)
      states.set(meta.id, st)
      meta.error = ''
      if (activeId.value === meta.id) {
        await nextTick()
        syncView()
      }
    }
  } catch (e) {
    meta.error = msg(e)
  } finally {
    clearTimeout(watchdog)
    meta.loading = false
  }
}

/** 打开文件（父组件经 ref 调用）；同路径同模式自动激活已有 Tab。 */
function open(path: string, mode: 'text' | 'hex'): void {
  // 从最小化状态点文件时直接恢复窗口，不能让用户以为点击没生效。
  minimized.value = false
  const exist = tabs.value.find((t) => t.path === path && t.mode === mode)
  if (exist) {
    activate(exist.id)
    emit('update:modelValue', true)
    return
  }
  // 必须用 reactive 包一层再放进 tabs：loadTab 里的 meta.loading/meta.error
  // 是在异步回调里改的，改原始对象不会触发模板更新，标题栏会永远停在「加载中」。
  const meta = reactive<TabMeta>({
    id: ++seq,
    path,
    mode,
    dirty: false,
    size: 0,
    encoding: mode === 'hex' ? 'HEX' : '',
    error: '',
    loading: true,
  })
  tabs.value = [...tabs.value, meta]
  activeId.value = meta.id
  emit('update:modelValue', true)
  void nextTick(() => syncView())
  void loadTab(meta)
}

function activate(id: number): void {
  activeId.value = id
  minimized.value = false
  void nextTick(() => {
    syncView()
    view?.requestMeasure()
  })
}

/** 未保存保护：3 秒内第二次调用同一 Tab 才放行。 */
function armDiscard(id: number): boolean {
  if (armedTabId.value === id) {
    armedTabId.value = 0
    return true
  }
  armedTabId.value = id
  toast.info('有未保存修改', '3 秒内再点一次将丢弃修改')
  window.setTimeout(() => {
    if (armedTabId.value === id) armedTabId.value = 0
  }, 3000)
  return false
}

function closeTab(id: number): void {
  const meta = tabs.value.find((t) => t.id === id)
  if (!meta) return
  if (meta.dirty && !armDiscard(id)) return
  if (viewTabId === id) viewTabId = 0
  states.delete(id)
  initials.delete(id)
  hexData.delete(id)
  tabs.value = tabs.value.filter((t) => t.id !== id)
  if (tabs.value.length === 0) {
    emit('update:modelValue', false)
    return
  }
  if (activeId.value === id) activate(tabs.value[tabs.value.length - 1]!.id)
  hexTick.value++
}

// ---- 保存 / 重载 / 关闭 ----
async function save(): Promise<void> {
  const meta = active.value
  if (!meta || meta.mode !== 'text' || meta.loading || busy.value) return
  if (view && viewTabId === meta.id) states.set(meta.id, view.state)
  const st = states.get(meta.id)
  if (!st) return
  const text = st.doc.toString()
  if (text === (initials.get(meta.id) ?? '')) {
    toast.info('没有需要保存的修改')
    return
  }
  busy.value = true
  saveTid.value = beginTransfer('save')
  try {
    const res = await api.saveFile(props.card, meta.path, text, saveTid.value)
    if (!res.success) throw new Error(res.message || '保存失败')
    initials.set(meta.id, text)
    meta.dirty = false
    meta.size = new TextEncoder().encode(text).length
    toast.ok('已保存', meta.path)
    emit('saved')
  } catch (e) {
    toast.err('保存失败', msg(e))
  } finally {
    busy.value = false
    saveTid.value = ''
  }
}

async function reload(): Promise<void> {
  const meta = active.value
  if (!meta || meta.loading) return
  if (meta.dirty && !armDiscard(meta.id)) return
  await loadTab(meta)
}

/** 关闭当前 Tab（保留其他 Tab）。 */
function closeActive(): void {
  if (active.value) closeTab(active.value.id)
}

function closeAll(): void {
  view?.destroy()
  view = null
  viewTabId = 0
  states.clear()
  initials.clear()
  hexData.clear()
  tabs.value = []
  activeId.value = 0
}

/** 关闭整个文件窗口；有未保存修改时需 3 秒内再点一次确认。 */
const armedWindowClose = ref(false)

function closeWindow(): void {
  if (tabs.value.some((t) => t.dirty) && !armedWindowClose.value) {
    armedWindowClose.value = true
    toast.info(t('editor.dirtyTitle'), t('editor.dirtyBody'))
    window.setTimeout(() => {
      armedWindowClose.value = false
    }, 3000)
    return
  }
  armedWindowClose.value = false
  minimized.value = false
  closeAll()
  emit('update:modelValue', false)
}

/** 最小化：保留所有 Tab 与编辑状态，右下角显示恢复条。 */
function minimizeWindow(): void {
  resizeCleanup?.()
  minimized.value = true
}

function restoreWindow(): void {
  if (!minimized.value) return
  minimized.value = false
  void nextTick(() => {
    clampFloat()
    syncView()
    view?.requestMeasure()
  })
}

// ---- 主题跟随 ----
let themeObserver: MutationObserver | null = null

watch(
  () => props.modelValue,
  (open) => {
    if (open) {
      themeObserver?.disconnect()
      themeObserver = new MutationObserver(() => applyTheme())
      themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] })
      if (!viewportResizeBound) {
        window.addEventListener('resize', onViewportResize)
        viewportResizeBound = true
      }
      void nextTick(() => {
        initFloat()
        syncView()
      })
    } else {
      resizeCleanup?.()
      if (viewportResizeBound) {
        window.removeEventListener('resize', onViewportResize)
        viewportResizeBound = false
      }
      themeObserver?.disconnect()
      themeObserver = null
      minimized.value = false
      maximized.value = false
      closeAll()
    }
  },
)

onBeforeUnmount(() => {
  resizeCleanup?.()
  if (viewportResizeBound) {
    window.removeEventListener('resize', onViewportResize)
    viewportResizeBound = false
  }
  themeObserver?.disconnect()
  closeAll()
})

defineExpose({ open })

const baseName = (p: string): string => {
  const norm = p.replace(/\\/g, '/')
  const i = norm.lastIndexOf('/')
  return i < 0 ? norm : norm.slice(i + 1)
}
</script>

<template>
  <Transition name="drawer">
    <div
      v-if="modelValue"
      ref="drawerRef"
      class="absolute z-30 flex flex-col overflow-hidden rounded-lg border border-line bg-surface shadow-pop"
      :class="minimized && 'hidden'"
      :style="floatStyle"
    >
      <!-- Tab 栏 -->
      <div
        class="flex h-9 shrink-0 cursor-move items-end gap-0 overflow-x-auto border-b border-line bg-app/40 px-1 pt-1"
        @pointerdown="startFloatDrag"
      >
        <button
          v-for="t in tabs"
          :key="t.id"
          class="group flex h-8 max-w-[220px] shrink-0 items-center gap-1.5 rounded-t-md border border-b-0 px-2 text-[11.5px] transition-colors"
          :class="
            t.id === activeId
              ? 'border-line bg-surface text-ink'
              : 'border-transparent text-ink-3 hover:bg-hover hover:text-ink-2'
          "
          @click="activate(t.id)"
          @mousedown.middle.prevent="closeTab(t.id)"
        >
          <Eye v-if="t.mode === 'hex'" class="size-3 shrink-0 opacity-70" />
          <FileCode2 v-else class="size-3 shrink-0 opacity-70" />
          <span class="truncate" :title="t.path">{{ baseName(t.path) }}</span>
          <span v-if="t.dirty" class="size-1.5 shrink-0 rounded-full bg-warn" title="未保存" />
          <span
            class="grid size-4 shrink-0 place-items-center rounded text-ink-3 opacity-0 hover:bg-active hover:text-ink group-hover:opacity-100"
            :class="t.id === activeId && 'opacity-70'"
            @click.stop="closeTab(t.id)"
          >
            <X class="size-3" />
          </span>
        </button>
        <span class="flex-1" />
      </div>

      <!-- 当前 Tab 工具行（空白处拖动可移动整个窗口） -->
      <header
        class="flex h-9 shrink-0 cursor-move items-center gap-2 border-b border-line px-3 select-none"
        :title="t('editor.dragHint')"
        @pointerdown="startFloatDrag"
      >
        <GripHorizontal class="size-3.5 shrink-0 text-ink-3" />
        <span class="min-w-0 flex-1 truncate font-mono text-[12px] text-ink" :title="active?.path">
          {{ active?.path ?? '' }}
        </span>
        <span v-if="active?.loading" class="shrink-0 text-[11px] text-ink-3">加载中…</span>
        <span v-else-if="active && !active.error" class="nums shrink-0 text-[11px] text-ink-3">
          {{ active.encoding }} · {{ formatBytes(active.size) }}
        </span>
        <Tip label="重新加载">
          <IconBtn size="sm" :disabled="!active || active.loading" @click="reload">
            <RefreshCw class="size-3.5" :class="active?.loading && 'anim-spin'" />
          </IconBtn>
        </Tip>
        <!-- FM17：查找按钮 + 自动换行开关（仅文本模式） -->
        <Tip v-if="active?.mode === 'text'" :label="t('editor.find')">
          <Btn variant="ghost" size="sm" :disabled="!active || active.loading" @click="openFind">
            <Search class="size-3.5" />{{ t('editor.findShort') }}
          </Btn>
        </Tip>
        <Tip v-if="active?.mode === 'text'" :label="wrapEnabled ? t('editor.wrapOff') : t('editor.wrapOn')">
          <IconBtn
            size="sm"
            :class="wrapEnabled && 'text-accent'"
            :disabled="!active || active.loading"
            @click="toggleWrap"
          >
            <WrapText class="size-3.5" />
          </IconBtn>
        </Tip>
        <!-- FM15：HEX 全量复制（对齐 Java HexViewerWindow 的 TextArea 全选复制） -->
        <Tip v-if="active?.mode === 'hex'" :label="t('editor.hexCopyAll')">
          <IconBtn size="sm" :disabled="!activeHex.bytes.length" @click="copyHexAll">
            <Copy class="size-3.5" />
          </IconBtn>
        </Tip>
        <MiniBar v-if="saveInfo" :info="saveInfo" />
        <Btn
          v-if="active?.mode === 'text'"
          variant="primary"
          size="sm"
          :disabled="!active?.dirty"
          :loading="busy"
          @click="save"
        >
          保存
        </Btn>
        <Tip :label="t('window.maximise')">
          <IconBtn size="sm" @click="toggleMaximize">
            <Minimize2 v-if="maximized" class="size-3.5" />
            <Maximize2 v-else class="size-3.5" />
          </IconBtn>
        </Tip>
        <Tip :label="t('editor.minimize')">
          <IconBtn size="sm" @click="minimizeWindow"><Minus class="size-3.5" /></IconBtn>
        </Tip>
        <Tip :label="t('editor.closeWindow')">
          <IconBtn size="sm" @click="closeWindow"><X class="size-3.5" /></IconBtn>
        </Tip>
      </header>

      <!-- 内容 -->
      <div v-if="active?.error" class="grid min-h-0 flex-1 place-items-center p-6">
        <div class="max-w-[70%] text-center text-[12.5px] text-danger">{{ active.error }}</div>
      </div>

      <template v-else>
        <div
          ref="editorHost"
          class="min-h-0 flex-1 overflow-hidden"
          :class="active?.mode !== 'text' && 'hidden'"
        />
        <template v-if="active?.mode === 'hex'">
          <div v-if="activeHex.truncated" class="shrink-0 border-b border-line bg-warn/8 px-3 py-1 text-[11px] text-warn">
            文件较大，仅显示前 {{ formatBytes(hexLimit) }}（共 {{ formatBytes(active?.size ?? 0) }}）
          </div>
          <div ref="hexScroll" class="min-h-0 flex-1 overflow-auto px-3 py-2">
            <div
              class="relative font-mono text-[11px] leading-5 whitespace-pre"
              :style="{ height: `${hexTotalSize}px`, minWidth: 'max-content' }"
            >
              <div
                v-for="row in hexVirtualRows"
                :key="String(row.key)"
                class="absolute left-0 flex gap-4"
                :style="{ top: '0', transform: `translateY(${row.start}px)`, height: '20px' }"
              >
                <span class="text-ink-3">{{ hexRows[row.index]?.off }}</span>
                <span class="text-ink-2">{{ hexRows[row.index]?.hex }}</span>
                <span class="text-accent/80">{{ hexRows[row.index]?.ascii }}</span>
              </div>
            </div>
          </div>
        </template>
      </template>

      <!-- 右下角缩放柄 -->
      <div
        v-if="!maximized"
        class="absolute right-0 bottom-0 z-40 flex size-5 cursor-nwse-resize items-end justify-end p-0.5 text-ink-3/70 transition-colors hover:text-ink"
        :title="t('editor.resizeHint')"
        @pointerdown="startFloatResize"
        @dblclick.stop="resetFloat"
      >
        <MoveDiagonal class="size-3.5" />
      </div>
    </div>
  </Transition>

  <!-- 最小化恢复条：显示当前文件 + Tab 数，点一下恢复，X 仍是完整关闭 -->
  <Transition name="drawer">
    <div
      v-if="modelValue && minimized"
      class="absolute right-2 bottom-2 z-30 flex h-8 max-w-[320px] items-center gap-1 rounded-lg border border-line bg-elevated py-0.5 pr-1 pl-2 shadow-pop"
    >
      <FileCode2 class="size-3.5 shrink-0 text-accent/80" />
      <button
        class="flex min-w-0 flex-1 items-center gap-1.5 rounded px-1 py-0.5 text-left transition-colors hover:bg-hover"
        :title="t('editor.restore')"
        @click="restoreWindow"
      >
        <span class="truncate text-[11.5px] font-medium text-ink">
          {{ active ? baseName(active.path) : t('editor.minimized') }}
        </span>
        <span class="shrink-0 rounded border border-line bg-app px-1 text-[10px] text-ink-3">
          {{ tabs.length }}
        </span>
      </button>
      <IconBtn size="sm" :title="t('editor.restore')" @click="restoreWindow">
        <Maximize2 class="size-3.5" />
      </IconBtn>
      <IconBtn size="sm" :title="t('editor.closeWindow')" @click="closeWindow">
        <X class="size-3.5" />
      </IconBtn>
    </div>
  </Transition>
</template>

<style scoped>
/* CodeMirror 查找面板：默认是浅色面板，放到抽屉顶部后跟随应用主题，避免暗色下突兀。
   注意 baseTheme 的选择器是 .cm-panel.cm-search，这里必须同权重以上才能压住
   它给 input/button/label 的默认 margin（否则查找条会高低不齐、换行错位）。 */
:deep(.cm-panels) {
  background: var(--color-app);
  color: var(--color-ink);
  border-color: var(--color-line);
}
:deep(.cm-panels.cm-panels-top) {
  border-bottom: 1px solid var(--color-line);
}
:deep(.cm-panel.cm-search) {
  position: relative;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  column-gap: 6px;
  row-gap: 0;
  padding: 6px 32px 6px 8px;
  font-size: 11px;
}
:deep(.cm-panel.cm-search input),
:deep(.cm-panel.cm-search button),
:deep(.cm-panel.cm-search label) {
  margin: 0;
  font: inherit;
}
/* 第一行：搜索框 + next/prev/all + 三个复选项；br 只负责换行，不占高度。 */
:deep(.cm-panel.cm-search br) {
  flex: 0 0 100%;
  height: 0;
  margin: 0;
}
:deep(.cm-panel.cm-search br + input) {
  margin-top: 6px;
}
:deep(.cm-panel.cm-search input[type='text']),
:deep(.cm-panel.cm-search input:not([type])) {
  flex: 1 1 150px;
  min-width: 100px;
}
:deep(.cm-panel.cm-search input.cm-textfield) {
  height: 24px;
  border: 1px solid var(--color-line);
  border-radius: 5px;
  background: var(--color-surface);
  color: var(--color-ink);
  padding: 0 7px;
  outline: none;
}
:deep(.cm-panel.cm-search input.cm-textfield::placeholder) {
  color: var(--color-ink-3);
}
:deep(.cm-panel.cm-search input.cm-textfield:focus) {
  border-color: color-mix(in srgb, var(--color-accent) 45%, transparent);
}
:deep(.cm-panel.cm-search button) {
  flex: 0 0 auto;
  height: 24px;
  border: 1px solid var(--color-line);
  border-radius: 5px;
  background: var(--color-surface);
  color: var(--color-ink-2);
  padding: 0 8px;
  font-size: 11px;
  line-height: 1;
  white-space: nowrap;
}
:deep(.cm-panel.cm-search button:hover) {
  background: var(--color-hover);
  color: var(--color-ink);
}
:deep(.cm-panel.cm-search .cm-button) {
  background-image: none;
}
:deep(.cm-panel.cm-search label) {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 24px;
  color: var(--color-ink-2);
  font-size: 11px;
  white-space: nowrap;
}
:deep(.cm-panel.cm-search input[type='checkbox']) {
  width: 13px;
  height: 13px;
  margin: 0;
  accent-color: var(--color-accent);
}
/* 关闭按钮默认绝对定位在右上角；同步成小图标按钮，避免压住输入框。 */
:deep(.cm-panel.cm-search [name='close']) {
  position: absolute;
  top: 6px;
  right: 6px;
  display: grid;
  width: 20px;
  height: 20px;
  padding: 0;
  place-items: center;
  border: 0;
  border-radius: 4px;
  background: transparent;
  color: var(--color-ink-3);
  font-size: 14px;
  line-height: 1;
}
:deep(.cm-panel.cm-search [name='close']:hover) {
  background: var(--color-hover);
  color: var(--color-ink);
}

.drawer-enter-active,
.drawer-leave-active {
  transition: transform 160ms var(--ease-out-soft, cubic-bezier(0.22, 1, 0.36, 1));
}
.drawer-enter-from,
.drawer-leave-to {
  transform: translateX(24px);
  opacity: 0.4;
}
</style>
