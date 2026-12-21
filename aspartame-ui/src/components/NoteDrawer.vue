<script setup lang="ts">
/**
 * 右上角全局 Markdown 笔记：CodeMirror 编辑 + 实时预览，防抖自动保存到服务端
 * （app_kv 的 global_note_v1），关闭/卸载前会把未落盘内容补存一次。
 */
import { basicSetup } from 'codemirror'
import { Compartment, EditorState } from '@codemirror/state'
import { EditorView, keymap, placeholder } from '@codemirror/view'
import { oneDark } from '@codemirror/theme-one-dark'
import DOMPurify from 'dompurify'
import { marked } from 'marked'
import {
  AlertTriangle,
  Check,
  Download,
  Eye,
  EyeOff,
  GripHorizontal,
  LoaderCircle,
  Maximize2,
  Minimize2,
  Minus,
  MoveDiagonal,
  NotebookPen,
  Save,
  X,
} from '@lucide/vue'
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'

import { useToast } from '../composables/useToast'
import { useTheme } from '../composables/useTheme'
import { addMiniWindow, removeMiniWindow } from '../composables/useMiniWindow'
import { api } from '../lib/api'
import { t } from '../lib/i18n'
import { saveTextLocally } from '../lib/saveLocal'
import { noteMinimized, noteOpen } from '../store'
import Badge from './ui/Badge.vue'
import Btn from './ui/Btn.vue'
import IconBtn from './ui/IconBtn.vue'

const { theme } = useTheme()
marked.setOptions({ gfm: true, breaks: true })
DOMPurify.addHook('afterSanitizeAttributes', (node) => {
  if (node.nodeType === 1) {
    const el = node as Element
    if (el.tagName === 'A') {
      el.setAttribute('target', '_blank')
      el.setAttribute('rel', 'noopener noreferrer')
    }
  }
})

const toast = useToast()
const editorHost = ref<HTMLElement | null>(null)
const note = ref('')
const loading = ref(true)
const loadError = ref('')
const saveState = ref<'idle' | 'saving' | 'saved' | 'error'>('idle')
const savedAt = ref('')
const dirty = ref(false)

let view: EditorView | null = null
let saveTimer: number | undefined
let destroyed = false
const themeComp = new Compartment()

// ---- 浮动窗口：标题栏拖动移动、边缘/角落缩放、双击缩放柄复位（布局持久化）----
const LAYOUT_KEY = 'asp.noteFloatLayout'
const PREVIEW_KEY = 'asp.notePreviewOpen'
const MIN_W = 420
const MIN_H = 260
const MARGIN = 12
const float = reactive({ x: 0, y: 0, w: 0, h: 0, ready: false })
let pointerCleanup: (() => void) | null = null

function readPreviewPref(): boolean {
  try {
    return localStorage.getItem(PREVIEW_KEY) !== '0'
  } catch {
    return true
  }
}

const previewOpen = ref(readPreviewPref())

watch(previewOpen, (v) => {
  try {
    localStorage.setItem(PREVIEW_KEY, v ? '1' : '0')
  } catch {
    /* 隐私模式/无 localStorage 时忽略 */
  }
})

// 最小化：只隐藏窗口（编辑器实例与自动保存保持），登记到底部恢复条。
const maximized = ref(false)

function registerMiniWindow(): void {
  addMiniWindow({
    id: 'note-window',
    title: t('note.title'),
    icon: NotebookPen,
    restore: () => {
      removeMiniWindow('note-window')
      noteMinimized.value = false
      void nextTick(() => {
        clampFloat()
        view?.requestMeasure()
      })
    },
    close: () => {
      removeMiniWindow('note-window')
      void close()
    },
  })
}

function minimizeWindow(): void {
  pointerCleanup?.()
  noteMinimized.value = true
  registerMiniWindow()
}

function toggleMaximize(): void {
  maximized.value = !maximized.value
  void nextTick(() => view?.requestMeasure())
}

interface NoteLayout {
  x: number
  y: number
  w: number
  h: number
}

const clampNum = (v: number, min: number, max: number): number => Math.min(max, Math.max(min, v))

function readLayout(): Partial<NoteLayout> | null {
  try {
    const raw = localStorage.getItem(LAYOUT_KEY)
    if (!raw) return null
    const v = JSON.parse(raw) as Partial<NoteLayout>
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

/** 首次打开/窗口尺寸变化时，把窗口限制在可视区域内。 */
function initFloat(): void {
  const vw = window.innerWidth
  const vh = window.innerHeight
  const saved = readLayout()
  const maxW = Math.max(320, vw - MARGIN * 2)
  const maxH = Math.max(220, vh - MARGIN * 2)
  const defW = Math.min(680, vw - MARGIN * 2)
  const defH = vh - 44 - MARGIN * 2
  float.w = clampNum(Math.round(saved?.w ?? defW), Math.min(MIN_W, maxW), maxW)
  float.h = clampNum(Math.round(saved?.h ?? defH), Math.min(MIN_H, maxH), maxH)
  float.x = clampNum(
    Math.round(saved?.x ?? vw - float.w - MARGIN),
    MARGIN,
    Math.max(MARGIN, vw - float.w - MARGIN),
  )
  float.y = clampNum(
    Math.round(saved?.y ?? 44 + MARGIN),
    MARGIN,
    Math.max(MARGIN, vh - float.h - MARGIN),
  )
  float.ready = true
}

const floatStyle = computed(() => {
  if (maximized.value) {
    return { left: '8px', top: '8px', right: '8px', bottom: '8px', width: 'auto', height: 'auto' }
  }
  if (!float.ready) {
    // 首帧兜底（initFloat 之前）：保持原来的右侧抽屉观感
    return { right: `${MARGIN}px`, top: '44px', bottom: `${MARGIN}px`, width: 'min(680px, 94vw)' }
  }
  return {
    left: `${float.x}px`,
    top: `${float.y}px`,
    width: `${float.w}px`,
    height: `${float.h}px`,
  }
})

function clampFloat(): void {
  if (!float.ready) return
  const vw = window.innerWidth
  const vh = window.innerHeight
  const maxW = Math.max(320, vw - MARGIN * 2)
  const maxH = Math.max(220, vh - MARGIN * 2)
  float.w = clampNum(float.w, Math.min(MIN_W, maxW), maxW)
  float.h = clampNum(float.h, Math.min(MIN_H, maxH), maxH)
  float.x = clampNum(float.x, MARGIN, Math.max(MARGIN, vw - float.w - MARGIN))
  float.y = clampNum(float.y, MARGIN, Math.max(MARGIN, vh - float.h - MARGIN))
}

function resetFloat(): void {
  try {
    localStorage.removeItem(LAYOUT_KEY)
  } catch {
    /* ignore */
  }
  float.ready = false
  void nextTick(() => initFloat())
}

/** 统一的 pointer 拖动收尾（移动 / 缩放共用）。 */
function beginPointer(ev: PointerEvent, cursor: string, onMove: (e: PointerEvent) => void): void {
  ev.preventDefault()
  pointerCleanup?.()
  const move = (e: PointerEvent): void => onMove(e)
  const up = (): void => {
    pointerCleanup?.()
    persistLayout()
  }
  pointerCleanup = () => {
    window.removeEventListener('pointermove', move)
    window.removeEventListener('pointerup', up)
    window.removeEventListener('pointercancel', up)
    document.body.style.cursor = ''
    document.body.style.userSelect = ''
    pointerCleanup = null
  }
  document.body.style.cursor = cursor
  document.body.style.userSelect = 'none'
  window.addEventListener('pointermove', move)
  window.addEventListener('pointerup', up)
  window.addEventListener('pointercancel', up)
}

/** 拖动标题栏移动整个窗口；按钮/输入框等交互元素上按下时不启动拖动。 */
function startFloatDrag(ev: PointerEvent): void {
  if (ev.button !== 0 || !float.ready || maximized.value) return
  const target = ev.target as HTMLElement | null
  if (target?.closest('button, input, textarea, select, a, [contenteditable="true"], .cm-editor')) return
  const sx = ev.clientX
  const sy = ev.clientY
  const ox = float.x
  const oy = float.y
  beginPointer(ev, 'move', (e) => {
    float.x = clampNum(ox + e.clientX - sx, MARGIN, Math.max(MARGIN, window.innerWidth - float.w - MARGIN))
    float.y = clampNum(oy + e.clientY - sy, MARGIN, Math.max(MARGIN, window.innerHeight - float.h - MARGIN))
  })
}

type ResizeDir = 'w' | 'e' | 's' | 'sw' | 'se'
const RESIZE_CURSORS: Record<ResizeDir, string> = {
  w: 'w-resize',
  e: 'e-resize',
  s: 's-resize',
  sw: 'sw-resize',
  se: 'se-resize',
}

function startFloatResize(ev: PointerEvent, dir: ResizeDir): void {
  if (ev.button !== 0 || !float.ready || maximized.value) return
  ev.stopPropagation()
  const vw = window.innerWidth
  const vh = window.innerHeight
  const sx = ev.clientX
  const sy = ev.clientY
  const { x: ox, y: oy, w: ow, h: oh } = float
  const minW = Math.min(MIN_W, vw - MARGIN * 2)
  const minH = Math.min(MIN_H, vh - MARGIN * 2)
  beginPointer(ev, RESIZE_CURSORS[dir], (e) => {
    const dx = e.clientX - sx
    const dy = e.clientY - sy
    if (dir === 'w' || dir === 'sw') {
      const nx = clampNum(ox + dx, MARGIN, Math.max(MARGIN, ox + ow - minW))
      float.x = nx
      float.w = ox + ow - nx
    } else if (dir === 'e' || dir === 'se') {
      float.w = clampNum(ow + dx, minW, Math.max(minW, vw - ox - MARGIN))
    }
    if (dir === 's' || dir === 'sw' || dir === 'se') {
      float.h = clampNum(oh + dy, minH, Math.max(minH, vh - oy - MARGIN))
    }
  })
}

function onViewportResize(): void {
  clampFloat()
}

const chars = computed(() => note.value.length)
const rendered = computed(() => {
  if (!note.value.trim()) return ''
  try {
    return DOMPurify.sanitize(marked.parse(note.value, { async: false }) as string)
  } catch {
    return ''
  }
})

function formatTime(iso?: string): string {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`
}

function statusText(): string {
  if (loading.value) return t('note.loading')
  switch (saveState.value) {
    case 'saving':
      return t('note.saving')
    case 'saved':
      return savedAt.value ? t('note.savedAt', { time: savedAt.value }) : t('note.saved')
    case 'error':
      return t('note.saveFailed')
    default:
      return dirty.value ? t('note.unsaved') : t('note.saved')
  }
}

async function mountEditor(): Promise<void> {
  if (!editorHost.value || destroyed) return
  const { markdown } = await import('@codemirror/lang-markdown')
  if (!editorHost.value || destroyed) return
  view?.destroy()
  view = new EditorView({
    state: EditorState.create({
      doc: note.value,
      extensions: [
        basicSetup,
        markdown(),
        EditorView.lineWrapping,
        placeholder(t('note.placeholder')),
        keymap.of([
          {
            key: 'Mod-s',
            preventDefault: true,
            run: () => {
              void flushSave()
              return true
            },
          },
        ]),
        themeComp.of(theme.value === 'dark' ? oneDark : []),
        EditorView.theme({
          '&': { height: '100%', fontSize: '12.5px' },
          '.cm-scroller': { fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace' },
          '.cm-content': { padding: '12px 4px' },
        }),
        EditorView.updateListener.of((u) => {
          if (!u.docChanged) return
          note.value = u.state.doc.toString()
          scheduleSave()
        }),
      ],
    }),
    parent: editorHost.value,
  })
  view.focus()
}

function exportNote(): void {
  if (!note.value.trim()) return
  const d = new Date()
  const p = (n: number) => String(n).padStart(2, '0')
  const stamp = `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}`
  void saveTextLocally(`note-${stamp}.md`, note.value)
}

async function loadNote(): Promise<void> {
  loading.value = true
  loadError.value = ''
  try {
    const r = await api.getNote()
    if (destroyed) return
    note.value = r.markdown ?? ''
    savedAt.value = formatTime(r.updatedAt)
    saveState.value = 'saved'
    dirty.value = false
  } catch (e) {
    loadError.value = e instanceof Error ? e.message : String(e)
    saveState.value = 'error'
  } finally {
    loading.value = false
    await nextTick()
    void mountEditor()
  }
}

async function retryLoad(): Promise<void> {
  if (dirty.value && note.value.trim() !== '') {
    toast.info(t('note.loadFailed'), t('note.unsaved'))
    return
  }
  await loadNote()
}

function scheduleSave(): void {
  dirty.value = true
  if (saveState.value !== 'saving') saveState.value = 'idle'
  if (saveTimer) window.clearTimeout(saveTimer)
  saveTimer = window.setTimeout(() => {
    saveTimer = undefined
    void flushSave()
  }, 700)
}

async function flushSave(): Promise<boolean> {
  if (saveTimer) {
    window.clearTimeout(saveTimer)
    saveTimer = undefined
  }
  if (!dirty.value) {
    if (saveState.value !== 'saving') saveState.value = 'saved'
    return true
  }
  if (saveState.value === 'saving') return false
  const content = note.value
  saveState.value = 'saving'
  try {
    const r = await api.saveNote(content)
    if (!r.success) throw new Error(r.message || t('note.saveFailed'))
    savedAt.value = formatTime(r.updatedAt) || savedAt.value
    dirty.value = note.value !== content
    saveState.value = dirty.value ? 'idle' : 'saved'
    if (dirty.value) scheduleSave()
    return true
  } catch (e) {
    saveState.value = 'error'
    toast.err(t('note.saveFailed'), e instanceof Error ? e.message : String(e))
    return false
  }
}

async function close(): Promise<void> {
  if (dirty.value) {
    const ok = await flushSave()
    if (!ok) return
  }
  removeMiniWindow('note-window')
  noteMinimized.value = false
  noteOpen.value = false
}

watch(theme, (v) => {
  view?.dispatch({ effects: themeComp.reconfigure(v === 'dark' ? oneDark : []) })
})

onMounted(() => {
  initFloat()
  // 上次退出时是最小化状态：恢复成底部恢复条，不直接弹窗。
  if (noteMinimized.value) registerMiniWindow()
  window.addEventListener('resize', onViewportResize)
  void loadNote()
})

onBeforeUnmount(() => {
  destroyed = true
  removeMiniWindow('note-window')
  pointerCleanup?.()
  window.removeEventListener('resize', onViewportResize)
  if (saveTimer) window.clearTimeout(saveTimer)
  // 顶栏按钮直接切换 noteOpen 时组件会被卸载：尽力补存一次未落盘内容。
  if (dirty.value) void flushSave()
  persistLayout()
  view?.destroy()
  view = null
})
</script>

<template>
  <aside
    v-show="!noteMinimized"
    class="fixed z-30 flex flex-col overflow-hidden rounded-xl border border-line bg-app shadow-2xl"
    :style="floatStyle"
    aria-label="notes"
  >
    <header
      class="flex h-10 shrink-0 cursor-move touch-none items-center gap-2 border-b border-line px-3 select-none"
      :title="t('note.dragHint')"
      @pointerdown="startFloatDrag"
    >
      <GripHorizontal class="size-3.5 shrink-0 text-ink-3" />
      <NotebookPen class="size-3.5 shrink-0 text-ink-3" />
      <span class="text-[12px] font-medium">{{ t('note.title') }}</span>
      <Badge tone="muted">{{ t('note.markdown') }}</Badge>
      <span class="flex-1" />
      <span class="flex shrink-0 items-center gap-1 text-[10.5px] text-ink-3">
        <LoaderCircle v-if="saveState === 'saving' || loading" class="size-3 anim-spin text-accent" />
        <Check v-else-if="saveState === 'saved'" class="size-3 text-ok" />
        <AlertTriangle v-else-if="saveState === 'error'" class="size-3 text-danger" />
        {{ statusText() }}
      </span>
      <Btn variant="ghost" size="sm" :disabled="loading || !note.trim()" @click="exportNote">
        <Download class="size-3" />{{ t('note.export') }}
      </Btn>
      <Btn variant="ghost" size="sm" :disabled="loading" @click="flushSave">
        <Save class="size-3" />{{ t('note.saveNow') }}
      </Btn>
      <IconBtn
        :title="previewOpen ? t('note.previewHide') : t('note.previewShow')"
        :active="previewOpen"
        @click="previewOpen = !previewOpen"
      >
        <Eye v-if="previewOpen" class="size-4" />
        <EyeOff v-else class="size-4" />
      </IconBtn>
      <IconBtn :title="t('window.maximise')" @click="toggleMaximize">
        <Minimize2 v-if="maximized" class="size-4" />
        <Maximize2 v-else class="size-4" />
      </IconBtn>
      <IconBtn :title="t('note.minimize')" @click="minimizeWindow">
        <Minus class="size-4" />
      </IconBtn>
      <IconBtn :title="t('note.close')" @click="close">
        <X class="size-4" />
      </IconBtn>
    </header>

    <p v-if="loadError" class="flex shrink-0 items-center gap-2 border-b border-line bg-warn/10 px-3 py-1.5 text-[11px] text-warn">
      <AlertTriangle class="size-3 shrink-0" />
      <span class="min-w-0 flex-1 truncate">{{ t('note.loadFailed') }}: {{ loadError }}</span>
      <Btn variant="ghost" size="sm" @click="retryLoad">{{ t('note.retry') }}</Btn>
    </p>

    <div class="flex min-h-0 flex-1">
      <div ref="editorHost" class="h-full min-w-0 flex-1 overflow-hidden bg-surface" />

      <template v-if="previewOpen">
        <div class="hidden w-px shrink-0 bg-line sm:block" />

        <div class="hidden min-w-0 flex-1 flex-col overflow-hidden bg-app sm:flex">
          <div class="shrink-0 border-b border-line px-3 py-1.5 text-[10.5px] font-medium text-ink-3">
            {{ t('note.preview') }}
          </div>
          <div class="min-h-0 flex-1 overflow-auto p-4">
            <div v-if="!note.trim()" class="flex h-full items-center justify-center text-center text-[11.5px] text-ink-3">
              {{ t('note.emptyPreview') }}
            </div>
            <!-- eslint-disable-next-line vue/no-v-html -- DOMPurify.sanitize 之后的受控内容 -->
            <div v-else class="md-body" v-html="rendered" />
          </div>
        </div>
      </template>
    </div>

    <footer class="flex h-7 shrink-0 items-center gap-2 border-t border-line px-3 text-[10.5px] text-ink-3">
      <span>{{ t('note.chars', { n: chars }) }}</span>
      <span class="flex-1" />
      <span>{{ t('note.hint') }}</span>
    </footer>

    <!-- 窗口缩放柄：左边缘 / 下边缘 / 左下角 / 右下角（双击复位布局） -->
    <template v-if="!maximized">
      <div class="absolute inset-y-0 left-0 z-40 w-1 cursor-w-resize touch-none" @pointerdown="startFloatResize($event, 'w')" />
      <div class="absolute inset-x-0 bottom-0 z-40 h-1 cursor-s-resize touch-none" @pointerdown="startFloatResize($event, 's')" />
      <div
        class="absolute bottom-0 left-0 z-40 size-3.5 cursor-sw-resize touch-none"
        @pointerdown="startFloatResize($event, 'sw')"
        @dblclick.stop="resetFloat"
      />
      <div
        class="absolute right-0 bottom-0 z-40 flex size-5 cursor-se-resize touch-none items-end justify-end p-0.5 text-ink-3/70 transition-colors hover:text-ink"
        :title="t('note.resizeHint')"
        @pointerdown="startFloatResize($event, 'se')"
        @dblclick.stop="resetFloat"
      >
        <MoveDiagonal class="size-3.5" />
      </div>
    </template>
  </aside>

</template>

<style scoped>
.md-body {
  color: var(--color-ink);
  font-size: 12.5px;
  line-height: 1.7;
  overflow-wrap: anywhere;
}
.md-body :deep(h1),
.md-body :deep(h2),
.md-body :deep(h3),
.md-body :deep(h4) {
  margin: 1.1em 0 0.45em;
  font-weight: 600;
  line-height: 1.3;
  color: var(--color-ink);
}
.md-body :deep(h1) {
  font-size: 19px;
  padding-bottom: 6px;
  border-bottom: 1px solid var(--color-line);
}
.md-body :deep(h2) {
  font-size: 16px;
  padding-bottom: 4px;
  border-bottom: 1px solid var(--color-line);
}
.md-body :deep(h3) {
  font-size: 14px;
}
.md-body :deep(h4) {
  font-size: 13px;
}
.md-body :deep(p) {
  margin: 0.6em 0;
}
.md-body :deep(a) {
  color: var(--color-accent);
  text-decoration: underline;
  text-underline-offset: 2px;
}
.md-body :deep(ul),
.md-body :deep(ol) {
  margin: 0.5em 0;
  padding-left: 1.5em;
}
.md-body :deep(ul) {
  list-style: disc;
}
.md-body :deep(ol) {
  list-style: decimal;
}
.md-body :deep(li) {
  margin: 0.2em 0;
}
.md-body :deep(code) {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 11.5px;
  background: var(--color-hover);
  border: 1px solid var(--color-line);
  border-radius: 4px;
  padding: 0 4px;
}
.md-body :deep(pre) {
  margin: 0.7em 0;
  padding: 10px 12px;
  overflow: auto;
  background: var(--color-surface);
  border: 1px solid var(--color-line);
  border-radius: 6px;
}
.md-body :deep(pre code) {
  padding: 0;
  border: 0;
  background: transparent;
  font-size: 11.5px;
}
.md-body :deep(blockquote) {
  margin: 0.6em 0;
  padding: 2px 0 2px 10px;
  border-left: 3px solid var(--color-line-strong);
  color: var(--color-ink-2);
}
.md-body :deep(hr) {
  border: 0;
  border-top: 1px solid var(--color-line);
  margin: 1em 0;
}
.md-body :deep(table) {
  width: 100%;
  margin: 0.7em 0;
  border-collapse: collapse;
  font-size: 11.5px;
}
.md-body :deep(th),
.md-body :deep(td) {
  border: 1px solid var(--color-line);
  padding: 4px 8px;
  text-align: left;
  vertical-align: top;
}
.md-body :deep(th) {
  background: var(--color-hover);
  font-weight: 600;
}
.md-body :deep(img) {
  max-width: 100%;
}
.md-body :deep(input[type='checkbox']) {
  margin-right: 4px;
  vertical-align: middle;
}
</style>
