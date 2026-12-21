<script setup lang="ts">
/**
 * Linux 服务版本机终端：右上角图标打开，运行 aspartame 的主机上的交互式 shell。
 * 默认关闭，需在启动时加 --enable-local-terminal；服务端未开启时入口不显示。
 */
import { ClipboardPaste, Copy, SquareTerminal } from '@lucide/vue'
import { FitAddon } from '@xterm/addon-fit'
import { Terminal as XTerm } from '@xterm/xterm'
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'

import '@xterm/xterm/css/xterm.css'

import { addMiniWindow, removeMiniWindow } from '../composables/useMiniWindow'
import { copyText, readClipboardText } from '../lib/clipboard'
import { t } from '../lib/i18n'
import { localTerminalOpen } from '../store'
import WindowControls from './WindowControls.vue'

const open = computed(() => localTerminalOpen.value)
const hostEl = ref<HTMLDivElement | null>(null)
const user = ref('')
const cwd = ref('')
const shell = ref('')
const status = ref<'idle' | 'open' | 'closed'>('idle')
const minimized = ref(false)
const maximized = ref(false)

const boxStyle = computed(() =>
  maximized.value
    ? { left: '12px', top: '12px', right: '12px', bottom: '12px', width: 'auto', height: 'auto', maxWidth: 'none' }
    : undefined,
)

function minimizeWindow(): void {
  minimized.value = true
  addMiniWindow({
    id: 'local-terminal',
    title: t('topbar.localTerminal'),
    icon: SquareTerminal,
    restore: () => {
      removeMiniWindow('local-terminal')
      minimized.value = false
      void nextTick(() => fitNow())
    },
    close: () => {
      removeMiniWindow('local-terminal')
      close()
    },
  })
}

function toggleMaximize(): void {
  maximized.value = !maximized.value
  void nextTick(() => fitNow())
}

let term: XTerm | null = null
let fit: FitAddon | null = null
let ws: WebSocket | null = null
let ro: ResizeObserver | null = null
let mo: MutationObserver | null = null

function cssVar(name: string, fallback: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback
}

function termTheme(): Record<string, string> {
  const fg = cssVar('--t-term-ink', '#e8e4da')
  return {
    background: cssVar('--t-term', '#1c1b19'),
    foreground: fg,
    cursor: fg,
    selectionBackground: 'rgba(217,119,87,0.30)',
  }
}

function fitNow(): void {
  try {
    fit?.fit()
  } catch {
    /* 容器尚未布局 */
  }
}

function connect(): void {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  ws = new WebSocket(`${proto}//${window.location.host}/api/ws/local-terminal`)
  ws.binaryType = 'arraybuffer'
  ws.onopen = () => {
    status.value = 'open'
    fitNow()
  }
  ws.onmessage = (ev) => {
    if (typeof ev.data === 'string') {
      try {
        const m = JSON.parse(ev.data) as {
          type?: string
          message?: string
          user?: string
          cwd?: string
          shell?: string
        }
        if (m.type === 'ready') {
          user.value = m.user ?? ''
          cwd.value = m.cwd ?? ''
          shell.value = m.shell ?? ''
          fitNow()
        } else if (m.type === 'error') {
          term?.write(`\r\n\x1b[31m${m.message ?? t('localterm.error')}\x1b[0m\r\n`)
        }
      } catch {
        /* 非 JSON 文本帧忽略 */
      }
      return
    }
    term?.write(new Uint8Array(ev.data as ArrayBuffer))
  }
  ws.onclose = () => {
    status.value = 'closed'
    term?.write(`\r\n\x1b[2m${t('localterm.disconnected')}\x1b[0m\r\n`)
  }
}

async function start(): Promise<void> {
  await nextTick()
  const el = hostEl.value
  if (!el) return
  status.value = 'idle'
  term = new XTerm({
    convertEol: false,
    cursorBlink: true,
    fontSize: 12,
    fontFamily: cssVar('--font-mono', 'JetBrains Mono, ui-monospace, monospace'),
    lineHeight: 1.35,
    scrollback: 5000,
    theme: termTheme(),
  })
  fit = new FitAddon()
  term.loadAddon(fit)
  term.open(el)
  term.focus()
  fitNow()
  window.setTimeout(fitNow, 30)
  ro = new ResizeObserver(() => fitNow())
  ro.observe(el)
  mo = new MutationObserver(() => {
    if (term) term.options.theme = termTheme()
  })
  mo.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] })
  term.onData((d) => {
    if (ws?.readyState === WebSocket.OPEN) ws.send(new TextEncoder().encode(d))
  })
  term.attachCustomKeyEventHandler((ev) => {
    if (ev.type !== 'keydown') return true
    const mod = ev.ctrlKey || ev.metaKey
    if (!mod) return true
    const key = ev.key.toLowerCase()
    if ((ev.shiftKey && key === 'c') || (!ev.shiftKey && !ev.altKey && key === 'c' && term?.hasSelection())) {
      if (term?.hasSelection()) void copySelection()
      return false
    }
    if (ev.shiftKey && key === 'v') {
      void pasteFromClipboard()
      return false
    }
    return true
  })
  term.onResize(({ cols, rows }) => {
    if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'resize', cols, rows }))
  })
  connect()
}

function bufferText(): string {
  if (!term) return ''
  const buf = term.buffer.active
  const lines: string[] = []
  for (let i = 0; i < buf.length; i++) lines.push(buf.getLine(i)?.translateToString(true) ?? '')
  while (lines.length > 0 && lines[lines.length - 1] === '') lines.pop()
  return lines.join('\n')
}

async function copySelection(): Promise<void> {
  if (!term) return
  const sel = term.getSelection()
  const text = sel || bufferText()
  if (text && (await copyText(text))) term.focus()
}

async function pasteFromClipboard(): Promise<void> {
  if (!term) return
  const text = await readClipboardText()
  if (text) term.paste(text)
  term.focus()
}

function stop(): void {
  ro?.disconnect()
  ro = null
  mo?.disconnect()
  mo = null
  try {
    ws?.close()
  } catch {
    /* ignore */
  }
  ws = null
  term?.dispose()
  term = null
  fit = null
  user.value = ''
  cwd.value = ''
  shell.value = ''
  status.value = 'idle'
}

function close(): void {
  localTerminalOpen.value = false
}

watch(open, (v) => {
  if (v) {
    void start()
    return
  }
  stop()
  removeMiniWindow('local-terminal')
  minimized.value = false
  maximized.value = false
})

onBeforeUnmount(() => {
  removeMiniWindow('local-terminal')
  stop()
})
</script>

<template>
  <div
    v-if="open"
    v-show="!minimized"
    class="fixed right-3 bottom-8 z-40 flex h-[420px] w-[760px] max-w-[calc(100vw-24px)] flex-col overflow-hidden rounded-lg border border-line bg-app shadow-2xl"
    :style="boxStyle"
  >
    <div class="flex h-9 shrink-0 items-center gap-2 border-b border-line px-3">
      <SquareTerminal class="size-3.5 text-ink-3" />
      <span class="text-[12px] font-medium">{{ t('topbar.localTerminal') }}</span>
      <span v-if="user || shell" class="font-mono text-[10.5px] text-ink-3">
        {{ user }}{{ shell ? ` · ${shell}` : '' }}
      </span>
      <span class="min-w-0 flex-1 truncate text-right font-mono text-[11px] text-ink-3" :title="cwd">
        {{ cwd }}
      </span>
      <button class="rounded p-1 text-ink-3 hover:bg-hover hover:text-ink" :title="t('term.copyTip')" @click="copySelection">
        <Copy class="size-3.5" />
      </button>
      <button class="rounded p-1 text-ink-3 hover:bg-hover hover:text-ink" :title="t('term.pasteTip')" @click="pasteFromClipboard">
        <ClipboardPaste class="size-3.5" />
      </button>
      <WindowControls
        :maximized="maximized"
        @minimize="minimizeWindow"
        @maximize="toggleMaximize"
        @close="close"
      />
    </div>
    <div ref="hostEl" class="min-h-0 flex-1 bg-term p-1.5" />
  </div>
</template>
