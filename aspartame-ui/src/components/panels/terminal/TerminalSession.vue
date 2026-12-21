<script setup lang="ts">
import { FitAddon } from '@xterm/addon-fit'
import { WebLinksAddon } from '@xterm/addon-web-links'
import { Terminal } from '@xterm/xterm'
import '@xterm/xterm/css/xterm.css'
import { Ban, ShieldAlert } from '@lucide/vue'
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'

import { useToast } from '../../../composables/useToast'
import { api, isOffline, termExecLocal } from '../../../lib/api'
import { copyText, readClipboardText } from '../../../lib/clipboard'
import { t } from '../../../lib/i18n'
import { saveTextLocally } from '../../../lib/saveLocal'
import {
  allowBypassFor,
  cards,
  clearBypassConsent,
  hasBypassConsent,
  setBypassStatus,
  tab,
  terminalNavReq,
} from '../../../store'
import Btn from '../../ui/Btn.vue'

/**
 * 单个终端标签：xterm.js + WebSocket（/api/ws/terminal）。
 * 行编辑 / 历史 / 补全循环在客户端；会话 cwd / cd 特判 / 远端补全 / 输出清洗在服务端。
 * 每个标签一个独立 WS 会话；只有用户点「+」才会新建（启动/切页不额外建连）。
 */
const props = defineProps<{ cardName: string; active: boolean }>()

/** 管道/PTY 是 Windows JSP 专属（服务端有硬校验）；其他卡片隐藏开关，避免把 ASEX 发给 PHP/ASP。 */
const streamModesSupported = computed(() => {
  const c = cards.value.find((x) => x.name === props.cardName)
  return !!c && String(c.type).toUpperCase() === 'JSP' && /win/i.test(c.os || '')
})

type Status = 'connecting' | 'ready' | 'closed' | 'offline'

interface InMsg {
  type: string
  session?: string
  cwd?: string
  user?: string
  os?: string
  id?: number
  command?: string
  data?: string
  message?: string
  input?: string
  candidates?: string[]
  /** 最近一次成功执行实际使用的绕过方式；method 为空表示直接执行。 */
  bypass?: { method: string; label?: string; auto?: boolean }
}

const toast = useToast()
/** ?nosse=1：截图/演示模式，不建立 WebSocket。 */
const forcedDemo = new URLSearchParams(window.location.search).get('nosse') === '1'

const host = ref<HTMLElement | null>(null)
const status = ref<Status>('connecting')
const cwd = ref('')

const user = ref('')
const osName = ref<'linux' | 'windows'>('linux')
const busy = ref(false)
const ctxMenu = ref<{ x: number; y: number } | null>(null)

let term: Terminal | null = null
let fit: FitAddon | null = null
let ro: ResizeObserver | null = null
let mo: MutationObserver | null = null
let ws: WebSocket | null = null
let pipeWS: WebSocket | null = null
let pipePingTimer: number | undefined
const pipeMode = ref(false)
const ptyMode = ref(false)
let disposed = false
let sessionID = ''
let initDone = false
/** 最近一次已知绕过手法：终端只在首次自动绕过时打印提示，避免每条命令重复刷屏。 */
let lastBypass = ''
/** 等待用户确认的 disable_functions 绕过请求；非 null 时终端弹确认框。 */
const bypassPrompt = ref<{ id: number; command: string } | null>(null)
const bypassRemember = ref(true)
/** 当前这次结果是用户刚刚确认的自动绕过；失败时清掉本卡授权，下次重新询问。 */
let awaitingBypassResult = false
let execID = 0
let reconnectTimer: number | undefined
let pingTimer: number | undefined
let pongMissed = 0
let httpFallbackShown = false

// 行编辑状态（客户端）
let inputBuf = ''
/** inputBuf 中的光标位置（UTF-16 下标；按码点移动）。 */
let cursor = 0
let history: string[] = []
let histIdx = -1
let candidates: string[] = []
let candIdx = 0
let complePending = false
/** 补全请求时的行首前缀（如 "cat "）：候选只替换末尾 token。 */
let complePrefix = ''

// ---- xterm 主题（跟随 CSS 变量 / 明暗切换）----

function cssVar(name: string, fallback: string): string {
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim()
  return v || fallback
}

function termTheme(): Record<string, string> {
  return {
    background: cssVar('--t-term', '#191817'),
    foreground: cssVar('--t-term-ink', '#ddd9cf'),
    cursor: cssVar('--t-accent', '#c9603c'),
    cursorAccent: cssVar('--t-term', '#191817'),
    selectionBackground: cssVar('--t-accent-soft', 'rgba(201, 96, 60, 0.25)'),
    red: cssVar('--t-danger', '#c4453f'),
    green: cssVar('--t-ok', '#3f9159'),
    yellow: cssVar('--t-warn', '#b8862f'),
    blue: cssVar('--t-info', '#3a76b8'),
  }
}

// ---- 终端写入辅助 ----

function write(s: string): void {
  term?.write(s)
}

function writeLine(s = ''): void {
  term?.write(s + '\r\n')
}

/** 同步服务端上报的绕过状态；只在首次出现自动手法时往终端写一行提示。 */
function applyBypass(b: InMsg['bypass'], announce: boolean): void {
  if (!b) return
  const method = (b.method || '').trim()
  const changed = method !== lastBypass
  lastBypass = method
  setBypassStatus(props.cardName, {
    method,
    label: b.label || method,
    auto: !!b.auto,
  })
  if (announce && changed && method && b.auto) {
    writeLine(`\x1b[2m${t('term.bypassAuto', { method })}\x1b[0m`)
  }
}

/** 用户在确认框里选择“自动尝试绕过”：记住本卡授权并重发原命令。 */
function confirmBypassAuto(): void {
  const p = bypassPrompt.value
  if (!p) return
  if (bypassRemember.value) allowBypassFor(props.cardName)
  bypassPrompt.value = null
  awaitingBypassResult = true
  writeLine(`\x1b[2m${t('term.bypassTrying')}\x1b[0m`)
  if (sendExec(p.command, true)) return
  awaitingBypassResult = false
  busy.value = false
  writeLine(`\x1b[31m${t('term.bypassSendFailed')}\x1b[0m`)
  prompt()
}

/** 取消本次执行：不发任何绕过请求。 */
function cancelBypass(): void {
  if (!bypassPrompt.value) return
  bypassPrompt.value = null
  busy.value = false
  writeLine(`\x1b[2m${t('term.bypassCanceled')}\x1b[0m`)
  prompt()
}

/** 转到「绕过Disable」页：手动选择手法或创建固定手法卡片。 */
function goBypassPanel(create: boolean): void {
  if (!bypassPrompt.value) return
  bypassPrompt.value = null
  busy.value = false
  writeLine(`\x1b[2m${t('term.bypassManualHint')}\x1b[0m`)
  prompt()
  tab.value = 'sec-bypass'
  if (create) toast.info(t('term.bypassCreateHint'))
}

function promptText(): string {
  return `\x1b[32m${cwd.value || '.'}> \x1b[0m`
}

function prompt(): void {
  inputBuf = ''
  cursor = 0
  write(promptText())
}

function prevCharIndex(s: string, i: number): number {
  if (i <= 0) return 0
  const c = s.charCodeAt(i - 1)
  if (c >= 0xdc00 && c <= 0xdfff && i >= 2) {
    const p = s.charCodeAt(i - 2)
    if (p >= 0xd800 && p <= 0xdbff) return i - 2
  }
  return i - 1
}

function nextCharIndex(s: string, i: number): number {
  if (i >= s.length) return s.length
  const c = s.charCodeAt(i)
  if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
    const n = s.charCodeAt(i + 1)
    if (n >= 0xdc00 && n <= 0xdfff) return i + 2
  }
  return i + 1
}

/** 终端显示宽度（CJK/emoji 按 2 格；组合符 0 格）。 */
function charWidth(cp: number): number {
  if (cp === 0) return 0
  if (cp < 32 || (cp >= 0x7f && cp < 0xa0)) return 0
  if (
    (cp >= 0x0300 && cp <= 0x036f) ||
    (cp >= 0x1ab0 && cp <= 0x1aff) ||
    (cp >= 0x1dc0 && cp <= 0x1dff) ||
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x20d0 && cp <= 0x20ff) ||
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    (cp >= 0xfe20 && cp <= 0xfe2f) ||
    (cp >= 0x1f3fb && cp <= 0x1f3ff)
  ) {
    return 0
  }
  if (
    cp >= 0x1100 &&
    (cp <= 0x115f ||
      cp === 0x2329 ||
      cp === 0x232a ||
      (cp >= 0x2e80 && cp <= 0xa4cf && cp !== 0x303f) ||
      (cp >= 0xac00 && cp <= 0xd7a3) ||
      (cp >= 0xf900 && cp <= 0xfaff) ||
      (cp >= 0xfe10 && cp <= 0xfe19) ||
      (cp >= 0xfe30 && cp <= 0xfe6f) ||
      (cp >= 0xff00 && cp <= 0xff60) ||
      (cp >= 0xffe0 && cp <= 0xffe6) ||
      (cp >= 0x1f300 && cp <= 0x1f64f) ||
      (cp >= 0x1f900 && cp <= 0x1f9ff) ||
      (cp >= 0x20000 && cp <= 0x3fffd))
  ) {
    return 2
  }
  return 1
}

function displayWidth(s: string): number {
  let w = 0
  for (const ch of s) w += charWidth(ch.codePointAt(0) ?? 0)
  return w
}

/** 重画当前输入行并恢复光标（清行重写，兼容中文宽字符）。 */
function rewriteInput(next: string, nextCursor = next.length): void {
  inputBuf = next
  cursor = Math.max(0, Math.min(nextCursor, next.length))
  // 清行、提示符、新输入合并成一次写入，避免 ↑/↓/Tab 时提示行闪烁
  write('\r\x1b[K' + promptText() + next)
  const tail = displayWidth(next.slice(cursor))
  if (tail > 0) write(`\x1b[${tail}D`)
}

function moveCursor(delta: number): void {
  const pos = delta < 0 ? prevCharIndex(inputBuf, cursor) : nextCharIndex(inputBuf, cursor)
  if (pos !== cursor) rewriteInput(inputBuf, pos)
}

function insertText(text: string): void {
  if (!text) return
  inputBuf = inputBuf.slice(0, cursor) + text + inputBuf.slice(cursor)
  cursor += text.length
  candidates = []
  complePending = false
  rewriteInput(inputBuf, cursor)
}

function backspace(): void {
  if (!inputBuf || cursor <= 0) return
  const start = prevCharIndex(inputBuf, cursor)
  inputBuf = inputBuf.slice(0, start) + inputBuf.slice(cursor)
  cursor = start
  candidates = []
  complePending = false
  rewriteInput(inputBuf, cursor)
}

function deleteAtCursor(): void {
  if (cursor >= inputBuf.length) return
  const end = nextCharIndex(inputBuf, cursor)
  inputBuf = inputBuf.slice(0, cursor) + inputBuf.slice(end)
  candidates = []
  complePending = false
  rewriteInput(inputBuf, cursor)
}

// ---- 键盘输入（行编辑）----

function onData(d: string): void {
  if (pipeMode.value || ptyMode.value) {
    pipeSend(d)
    return
  }
  // connecting 阶段（服务端建会话/取 cwd）暂不接收输入；closed 时允许输入，
  // 提交会走 HTTP 兜底（见 submit）。
  if (status.value === 'connecting') return
  for (let i = 0; i < d.length; i++) {
    const ch = d[i] as string
    if (ch === '\x1b') {
      if (d.startsWith('\x1b[A', i) || d.startsWith('\x1bOA', i)) {
        navigateHistory(-1)
        i += 2
        continue
      }
      if (d.startsWith('\x1b[B', i) || d.startsWith('\x1bOB', i)) {
        navigateHistory(1)
        i += 2
        continue
      }
      if (d.startsWith('\x1b[D', i) || d.startsWith('\x1bOD', i)) {
        moveCursor(-1)
        i += 2
        continue
      }
      if (d.startsWith('\x1b[C', i) || d.startsWith('\x1bOC', i)) {
        moveCursor(1)
        i += 2
        continue
      }
      if (
        d.startsWith('\x1b[H', i) ||
        d.startsWith('\x1bOH', i) ||
        d.startsWith('\x1b[1~', i) ||
        d.startsWith('\x1b[7~', i)
      ) {
        rewriteInput(inputBuf, 0)
        i += d.startsWith('\x1b[1~', i) || d.startsWith('\x1b[7~', i) ? 3 : 2
        continue
      }
      if (
        d.startsWith('\x1b[F', i) ||
        d.startsWith('\x1bOF', i) ||
        d.startsWith('\x1b[4~', i) ||
        d.startsWith('\x1b[8~', i)
      ) {
        rewriteInput(inputBuf, inputBuf.length)
        i += d.startsWith('\x1b[4~', i) || d.startsWith('\x1b[8~', i) ? 3 : 2
        continue
      }
      if (d.startsWith('\x1b[3~', i)) {
        deleteAtCursor()
        i += 3
        continue
      }
      // 其余转义序列（PageUp/PageDown/Insert/组合键…）整体忽略
      const m = /^\x1b\[[0-9;]*[A-Za-z~]/.exec(d.slice(i))
      i += m ? m[0].length - 1 : 1
      continue
    }
    if (ch === '\x0c') {
      term?.clear()
      if (inputBuf) rewriteInput(inputBuf, cursor)
      else prompt()
      continue
    }
    if (ch === '\x03') {
      ctrlC()
      continue
    }
    if (ch === '\x01') {
      rewriteInput(inputBuf, 0)
      continue
    }
    if (ch === '\x05') {
      rewriteInput(inputBuf, inputBuf.length)
      continue
    }
    if (busy.value) continue
    if (ch === '\r' || ch === '\n') {
      if (ch === '\r') submit()
      continue
    }
    if (ch === '\x7f' || ch === '\b') {
      backspace()
      continue
    }
    if (ch === '\x15') {
      if (cursor > 0) {
        inputBuf = inputBuf.slice(cursor)
        cursor = 0
        candidates = []
        complePending = false
        rewriteInput(inputBuf, 0)
      }
      continue
    }
    if (ch === '\x0b') {
      if (cursor < inputBuf.length) {
        inputBuf = inputBuf.slice(0, cursor)
        candidates = []
        complePending = false
        rewriteInput(inputBuf, cursor)
      }
      continue
    }
    if (ch === '\t') {
      tabComplete()
      continue
    }
    if (ch < ' ') continue
    insertText(ch)
  }
}

function ctrlC(): void {
  if (busy.value) return // 无法取消远端执行；不污染执行中的输出
  writeLine('^C')
  inputBuf = ''
  cursor = 0
  candidates = []
  candIdx = 0
  histIdx = -1
  prompt()
}

// navigateHistory 处理 ↑/↓ 历史回溯（delta < 0 = ↑ 更早，delta > 0 = ↓ 更新）。
// history 为「新→旧」：histIdx=-1 表示未在浏览；↑ 依次 0,1,2…；↓ 回到 -1 时清空输入。
// （对齐 Java TerminalWindow.java:362-378 的 historyIndex 语义；旧实现按索引加减导致 ↑ 永不回溯。）
function navigateHistory(delta: number): void {
  if (history.length === 0) return
  let next: number
  if (delta < 0) {
    next = histIdx < 0 ? 0 : histIdx + 1
  } else {
    next = histIdx - 1
  }
  if (next < 0) {
    histIdx = -1
    candidates = []
    rewriteInput('')
    return
  }
  if (next >= history.length) return
  histIdx = next
  candidates = []
  rewriteInput(history[next] ?? '')
}

/** 发送一条 exec 到 WebSocket；allowBypass 决定服务端是否直接执行自动绕过。 */
function sendExec(cmd: string, allowBypass: boolean): boolean {
  execID += 1
  busy.value = true
  return (
    status.value === 'ready' &&
    send({ type: 'exec', id: execID, command: cmd, allowBypass })
  )
}

function submit(): void {
  const cmd = inputBuf
  writeLine('')
  inputBuf = ''
  cursor = 0
  candidates = []
  candIdx = 0
  histIdx = -1
  const trimmed = cmd.trim()
  if (!trimmed) {
    prompt()
    return
  }
  history = [trimmed, ...history.filter((h) => h !== trimmed)].slice(0, 200)

  if (trimmed === 'clear') {
    term?.clear()
    prompt()
    return
  }

  if (status.value === 'offline') {
    busy.value = true
    termExecLocal(
      cmd,
      (line) => writeLine(line),
      () => {
        busy.value = false
        prompt()
      },
    )
    return
  }

  if (sendExec(cmd, hasBypassConsent(props.cardName))) return
  // WS 未就绪/发送失败：改用 HTTP 一次性执行（对等 Java 命令执行），避免
  // 命令被静默丢弃后 busy 卡死、后续输入全部失效。
  void execViaHTTP(cmd)
}

/** WS 不可用时的 HTTP 兜底（POST /api/command）。 */
async function execViaHTTP(cmd: string): Promise<void> {
  const name = props.cardName
  if (!name) {
    busy.value = false
    writeLine(`\x1b[33m${t('term.noCard')}\x1b[0m`)
    prompt()
    return
  }
  if (!httpFallbackShown) {
    httpFallbackShown = true
    writeLine(`\x1b[33m${t('term.httpFallback')}\x1b[0m`)
  }
  const pendingNav = terminalNavReq.value?.card === name ? terminalNavReq.value : null
  const currentDir = cwd.value && cwd.value !== '~' ? cwd.value : ''
  const dir = pendingNav?.cwd || currentDir
  if (pendingNav) terminalNavReq.value = null
  const wrapped =
    dir === ''
      ? cmd
      : osName.value === 'windows'
        ? `cd /d "${dir}" && ${cmd}`
        : `cd "${dir}" && ${cmd}`
  try {
    const out = await api.execCommand(name, wrapped, hasBypassConsent(name))
    if (out) write(out.endsWith('\n') ? out : out + '\n')
    prompt()
  } catch (e) {
    writeLine(`\x1b[31m${t('term.httpFailed', { msg: (e as Error).message })}\x1b[0m`)
    prompt()
  } finally {
    busy.value = false
  }
}

// ---- TAB 补全（服务端取候选，客户端循环）----

function tabComplete(): void {
  if (candidates.length > 0) {
    // 唯一候选已经应用：继续按新输入补全下一级（如目录下钻）
    if (candidates.length === 1 && inputBuf === complePrefix + candidates[0]) {
      candidates = []
    } else {
      candIdx = (candIdx + 1) % candidates.length
      rewriteInput(complePrefix + (candidates[candIdx] ?? ''))
      return
    }
  }
  if (complePending) return
  complePending = true
  complePrefix = inputBuf.slice(0, lastTokenStart(inputBuf))
  send({ type: 'complete', input: inputBuf, allowBypass: hasBypassConsent(props.cardName) })
}

/** 行尾 token 的起始位置（仅按空白切分），用于保留 "cat " 这类前缀。 */
function lastTokenStart(s: string): number {
  let i = s.length
  while (i > 0 && !/\s/.test(s.charAt(i - 1))) i--
  return i
}

// ---- WebSocket ----

function send(v: unknown): boolean {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(v))
    return true
  }
  return false
}

function connect(): void {
  if (disposed) return
  if (pipeMode.value || ptyMode.value) {
    connectPipe()
    return
  }
  if (forcedDemo || isOffline()) {
    enterOffline()
    return
  }
  const name = props.cardName
  if (!name) {
    status.value = 'closed'
    writeLine(`\x1b[33m${t('term.noCard')}\x1b[0m`)
    return
  }
  status.value = 'connecting'
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  const qs = new URLSearchParams({ name })
  if (sessionID) qs.set('session', sessionID)
  const sock = new WebSocket(`${proto}//${window.location.host}/api/ws/terminal?${qs.toString()}`)
  ws = sock
  sock.onmessage = (ev) => {
    try {
      handleMsg(JSON.parse(String(ev.data)) as InMsg)
    } catch {
      /* 忽略坏帧 */
    }
  }
  sock.onclose = (ev) => {
    if (ws !== sock) return // 旧连接的关闭事件：忽略
    stopPing()
    ws = null
    // 保留 inputBuf/cursor：断线期间用户可能还在输入；重连后按当前光标重画，
    // 不再把「已重连」提示插入到未提交的命令中间。
    candidates = []
    complePending = false
    busy.value = false // 执行中连接断开：解锁输入，避免后续按键全部失效
    const wasReady = status.value === 'ready'
    if (wasReady || status.value === 'connecting') status.value = 'closed'
    // 首次连接就失败：给出可见原因 + 提示可用的 HTTP 兜底，并补一个提示符。
    if (!initDone) {
      initDone = true
      const why = ev.reason || `code ${ev.code}`
      writeLine(`\x1b[31m${t('term.wsFailed', { msg: why })}\x1b[0m`)
      if (inputBuf) rewriteInput(inputBuf, cursor)
      else prompt()
    }
    scheduleReconnect()
  }
}

function handleMsg(m: InMsg): void {
  switch (m.type) {
    case 'ready': {
      sessionID = m.session ?? ''
      user.value = m.user ?? ''
      osName.value = m.os === 'windows' ? 'windows' : 'linux'
      status.value = 'ready'
      startPing()
      awaitingBypassResult = false
      // 终端只使用服务端会话的 cwd，不跟随文件面板。
      cwd.value = m.cwd || '.'
      // 绕过状态同步到标题栏/卡片列表；终端提示只在真实执行并上报时打印。
      applyBypass(m.bypass, false)
      tryApplyNav()
      if (!initDone) {
        initDone = true
        if (inputBuf) rewriteInput(inputBuf, cursor)
        else prompt()
      } else {
        // 清掉旧提示行再把重连提示单独写一行，最后按光标恢复未提交的输入。
        write('\r\x1b[K')
        writeLine(`\x1b[2m${t('term.reconnected')}\x1b[0m`)
        if (inputBuf) rewriteInput(inputBuf, cursor)
        else prompt()
      }
      busy.value = false
      break
    }
    case 'bypass_required': {
      busy.value = true
      awaitingBypassResult = false
      bypassRemember.value = true
      if (m.cwd && m.cwd !== cwd.value) cwd.value = m.cwd
      bypassPrompt.value = { id: m.id ?? 0, command: (m.command ?? '').trim() }
      break
    }
    case 'output': {
      busy.value = false
      awaitingBypassResult = false
      if (m.cwd && m.cwd !== cwd.value) cwd.value = m.cwd
      applyBypass(m.bypass, true)
      const data = m.data ?? ''
      if (data) {
        write(data.endsWith('\n') ? data : data + '\n')
      }
      if (inputBuf) rewriteInput(inputBuf, cursor)
      else prompt()
      break
    }
    case 'error': {
      busy.value = false
      if (awaitingBypassResult) {
        // 用户刚确认的自动绕过失败：撤回本卡授权，下次命令重新询问。
        awaitingBypassResult = false
        clearBypassConsent(props.cardName)
      }
      if (m.cwd && m.cwd !== cwd.value) cwd.value = m.cwd
      writeLine(`\x1b[31m${m.message ?? t('term.execFailed')}\x1b[0m`)
      if (inputBuf) rewriteInput(inputBuf, cursor)
      else prompt()
      break
    }
    case 'completion': {
      complePending = false
      if ((m.input ?? '') !== inputBuf) break // 输入已变，丢弃过期响应
      candidates = m.candidates ?? []
      candIdx = 0
      if (candidates.length > 0) rewriteInput(complePrefix + (candidates[0] ?? ''))
      break
    }
    case 'cwd': {
      const next = m.cwd ?? ''
      if (next) cwd.value = next
      if (m.message) {
        if (inputBuf) {
          write('\r\x1b[K')
          writeLine(`\x1b[33m${m.message}\x1b[0m`)
          rewriteInput(inputBuf, cursor)
        } else {
          writeLine(`\x1b[33m${m.message}\x1b[0m`)
          prompt()
        }
        break
      }
      // 目录同步回执：watcher 可能已先改过 cwd（changed 判断不可靠），
      // 只要当前没有命令在跑、输入框为空，就重画提示行，立即显示新目录。
      if (!busy.value && inputBuf === '') {
        write('\r\x1b[K')
        prompt()
      }
      break
    }
    case 'pong': {
      pongMissed = 0
      break
    }
  }
}

function startPing(): void {
  stopPing()
  pongMissed = 0
  pingTimer = window.setInterval(() => {
    if (pongMissed >= 3) {
      ws?.close()
      return
    }
    pongMissed += 1
    send({ type: 'ping' })
  }, 25_000)
}

function stopPing(): void {
  if (pingTimer) {
    window.clearInterval(pingTimer)
    pingTimer = undefined
  }
}

function scheduleReconnect(): void {
  if (disposed || reconnectTimer !== undefined) return
  reconnectTimer = window.setTimeout(() => {
    reconnectTimer = undefined
    connect()
  }, 2000)
}

function reconnectNow(): void {
  if (reconnectTimer !== undefined) {
    window.clearTimeout(reconnectTimer)
    reconnectTimer = undefined
  }
  stopPing()
  try {
    ws?.close()
  } catch {
    /* ignore */
  }
  ws = null
  toast.info(t('term.reconnecting'))
  if (pipeMode.value || ptyMode.value) connectPipe()
  else connect()
}

// ---- 管道半交互（非 PTY，常驻 cmd 的 stdin/stdout）----

function pipeSend(d: string): void {
  if (pipeWS && pipeWS.readyState === WebSocket.OPEN) {
    pipeWS.send(JSON.stringify({ type: 'input', data: d }))
  }
}

function connectPipe(): void {
  if (disposed) return
  if (forcedDemo || isOffline()) {
    enterOffline()
    return
  }
  const name = props.cardName
  if (!name) {
    status.value = 'closed'
    writeLine(`\x1b[33m${t('term.noCard')}\x1b[0m`)
    return
  }
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  const qs = new URLSearchParams({ name })
  if (ptyMode.value) {
    qs.set('pty', '1')
    qs.set('cols', String(term?.cols ?? 120))
    qs.set('rows', String(term?.rows ?? 30))
  }
  status.value = 'connecting'
  term?.clear()
  writeLine(`\x1b[2m${t(ptyMode.value ? 'term.pty.connecting' : 'term.pipe.connecting')}\x1b[0m`)
  const sock = new WebSocket(`${proto}//${window.location.host}/api/ws/pipe?${qs.toString()}`)
  pipeWS = sock
  if (pipePingTimer !== undefined) window.clearInterval(pipePingTimer)
  pipePingTimer = window.setInterval(() => {
    if (sock.readyState === WebSocket.OPEN) sock.send(JSON.stringify({ type: 'ping' }))
  }, 25000)
  sock.onopen = () => {
    status.value = 'ready'
    // 切到 PTY/管道模式后焦点仍在状态栏按钮上，xterm 收不到键盘输入。
    if (props.active) term?.focus()
  }
  sock.onmessage = (ev) => {
    try {
      const m = JSON.parse(String(ev.data)) as InMsg
      if (m.type === 'output') {
        if (m.data) term?.write(m.data)
      } else if (m.type === 'error') {
        writeLine(`\x1b[31m${m.message ?? t('term.pipe.error')}\x1b[0m`)
      }
    } catch {
      /* ignore */
    }
  }
  sock.onclose = () => {
    if (pipeWS !== sock) return
    pipeWS = null
    if (pipePingTimer !== undefined) {
      window.clearInterval(pipePingTimer)
      pipePingTimer = undefined
    }
    status.value = 'closed'
    writeLine(`\x1b[2m${t(ptyMode.value ? 'term.pty.closed' : 'term.pipe.closed')}\x1b[0m`)
  }
}

function sendPtyResize(): void {
  if (!ptyMode.value || !pipeWS || pipeWS.readyState !== WebSocket.OPEN) return
  pipeWS.send(JSON.stringify({ type: 'resize', cols: term?.cols ?? 120, rows: term?.rows ?? 30 }))
}

/** 切换终端链路：line（行模式）/ pipe（管道半交互）/ pty（真 PTY）。 */
function setStreamMode(next: 'line' | 'pipe' | 'pty'): void {
  pipeMode.value = next === 'pipe'
  ptyMode.value = next === 'pty'
  stopPing()
  try {
    ws?.close()
  } catch {
    /* ignore */
  }
  ws = null
  try {
    pipeWS?.close()
  } catch {
    /* ignore */
  }
  pipeWS = null
  if (pipePingTimer !== undefined) {
    window.clearInterval(pipePingTimer)
    pipePingTimer = undefined
  }
  sessionID = ''
  inputBuf = ''
  cursor = 0
  candidates = []
  if (term) term.options.convertEol = next !== 'pty'
  if (next === 'line') connect()
  else connectPipe()
  void nextTick(() => {
    if (props.active) term?.focus()
  })
}

function togglePipe(): void {
  setStreamMode(pipeMode.value ? 'line' : 'pipe')
}

function togglePty(): void {
  setStreamMode(ptyMode.value ? 'line' : 'pty')
}

function enterOffline(): void {
  status.value = 'offline'
  initDone = true
  cwd.value = '~'
  writeLine(`\x1b[2m${t('term.offlineNote')}\x1b[0m`)
  writeLine('Linux web01 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux')
  prompt()
}

// ---- 生命周期 ----

function fitNow(): void {
  try {
    fit?.fit()
  } catch {
    /* 容器尺寸为 0 时忽略 */
  }
}

function onGlobalClear(): void {
  if (!props.active) return
  term?.clear()
  if (status.value === 'ready' || status.value === 'offline') {
    if (inputBuf) rewriteInput(inputBuf, cursor)
    else prompt()
  }
}

function clearScreen(): void {
  term?.clear()
  if (status.value === 'ready' || status.value === 'offline') {
    if (inputBuf) rewriteInput(inputBuf, cursor)
    else prompt()
  }
}

// ---- TS14：复制 / 粘贴 / 全选（对齐 Java TerminalWindow 的右键菜单）----

/** 整个回滚缓冲区的文本（无选区时的复制范围）。 */
function bufferText(): string {
  if (!term) return ''
  const buf = term.buffer.active
  const lines: string[] = []
  for (let i = 0; i < buf.length; i++) {
    lines.push(buf.getLine(i)?.translateToString(true) ?? '')
  }
  while (lines.length > 0 && lines[lines.length - 1] === '') lines.pop()
  return lines.join('\n')
}

/** 导出会话回显到本机文件（进入「已保存文件」浮层）。 */
function exportSession(): void {
  const text = bufferText()
  closeCtxMenu()
  if (!text.trim()) {
    toast.info(t('term.nothingToCopy'))
    return
  }
  void saveTextLocally(`terminal-${props.cardName || 'session'}-${Date.now()}.log`, text)
}

/** 复制当前选区（无选区时复制整个屏幕内容）。 */
async function copySelection(): Promise<void> {
  if (!term) return
  const sel = term.getSelection()
  const text = sel || bufferText()
  if (!text) {
    toast.info(t('term.nothingToCopy'))
    return
  }
  if (await copyText(text)) {
    toast.ok(t('term.copied'), sel ? `${text.length} 字符` : t('term.copiedScreen'))
  } else {
    toast.err(t('term.copyFailed'))
  }
}

// 多行粘贴队列：逐行执行，等上一条命令完成后自动继续，避免 busy 时后几行被丢弃。
const pendingPaste: string[] = []

function drainPaste(): void {
  while (!busy.value && status.value !== 'connecting' && pendingPaste.length > 0) {
    const line = pendingPaste.shift() as string
    if (line.trim() === '') continue
    inputBuf = line
    cursor = line.length
    term?.write(line)
    submit()
  }
}

watch(busy, (b) => {
  if (!b) drainPaste()
})

/** 从剪贴板粘贴：单行直接进输入行；多行排队逐行执行。 */
async function pasteFromClipboard(): Promise<void> {
  if (!term) return
  const text = await readClipboardText()
  if (text === null) {
    toast.err(t('term.pasteFailed'))
    return
  }
  if (!text) return
  const normalized = text.replace(/\r\n?/g, '\n')
  if (!normalized.includes('\n')) {
    term.paste(normalized)
    term.focus()
    return
  }
  pendingPaste.push(...normalized.split('\n'))
  drainPaste()
  term.focus()
}

/** 全选输出区。 */
function selectAllOutput(): void {
  if (!term) return
  term.selectAll()
  term.focus()
}

function openCtxMenu(ev: MouseEvent): void {
  ev.preventDefault()
  const maxX = window.innerWidth - 150
  const maxY = window.innerHeight - 100
  ctxMenu.value = { x: Math.min(ev.clientX, maxX), y: Math.min(ev.clientY, maxY) }
}

function closeCtxMenu(): void {
  ctxMenu.value = null
}

/** 显式目录跳转请求（常用工具“在终端打开目录”）；不随文件面板自动同步。 */
function tryApplyNav(): void {
  const r = terminalNavReq.value
  if (!r || r.card !== props.cardName || !props.active || status.value !== 'ready') return
  cwd.value = r.cwd
  send({ type: 'sync_cwd', cwd: r.cwd, allowBypass: hasBypassConsent(props.cardName) })
  terminalNavReq.value = null
}

onMounted(() => {
  const el = host.value
  if (!el) return
  term = new Terminal({
    convertEol: true,
    cursorBlink: true,
    fontSize: 12,
    fontFamily: cssVar('--font-mono', 'JetBrains Mono, ui-monospace, monospace'),
    lineHeight: 1.35,
    scrollback: 5000,
    theme: termTheme(),
  })
  fit = new FitAddon()
  term.loadAddon(fit)
  term.loadAddon(new WebLinksAddon())
  term.open(el)
  term.onData(onData)
  term.onResize(sendPtyResize)
  // 有选区时 Ctrl/Cmd+C 复制而不是发 SIGINT；Ctrl+Shift+C/V 始终复制/粘贴。
  term.attachCustomKeyEventHandler((ev) => {
    if (ev.type !== 'keydown') return true
    const mod = ev.ctrlKey || ev.metaKey
    if (!mod) return true
    const key = ev.key.toLowerCase()
    if ((ev.shiftKey && key === 'c') || (!ev.shiftKey && !ev.altKey && key === 'c' && term?.hasSelection())) {
      if (term?.hasSelection()) void copySelection()
      return false
    }
    if (!ev.altKey && key === 'v') {
      // Ctrl/Cmd+V 直接粘贴（Ctrl+Shift+V 同样可用），避免浏览器把粘贴吞掉。
      void pasteFromClipboard()
      return false
    }
    return true
  })
  fitNow()
  window.setTimeout(fitNow, 30)
  ro = new ResizeObserver(fitNow)
  ro.observe(el)
  mo = new MutationObserver(() => {
    if (term) term.options.theme = termTheme()
  })
  mo.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] })
  window.addEventListener('term:clear', onGlobalClear)
  window.addEventListener('click', closeCtxMenu)
  connect()
})

onBeforeUnmount(() => {
  try {
    pipeWS?.close()
  } catch {
    /* ignore */
  }
  if (pipePingTimer !== undefined) window.clearInterval(pipePingTimer)
  disposed = true
  window.removeEventListener('term:clear', onGlobalClear)
  window.removeEventListener('click', closeCtxMenu)
  if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer)
  stopPing()
  ro?.disconnect()
  mo?.disconnect()
  try {
    ws?.close()
  } catch {
    /* ignore */
  }
  ws = null
  term?.dispose()
  term = null
})

// 显式“在终端打开目录”请求：仅当本标签在前台且会话就绪时消费。
watch(terminalNavReq, () => {
  tryApplyNav()
})

// 切到该标签：容器从 display:none 恢复后重新 fit（不跟随文件面板）。
watch(
  () => props.active,
  (a) => {
    if (!a) return
    void nextTick(() => {
      fitNow()
      term?.focus()
      tryApplyNav()
    })
  },
)

defineExpose({
  user,
  reconnectNow,
  clearScreen,
  copySelection,
  pasteFromClipboard,
  selectAllOutput,
})
</script>

<template>
  <div class="flex h-full min-h-0 flex-col">
    <!-- xterm 输出区 -->
    <div class="relative min-h-0 flex-1 bg-term">
      <div ref="host" class="absolute inset-0 px-2 py-1.5" @contextmenu="openCtxMenu" />
      <div
        v-if="ctxMenu"
        class="fixed z-50 min-w-[132px] rounded-md border border-line bg-surface p-1 text-[11.5px] shadow-lg"
        :style="{ left: `${ctxMenu.x}px`, top: `${ctxMenu.y}px` }"
        @contextmenu.prevent
      >
        <button type="button" class="w-full rounded px-2 py-1 text-left hover:bg-hover" @click="copySelection">
          {{ t('term.copyTip') }}
        </button>
        <button type="button" class="w-full rounded px-2 py-1 text-left hover:bg-hover" @click="pasteFromClipboard">
          {{ t('term.pasteTip') }}
        </button>
        <button type="button" class="w-full rounded px-2 py-1 text-left hover:bg-hover" @click="selectAllOutput">
          {{ t('term.selectAllTip') }}
        </button>
        <button type="button" class="w-full rounded px-2 py-1 text-left hover:bg-hover" @click="exportSession">
          {{ t('term.export') }}
        </button>
      </div>

      <!-- disable_functions 绕过确认：用户没确认前不执行、不探测 -->
      <div v-if="bypassPrompt" class="absolute inset-0 z-40 flex items-center justify-center bg-black/50 p-4" @click.self="cancelBypass">
        <div class="w-full max-w-md rounded-xl border border-line bg-surface p-4 shadow-xl">
          <div class="flex items-center gap-2 text-[13px] font-medium text-ink">
            <ShieldAlert class="size-4 shrink-0 text-warn" />
            {{ t('term.bypassAskTitle') }}
          </div>
          <p class="mt-2 text-[11.5px] leading-relaxed text-ink-2">{{ t('term.bypassAskBody') }}</p>
          <pre class="mt-2 max-h-24 overflow-auto rounded-md border border-line bg-term px-2 py-1.5 font-mono text-[11px] whitespace-pre-wrap text-term-ink">{{ bypassPrompt.command }}</pre>
          <p class="mt-2 text-[10.5px] leading-relaxed text-warn">{{ t('term.bypassAskWarn') }}</p>
          <label class="mt-3 flex items-center gap-2 text-[11px] text-ink-2">
            <input v-model="bypassRemember" type="checkbox" class="size-3.5 accent-[var(--t-accent)]" />
            {{ t('term.bypassAskRemember') }}
          </label>
          <div class="mt-3 flex flex-wrap items-center justify-end gap-2">
            <Btn variant="ghost" size="sm" @click="cancelBypass">{{ t('common.cancel') }}</Btn>
            <Btn variant="outline" size="sm" @click="goBypassPanel(false)">{{ t('term.bypassAskManual') }}</Btn>
            <Btn variant="outline" size="sm" @click="goBypassPanel(true)">{{ t('term.bypassAskCreate') }}</Btn>
            <Btn variant="primary" size="sm" @click="confirmBypassAuto">{{ t('term.bypassAskAuto') }}</Btn>
          </div>
        </div>
      </div>
    </div>

    <!-- 状态栏 -->
    <div class="flex h-7 shrink-0 items-center gap-3 border-t border-line bg-app px-3.5 text-[10.5px] text-ink-3">
      <button
        v-if="streamModesSupported"
        type="button"
        class="flex items-center gap-1.5 rounded px-1.5 py-0.5 hover:bg-hover"
        :class="pipeMode ? 'text-emerald-500' : ''"
        :title="t('term.pipe.toggleTip')"
        @click="togglePipe"
      >
        {{ pipeMode ? t('term.pipe.on') : t('term.pipe.off') }}
      </button>
      <button
        v-if="streamModesSupported"
        type="button"
        class="flex items-center gap-1.5 rounded px-1.5 py-0.5 hover:bg-hover"
        :class="ptyMode ? 'text-emerald-500' : ''"
        :title="t('term.pty.toggleTip')"
        @click="togglePty"
      >
        {{ ptyMode ? t('term.pty.on') : t('term.pty.off') }}
      </button>
      <span class="flex-1" />
      <span v-if="bypassPrompt" class="flex items-center gap-1.5 text-warn">
        <ShieldAlert class="size-3" />{{ t('term.status.waitingConfirm') }}
      </span>
      <span v-else-if="busy" class="flex items-center gap-1.5">
        <Ban class="size-3 anim-spin" />{{ t('term.status.running') }}
      </span>
      <span v-else-if="status === 'ready'">{{ t('term.status.ready') }}</span>
      <span v-else-if="status === 'connecting'">{{ t('term.status.connecting') }}</span>
      <span v-else-if="status === 'closed'">{{ t('term.status.closed') }}</span>
      <span v-else>{{ t('term.status.offline') }}</span>
    </div>
  </div>
</template>
