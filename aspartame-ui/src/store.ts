import { computed, reactive, ref, watch } from 'vue'

import { api, authBus, isOffline } from './lib/api'
import { fakeConnections } from './lib/fake'
import type { Connection, ShellCard, TabKey, UpdateCheckResult } from './lib/types'

/**
 * 全局共享状态（spike 阶段用模块级响应式变量代替 pinia）。
 *
 * Stage 3 起：cards 是真实卡片的唯一真源（GET /api/shells），
 * connections 是给侧栏用的派生视图；离线时回落到演示数据。
 */
function readFlag(key: string, def: boolean): boolean {
  try {
    const v = localStorage.getItem(key)
    return v === null ? def : v === '1'
  } catch {
    return def
  }
}

function writeFlag(key: string, v: boolean): void {
  try {
    localStorage.setItem(key, v ? '1' : '0')
  } catch {
    /* 隐私模式/无 localStorage 时忽略 */
  }
}

export const cards = ref<ShellCard[]>([])
export const connections = ref<Connection[]>([])
/** 当前已连接（打开）的会话卡片 id。 */
export const selectedId = ref<number | null>(null)
/** 左侧列表里"点中"高亮的卡片 id：单击只选中，双击才进入。 */
export const focusedId = ref<number | null>(null)
export const online = ref(true)
export const tab = ref<TabKey>('sysinfo')
export const sidebarWidth = ref(280)
/** Linux 服务版本机终端：是否由启动参数开启 / 浮层是否打开。 */
export const localTerminalEnabled = ref(false)
export const localTerminalOpen = ref(false)

/** 自动更新：最近一次检查结果（设置页红点与更新页共用）。 */
export const updateInfo = ref<UpdateCheckResult | null>(null)
export async function checkUpdates(force = false): Promise<UpdateCheckResult | null> {
  try {
    const r = await api.updateCheck(force)
    updateInfo.value = r
    return r
  } catch {
    return null
  }
}
/** 左侧连接栏是否折叠：打开 WebShell 会话时自动收起，关闭最后一个会话后自动展开。 */
export const sidebarCollapsed = ref(
  new URLSearchParams(window.location.search).get('sidebar') === 'collapsed',
)

/** 右侧工作区是否整体隐藏（只保留左侧连接栏）。 */
export const workspaceCollapsed = ref(false)

/** 侧栏过滤词与当前分组（单选，随布局一起持久化）；空串 = 全部。 */
export const sidebarFilter = ref('')
export const sidebarGroup = ref('recent')

/** 单击卡片：只更新左侧高亮，不连接、不打开会话。 */
export function focusConnection(id: number): void {
  focusedId.value = id
}

/**
 * 已打开的 WebShell 会话（按卡片 id 保存，顺序即顶部会话标签顺序）。
 * 允许同时打开多个目标：切换会话时各自记住上次停留的功能标签。
 */
export const openSessionIds = ref<number[]>([])
/**
 * 所有工作区是否处于「最小化」状态。
 * 右上角生成器/代理生成是外部功能：点击时会把已打开的 WebShell 全部最小化，
 * 会话本身仍保留，双击左侧卡片或点顶部会话标签即可恢复。
 */
export const workspaceMinimized = ref(false)
/** 每个会话各自的功能标签（只记连接内页签，不记生成器/代理等全局页）。 */
const sessionTabs = reactive<Record<string, TabKey>>({})
const GLOBAL_TABS: TabKey[] = ['webshell', 'proxy', 'toolbox-out']

function isGlobalTab(v: TabKey): boolean {
  return GLOBAL_TABS.includes(v)
}

/** 当前会话内页签变化时写回，保证切换回来仍停在原功能。 */
watch(tab, (v) => {
  if (selectedId.value == null) return
  if (isGlobalTab(v)) return
  sessionTabs[String(selectedId.value)] = v
})

/** 服务端构建版本（/api/version）；离线为空串。 */
export const serverVersion = ref('')

/**
 * 文件面板自己的当前位置（仅文件面板读写，不与终端自动同步）。
 * 多会话下按卡片 id 分开保存，切换 WebShell 不会把 A 的目录带到 B。
 */
const sessionCwd = reactive<Record<string, string>>({})
export const fileCwd = computed({
  get: () => (selectedId.value != null ? sessionCwd[String(selectedId.value)] ?? '' : ''),
  set: (v: string) => {
    if (selectedId.value == null) return
    sessionCwd[String(selectedId.value)] = v
  },
})

/**
 * 一次性面板导航请求：只用于“在文件管理/终端中打开该目录”这类显式动作，
 * 消费后立即清空，不参与文件面板与终端的自动同步。
 */
export interface PanelNavRequest {
  card: string
  cwd: string
  seq: number
}
let panelNavSeq = 0
export const filesNavReq = ref<PanelNavRequest | null>(null)
export const terminalNavReq = ref<PanelNavRequest | null>(null)

export function requestFilesCwd(card: string, cwd: string): void {
  if (!card || !cwd) return
  filesNavReq.value = { card, cwd, seq: ++panelNavSeq }
}

export function requestTerminalCwd(card: string, cwd: string): void {
  if (!card || !cwd) return
  terminalNavReq.value = { card, cwd, seq: ++panelNavSeq }
}

/**
 * 双击卡片建立连接的进行中状态。连接超过 ~300ms 才显示全局“正在连接”遮罩，
 * 避免快连接时闪烁；成功/失败后清空。
 */
export const connectingCard = ref<{ id: number; name: string } | null>(null)

export const paletteOpen = ref(false)

/** 卡片编辑对话框。 */
export const cardDialogOpen = ref(false)
export const cardDialogEditing = ref<ShellCard | null>(null)

/** 请求左侧卡片列表展开并显示指定卡片；新卡片创建入口统一走这里。 */
export const revealCardRequest = ref<{ name?: string; seq: number } | null>(null)
let revealCardSeq = 0

export function revealCreatedCard(name?: string): void {
  sidebarCollapsed.value = false
  sidebarFilter.value = ''
  sidebarGroup.value = ''
  const cardName = name?.trim()
  if (cardName) {
    const id = connections.value.find((c) => c.name === cardName)?.id
    if (id != null) focusedId.value = id
  }
  revealCardRequest.value = { name: cardName, seq: ++revealCardSeq }
}

/** 创建成功后重新读取真实卡片，并确保新卡片在左侧可见。 */
export async function refreshCreatedCard(name?: string): Promise<void> {
  await loadConnections()
  revealCreatedCard(name)
}

/** 同步对话框。 */
export const syncOpen = ref(false)

/** 设置对话框（GL2：界面缩放 / 网络检测目标 / 启动画面 / 代理模板）。 */
export const settingsOpen = ref(false)

/** 右上角全局 Markdown 笔记抽屉（开合与最小化状态跨启动保留）。 */
export const noteOpen = ref(readFlag('asp.noteOpen', false))
export const noteMinimized = ref(readFlag('asp.noteMinimized', false))

/** 顶栏/关闭按钮统一入口：关闭时同时清掉最小化标记，避免下次打开直接变恢复条。 */
export function toggleNote(open = !noteOpen.value): void {
  noteOpen.value = open
  if (!open) noteMinimized.value = false
}

watch([noteOpen, noteMinimized], ([open, min]) => {
  writeFlag('asp.noteOpen', open)
  writeFlag('asp.noteMinimized', min)
})

/** 关于对话框（GL5：版本 / 构建信息 / 功能清单）。 */
export const aboutOpen = ref(false)

/** 最近一次「Webshell 生成器」产出的 HMAC/MAGIC 密钥（SH3：卡片对话框可一键带入）。 */
export const lastGenHmacKey = ref('')
/** MAGIC v2 生成器产出：一次性 DH 素数 / ASP 链根与副文件路径。 */
export const lastGenMagicPrime = ref('')
export const lastGenMagicRoot = ref('')
export const lastGenMagicRootPath = ref('')

/**
 * 登录态（服务版强制密码登录，master-plan §8.11）：
 * - 桌面/回环 serve：required=false，永远不拦；
 * - serve 绑非回环 / --force-login：required=true，App 先请求 /api/auth/status，未登录显示登录页。
 * 会话过期/被吊销时，api 层 401 会通过 authBus.lost 把 authAuthed 置回 false。
 */
export const authRequired = ref(false)
export const authAuthed = ref(true)
/** 「登录与安全」对话框（改密码 / 会话有效期 / 退出登录）。 */
export const authOpen = ref(false)

authBus.lost = () => {
  if (authRequired.value) authAuthed.value = false
}

/** 真实卡片 → UI 列表模型。 */
export function cardToConnection(card: ShellCard): Connection {
  return {
    id: card.id,
    name: card.name,
    url: card.url,
    type: card.type,
    encryptor: card.encryptor || '',
    group: card.group || '未分组',
    status: card.alive ? 'online' : 'offline',
    latencyMs: 0,
    lastSeen: card.lastOnlineTime || '',
    // SH4：库里已有的运行期信息先展示，选中后测活再刷新
    os: card.os || '',
    serverInfo: '',
    version: card.aspartameVersion || '',
    createTime: card.createTime || '',
    remark: card.remark || '',
  }
}

export const selected = computed(
  () => connections.value.find((c) => c.id === selectedId.value) ?? null,
)

/** 选中的真实卡片（按 name 对应；离线演示数据时为 null）。 */
export const selectedCard = computed(() => {
  const name = selected.value?.name
  if (!name) return null
  return cards.value.find((c) => c.name === name) ?? null
})

/** PHP disable_functions 绕过状态：终端 WS 实时上报，卡片列表/标题栏共享展示。 */
export interface BypassStatus {
  method: string
  label: string
  auto: boolean
}

/** key 为卡片名；value 的 method 为空表示最近一次成功执行没有走绕过（直接执行）。 */
export const bypassStatus = ref<Record<string, BypassStatus>>({})

/** 更新某张卡片的绕过状态；传 null 删除。空 method 会保留，用来抑制回退到旧固定手法。 */
export function setBypassStatus(name: string, status: BypassStatus | null): void {
  const key = name.trim()
  if (!key) return
  if (status === null) {
    if (bypassStatus.value[key] === undefined) return
    const next = { ...bypassStatus.value }
    delete next[key]
    bypassStatus.value = next
    return
  }
  bypassStatus.value = { ...bypassStatus.value, [key]: status }
}

/** 读取卡片当前展示用的绕过状态：实时记录优先，没有记录时回退到卡片固定手法。 */
export function bypassStatusOf(name: string): BypassStatus | null {
  const key = name.trim()
  if (!key) return null
  const live = bypassStatus.value[key]
  if (live !== undefined) return live.method ? live : null
  const method = (cardByName(key)?.bypassMethod || '').trim()
  if (!method) return null
  return { method, label: method, auto: false }
}

/** 用户是否已确认允许该卡片自动绕过（仅本次客户端运行有效，不做全局设置）。 */
export const bypassConsent = ref<Record<string, boolean>>({})

export function hasBypassConsent(name: string): boolean {
  const key = name.trim()
  return !!key && bypassConsent.value[key] === true
}

export function allowBypassFor(name: string): void {
  const key = name.trim()
  if (!key) return
  bypassConsent.value = { ...bypassConsent.value, [key]: true }
}

export function clearBypassConsent(name: string): void {
  const key = name.trim()
  if (!key || bypassConsent.value[key] === undefined) return
  const next = { ...bypassConsent.value }
  delete next[key]
  bypassConsent.value = next
}

export const grouped = computed(() => {
  const map = new Map<string, Connection[]>()
  for (const c of connections.value) {
    const list = map.get(c.group) ?? []
    list.push(c)
    map.set(c.group, list)
  }
  return [...map.entries()].map(([name, list]) => ({ name, list }))
})

export const onlineCount = computed(
  () => connections.value.filter((c) => c.status === 'online').length,
)

/** 从 Go 服务加载卡片；服务不可达时回落到内置演示数据（保持 UI 可完整演示）。 */
let loadConnectionsSeq = 0

export async function loadConnections(): Promise<void> {
  const requestSeq = ++loadConnectionsSeq
  const list = await api.shells()
  // 并发刷新（建卡 / 编辑 / 启动 / 手动刷新）只采纳最新一次请求，
  // 避免较早的旧列表在最后覆盖刚创建或刚更新的卡片。
  if (requestSeq !== loadConnectionsSeq) return
  online.value = !isOffline()
  if (online.value) {
    // 刷新列表时保留本次运行期探测到的 serverInfo/OS/延迟（DB 只持久化 os/version/lastOnline）。
    const previous = new Map(connections.value.map((c) => [c.name, c]))
    cards.value = list
    connections.value = list.map((card) => {
      const c = cardToConnection(card)
      const old = previous.get(card.name)
      if (old && old.url === c.url && old.type === c.type) {
        c.serverInfo = old.serverInfo || c.serverInfo
        c.os = c.os || old.os
        c.latencyMs = old.latencyMs
      }
      return c
    })
  } else {
    cards.value = []
    connections.value = fakeConnections()
  }
  // 新建卡片的 id 最大：最新添加的排在最前（侧栏按数组顺序分组渲染）。
  cards.value.sort((a, b) => b.id - a.id)
  connections.value.sort((a, b) => b.id - a.id)
  // 清理已删除/已改名卡片的绕过状态，避免同名新卡继承旧标记。
  const names = new Set(cards.value.map((c) => c.name))
  const kept = Object.entries(bypassStatus.value).filter(([name]) => names.has(name))
  if (kept.length !== Object.keys(bypassStatus.value).length) {
    bypassStatus.value = Object.fromEntries(kept)
  }
  const keptConsent = Object.entries(bypassConsent.value).filter(([name]) => names.has(name))
  if (keptConsent.length !== Object.keys(bypassConsent.value).length) {
    bypassConsent.value = Object.fromEntries(keptConsent)
  }
  // 对齐 Java：启动/刷新后不自动选中任何卡片（双击连接后才打开详情区）。
  // 只在已选中的卡片被删除时清空选择；已打开的会话也要剔除已删除的卡片。
  const ids = new Set(connections.value.map((c) => c.id))
  openSessionIds.value = openSessionIds.value.filter((id) => ids.has(id))
  if (openSessionIds.value.length === 0) workspaceMinimized.value = false
  if (selectedId.value !== null && !ids.has(selectedId.value)) {
    selectedId.value = openSessionIds.value[0] ?? null
    const restored = selectedId.value != null ? sessionTabs[String(selectedId.value)] : undefined
    tab.value = restored ?? 'sysinfo'
  }
  if (focusedId.value !== null && !ids.has(focusedId.value)) {
    focusedId.value = selectedId.value
  }
}

/** 按 name 找真实卡片。 */
export function cardByName(name: string): ShellCard | null {
  return cards.value.find((c) => c.name === name) ?? null
}

/**
 * 就地更新一张卡片的连接视图（可选同步底层 card）。
 * 测试 / 编辑 / 移动分组等单卡操作只改这一条，不再全量 loadConnections()：
 * 全量重建会用库里旧的 alive 覆盖刚探测到的状态，也会把其他卡片的心跳闪回旧值。
 */
export function patchConnectionByName(
  name: string,
  patch: Partial<Connection>,
  cardPatch?: Partial<ShellCard>,
): void {
  const c = connections.value.find((x) => x.name === name)
  if (c) Object.assign(c, patch)
  if (cardPatch) {
    const card = cards.value.find((x) => x.name === name)
    if (card) Object.assign(card, cardPatch)
  }
}

/** 已有分组名（卡片编辑的分组输入提示用）。 */
export const groupNames = computed(() => {
  const seen = new Set<string>()
  for (const c of cards.value) {
    const g = c.group.trim()
    if (g) seen.add(g)
  }
  return [...seen].sort()
})

export function selectConnection(id: number): void {
  selectedId.value = id
  focusedId.value = id
}

/** 打开（或激活）一个 WebShell 会话；target 不传时沿用该会话上次的功能页。 */
export function openSession(id: number, target?: TabKey): void {
  if (!openSessionIds.value.includes(id)) openSessionIds.value.push(id)
  workspaceMinimized.value = false
  workspaceCollapsed.value = false
  sidebarCollapsed.value = true
  selectedId.value = id
  focusedId.value = id
  const next = target ?? sessionTabs[String(id)] ?? 'sysinfo'
  tab.value = next
  if (!isGlobalTab(next)) sessionTabs[String(id)] = next
}

/** 仅激活已打开的会话（切换顶部会话标签时用）。 */
export function activateSession(id: number): void {
  if (!openSessionIds.value.includes(id)) return openSession(id)
  workspaceMinimized.value = false
  workspaceCollapsed.value = false
  selectedId.value = id
  focusedId.value = id
  const next = sessionTabs[String(id)] ?? 'sysinfo'
  tab.value = next
  if (!isGlobalTab(next)) sessionTabs[String(id)] = next
}

/** 关闭会话；关闭当前会话时自动切到相邻会话。 */
export function closeSession(id: number): void {
  const idx = openSessionIds.value.indexOf(id)
  if (idx < 0) return
  openSessionIds.value.splice(idx, 1)
  delete sessionTabs[String(id)]
  if (openSessionIds.value.length === 0) {
    workspaceMinimized.value = false
    sidebarCollapsed.value = false
  }
  const next = openSessionIds.value[Math.min(idx, openSessionIds.value.length - 1)] ?? null
  if (focusedId.value === id) focusedId.value = next
  if (selectedId.value !== id) return
  selectedId.value = next
  workspaceMinimized.value = false
  const nextTab = next != null ? sessionTabs[String(next)] ?? 'sysinfo' : 'sysinfo'
  tab.value = nextTab
  if (next != null && !isGlobalTab(nextTab)) sessionTabs[String(next)] = nextTab
}

/** 最小化全部已打开的 WebShell（保留会话标签，方便随时恢复）。 */
export function minimizeAllSessions(): void {
  if (openSessionIds.value.length === 0) return
  selectedId.value = null
  workspaceMinimized.value = true
}

/** 关闭全部 WebShell 会话（不含卡片本身）。 */
export function closeAllSessions(): void {
  openSessionIds.value = []
  sidebarCollapsed.value = false
  for (const k of Object.keys(sessionTabs)) delete sessionTabs[k]
  selectedId.value = null
  workspaceMinimized.value = false
  tab.value = 'sysinfo'
}

/** 恢复第一个已最小化的会话。 */
export function restoreFirstSession(): void {
  if (openSessionIds.value.length === 0) return
  activateSession(openSessionIds.value[0] as number)
}

export function isSessionOpen(id: number): boolean {
  return openSessionIds.value.includes(id)
}

/** 打开卡片编辑对话框；card 为 null 表示新建。 */
export function openCardDialog(card: ShellCard | null = null): void {
  cardDialogEditing.value = card
  cardDialogOpen.value = true
}

export function removeConnection(id: number): void {
  const name = connections.value.find((c) => c.id === id)?.name
  connections.value = connections.value.filter((c) => c.id !== id)
  if (name) {
    cards.value = cards.value.filter((c) => c.name !== name)
    setBypassStatus(name, null)
    clearBypassConsent(name)
  }
  closeSession(id)
  if (focusedId.value === id) focusedId.value = null
  if (selectedId.value === id) selectedId.value = null
}

// ---- 布局偏好持久化（asp.ui.v1）----
// 只记住侧栏宽度/折叠、过滤与分组；会话/tab/工作目录不做持久化，
// 启动一律从干净状态开始（不恢复上次打开的会话）。

const UI_KEY = 'asp.ui.v1'

interface PersistedUI {
  v: 1
  width: number
  collapsed: boolean
  /** 右侧工作区是否整体隐藏。 */
  mainHidden?: boolean
  filter: string
  /** 单选分组 key；空串 = 全部。旧版本没有该字段时默认「最近」。 */
  group?: string
}

function readUI(): PersistedUI | null {
  try {
    const raw = localStorage.getItem(UI_KEY)
    if (!raw) return null
    const p = JSON.parse(raw) as Partial<PersistedUI>
    if (p.v !== 1) return null
    return {
      v: 1,
      width: Number.isFinite(p.width) ? (p.width as number) : 280,
      collapsed: p.collapsed === true,
      mainHidden: p.mainHidden === true,
      filter: typeof p.filter === 'string' ? p.filter : '',
      group: typeof p.group === 'string' ? p.group : 'recent',
    }
  } catch {
    return null
  }
}

const persistedUI = readUI()
if (persistedUI) {
  sidebarWidth.value = Math.min(420, Math.max(220, persistedUI.width))
  const urlSidebar = new URLSearchParams(window.location.search).get('sidebar')
  sidebarCollapsed.value = urlSidebar ? urlSidebar === 'collapsed' : persistedUI.collapsed
  workspaceCollapsed.value = persistedUI.mainHidden === true
  sidebarFilter.value = persistedUI.filter
  sidebarGroup.value = persistedUI.group ?? 'recent'
}

let saveTimer = 0
function saveUI(): void {
  try {
    const state: PersistedUI = {
      v: 1,
      width: sidebarWidth.value,
      collapsed: sidebarCollapsed.value,
      mainHidden: workspaceCollapsed.value,
      filter: sidebarFilter.value,
      group: sidebarGroup.value,
    }
    localStorage.setItem(UI_KEY, JSON.stringify(state))
  } catch {
    /* localStorage 不可用（隐私模式）时忽略 */
  }
}

function scheduleSaveUI(): void {
  window.clearTimeout(saveTimer)
  saveTimer = window.setTimeout(saveUI, 400)
}

watch(
  [sidebarWidth, sidebarCollapsed, workspaceCollapsed, sidebarFilter, sidebarGroup],
  scheduleSaveUI,
  { deep: true },
)
window.addEventListener('beforeunload', saveUI)
