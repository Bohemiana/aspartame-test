<script setup lang="ts">
import {
  Bug,
  ChevronRight,
  Copy,
  Download,
  FolderInput,
  Pencil,
  Plug,
  Plus,
  RotateCw,
  Search,
  Server,
  Star,
  Trash2,
} from '@lucide/vue'
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'

import { confirmAction } from '../composables/useConfirm'
import { useConnect, probeConnection } from '../composables/useConnection'
import {
  CARD_MID_MS,
  CARD_RECENT_MS,
  isFavorite,
  isFrequent,
  toggleFavorite,
} from '../composables/useCardMeta'
import { useHotkey } from '../composables/useHotkeys'
import { useToast } from '../composables/useToast'
import { api } from '../lib/api'
import { toCardArrayJSON, toCardJSON } from '../lib/cardcodec'
import { t } from '../lib/i18n'
import { saveTextLocally } from '../lib/saveLocal'
import type { Connection } from '../lib/types'
import {
  activateSession,
  bypassStatusOf,
  cardByName,
  cards,
  connections,
  focusConnection,
  focusedId,
  groupNames,
  isSessionOpen,
  loadConnections,
  online,
  openCardDialog,
  patchConnectionByName,
  removeConnection,
  revealCardRequest,
  selected,
  sidebarFilter,
  sidebarGroup,
} from '../store'
import Badge from './ui/Badge.vue'
import IconBtn from './ui/IconBtn.vue'
import MemshellDialog from './MemshellDialog.vue'
import Scroll from './ui/Scroll.vue'
import Tip from './ui/Tip.vue'

const props = defineProps<{ collapsible?: boolean }>()

const toast = useToast()
const { connect: connectTo } = useConnect()
/** 过滤词与当前分组存在 store 里（空串 = 全部），随布局持久化。 */
const filter = sidebarFilter
const currentGroup = sidebarGroup
const refreshing = ref(false)

/** 分组 chip 单选：点已选中的 chip 保持不变，点「全部」清空筛选。 */
function selectGroup(key: string): void {
  currentGroup.value = key
}

// ---- 默认分组：最近（5 天内） / 常用（打开 ≥3 次） / 近半月（15 天内） / 历史（更早） / 收藏 ----
// 收藏优先；常用/时间分组只对「未分组」卡片生效，用户手动分组不被自动覆盖。
// 分组 chip 与折叠状态都用稳定的 key，显示名跟随 i18n（切语言后选中状态不会丢）。
type GroupKey = 'fav' | 'recent' | 'frequent' | 'mid' | 'archive' | `u:${string}`

const collapsedGroups = ref<Set<string>>(new Set())

watch(revealCardRequest, async (request) => {
  if (!request) return
  // 新卡片优先保证可见：清除已折叠分组；筛选与分组由 revealCreatedCard 重置。
  collapsedGroups.value = new Set()
  await nextTick()
  if (!request.name) return
  for (const el of document.querySelectorAll<HTMLElement>('[data-card-name]')) {
    if (el.dataset.cardName !== request.name) continue
    el.scrollIntoView({ block: 'nearest' })
    break
  }
})

function isDefaultGroupName(name: string): boolean {
  const g = name.trim()
  return !g || g === '未分组'
}

/** 时间桶：5 天内=最近；15 天内=近半月；更早=历史。时间未知按最近处理。 */
function timeBucket(c: Connection): 'recent' | 'mid' | 'archive' {
  const ts = (c.lastSeen || '').trim()
  if (!ts) return 'recent'
  const t = Date.parse(ts.replace(' ', 'T'))
  if (!Number.isFinite(t)) return 'recent'
  const age = Date.now() - t
  if (age <= CARD_RECENT_MS) return 'recent'
  if (age <= CARD_MID_MS) return 'mid'
  return 'archive'
}

function cardGroupKey(c: Connection): GroupKey {
  // 「全部」视图里的主分组：收藏优先；其余按手动分组 → 常用 → 时间。
  if (isFavorite(c.name)) return 'fav'
  const g = (c.group || '').trim()
  if (!isDefaultGroupName(g)) return `u:${g}`
  if (isFrequent(c.name)) return 'frequent'
  return timeBucket(c)
}

/**
 * chip 是「独立筛选视图」而不是互斥桶：
 * 最近/近半月/历史只看使用时间，常用/收藏/手动分组各自独立；
 * 因此一张卡片可以同时出现在「最近」和「收藏」里，切换 chip 不会漏卡。
 */
function matchesGroup(c: Connection, key: string): boolean {
  if (!key) return true
  switch (key) {
    case 'recent':
      return timeBucket(c) === 'recent'
    case 'mid':
      return timeBucket(c) === 'mid'
    case 'archive':
      return timeBucket(c) === 'archive'
    case 'frequent':
      return isFrequent(c.name)
    case 'fav':
      return isFavorite(c.name)
    default:
      return key.startsWith('u:') && (c.group || '').trim() === key.slice(2)
  }
}

function groupLabel(key: GroupKey): string {
  switch (key) {
    case 'fav':
      return t('sidebar.group.fav')
    case 'frequent':
      return t('sidebar.group.frequent')
    case 'recent':
      return t('sidebar.group.recent')
    case 'mid':
      return t('sidebar.group.mid')
    case 'archive':
      return t('sidebar.group.archive')
    default:
      return key.slice(2)
  }
}

/** 分组排序：最近 → 常用 → 近半月 → 历史 → 收藏 → 手动分组。 */
function groupRank(key: string): number {
  if (key === 'recent') return 0
  if (key === 'frequent') return 1
  if (key === 'mid') return 2
  if (key === 'archive') return 3
  if (key === 'fav') return 4
  return 5
}

function latestActivity(list: Connection[]): number {
  let max = 0
  for (const c of list) {
    const t = Date.parse((c.lastSeen || '').replace(' ', 'T'))
    if (Number.isFinite(t) && t > max) max = t
  }
  return max
}

const allGroups = computed(() => {
  // 默认分组始终给出 chip（最近 / 常用 / 近半月 / 历史 / 收藏），
  // 即使暂时没有卡片也保持入口可见；手动分组按卡片上的 group 字段补充。
  const keys = new Set<string>(['recent', 'frequent', 'mid', 'archive', 'fav'])
  for (const c of connections.value) {
    const g = (c.group || '').trim()
    if (!isDefaultGroupName(g)) keys.add(`u:${g}`)
  }
  return [...keys]
    .map((key) => ({ key: key as GroupKey, name: groupLabel(key as GroupKey) }))
    .sort((a, b) => groupRank(a.key) - groupRank(b.key))
})

const filtered = computed(() => {
  const q = filter.value.trim().toLowerCase()
  const picked = currentGroup.value
  let list = connections.value
  if (picked) list = list.filter((c) => matchesGroup(c, picked))
  if (q) {
    list = list.filter(
      (c) =>
        c.name.toLowerCase().includes(q) ||
        c.url.toLowerCase().includes(q) ||
        c.type.toLowerCase().includes(q),
    )
  }
  // 单选 chip：只渲染当前筛选视图；「全部」才按主分组分节。
  if (picked) {
    if (!list.length) return []
    return [{ key: picked as GroupKey, name: groupLabel(picked as GroupKey), list }]
  }
  const buckets = new Map<string, Connection[]>()
  for (const c of list) {
    const key = cardGroupKey(c)
    const arr = buckets.get(key) ?? []
    arr.push(c)
    buckets.set(key, arr)
  }
  const out = [...buckets.entries()].map(([key, l]) => ({
    key: key as GroupKey,
    name: groupLabel(key as GroupKey),
    list: l,
  }))
  out.sort(
    (a, b) => groupRank(a.key) - groupRank(b.key) || latestActivity(b.list) - latestActivity(a.list),
  )
  return out
})

function toggleGroupCollapse(key: string): void {
  const next = new Set(collapsedGroups.value)
  if (next.has(key)) next.delete(key)
  else next.add(key)
  collapsedGroups.value = next
}

function isGroupCollapsed(key: string): boolean {
  // 单选 chip 是明确筛选：即使之前折叠过该分组，也必须展开显示结果。
  if (currentGroup.value) return false
  return collapsedGroups.value.has(key)
}

/** 星标收藏：收藏后卡片自动进「收藏」分组。 */
function toggleFav(c: Connection): void {
  const added = toggleFavorite(c.name)
  toast.ok(
    added ? t('sidebar.toast.favAdded') : t('sidebar.toast.favRemoved'),
    c.name,
  )
}

const total = computed(() => connections.value.length)

/** 心跳图标（对齐 Java ShellItemCard：heartbeat_green.png / heartbeat_red.png）。 */
function heartbeatSrc(c: Connection): string {
  return c.status === 'online' ? '/icons/heartbeat_green.png' : '/icons/heartbeat_red.png'
}

/** OS 图标（对齐 Java ShellItemCard.updateOsType）：识别到系统后显示，离线时保留上次识别结果。 */
function osIconSrc(c: Connection): string {
  if (!c.os) return ''
  const os = c.os.toLowerCase()
  if (os.includes('win')) return '/icons/windows.png'
  if (
    ['linux', 'unix', 'mac', 'darwin', 'ubuntu', 'debian', 'centos', 'freebsd', 'red hat', 'rocky', 'alpine'].some(
      (k) => os.includes(k),
    )
  ) {
    return '/icons/linux.png'
  }
  return ''
}

/**
 * 进入卡片：先测活，成功才打开右侧页面；失败只弹右下角失败框。
 * 已打开且在线的卡片直接切换，不重复测活。
 */
function connect(c: Connection): void {
  if (isSessionOpen(c.id) && c.status === 'online') {
    activateSession(c.id)
    return
  }
  void connectTo(c)
}

/** 单击：只点中卡片（高亮），不测活、不打开会话。 */
function focusCard(c: Connection): void {
  focusConnection(c.id)
}

/** 双击卡片才进入：先测活，成功打开工作区，失败只在右下角提示。 */
function enterOnDouble(c: Connection): void {
  focusConnection(c.id)
  connect(c)
}

/** 卡片悬浮提示：显示完整 URL / 连接详情。 */
function cardTitle(c: Connection): string {
  const b = bypassStatusOf(c.name)
  const bypassLine = b
    ? b.auto
      ? t('sidebar.bypassAuto', { method: b.method })
      : t('sidebar.bypassFixed', { method: b.method })
    : ''
  return [
    t('sidebar.enterHint'),
    c.name,
    c.url,
    `${t('common.type')}: ${c.type}`,
    c.os ? `OS: ${c.os}` : '',
    c.serverInfo ? `Server: ${c.serverInfo}` : '',
    bypassLine ? `🛡 ${bypassLine}` : '',
    c.remark ? `📝 ${c.remark}` : '',
    c.lastSeen ? `🕐 ${c.lastSeen}` : '',
    c.version ? `🏷️ ${c.version}` : '',
    c.createTime ? `➕ ${c.createTime}` : '',
  ]
    .filter(Boolean)
    .join('\n')
}

/** 卡片行上的绕过徽标提示：实时状态优先，回退到卡片的固定手法。 */
function bypassTitle(c: Connection): string {
  const b = bypassStatusOf(c.name)
  if (!b) return ''
  const kind = t(b.auto ? 'sidebar.bypassAuto' : 'sidebar.bypassFixed', { method: b.method })
  return b.label && b.label !== b.method ? `${kind}\n${b.label}` : kind
}

/** URL 列展示值：名称本身就是 URL 时去掉协议前缀，避免整行出现两遍完全相同的地址。 */
function rowUrl(c: Connection): string {
  return c.url.trim().toLowerCase() === c.name.trim().toLowerCase()
    ? c.url.replace(/^https?:\/\//i, '')
    : c.url
}

/** 时间列统一显示为「年-月-日 时:分」；相对时间（刚刚/3 天前等）原样返回。 */
function fmtDateTime(s: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})/.exec(s.trim())
  return m ? `${m[1]}-${m[2]}-${m[3]} ${m[4]}:${m[5]}` : s
}

async function refresh(): Promise<void> {
  refreshing.value = true
  await loadConnections()
  // 刷新会按库里的 alive 重建 connections，状态可能是旧值；重新静默测活当前卡片。
  const c = selected.value
  if (c) void probeConnection(c)
  window.setTimeout(() => (refreshing.value = false), 450)
  toast.ok(t('sidebar.toast.refreshed'), t('sidebar.toast.refreshedBody', { n: total.value }))
}

// GL8：注册提示里承诺的快捷键（⌘R 刷新 / ⌘N 新建）
useHotkey('mod+r', () => void refresh())
useHotkey('mod+n', () => openCardDialog())

async function copyUrl(c: Connection): Promise<void> {
  try {
    await navigator.clipboard.writeText(c.url)
    toast.ok(t('sidebar.toast.urlCopied'), c.url)
  } catch {
    toast.err(t('sidebar.toast.copyFailed'), t('sidebar.toast.clipboardDenied'))
  }
}

/** 复制卡片 JSON（单卡完整包，可直接粘给 Java 版/另一台 Go 版导入）。 */
async function copyCardJSON(c: Connection): Promise<void> {
  const card = cardByName(c.name)
  if (!card) {
    toast.info(t('sidebar.toast.offlineExport'), t('sidebar.toast.offlineExportBody'))
    return
  }
  try {
    await navigator.clipboard.writeText(toCardJSON(card))
    toast.ok(t('sidebar.toast.cardCopied'), t('sidebar.toast.cardCopiedBody', { name: c.name }))
  } catch {
    toast.err(t('sidebar.toast.copyFailed'), t('sidebar.toast.clipboardDenied'))
  }
}

/** 测试连接（真实探活：GET /api/test；手动入口带 Toast，失败 5 秒后消失）。 */
async function testConnection(c: Connection): Promise<void> {
  if (!online.value) {
    toast.info(t('sidebar.toast.offlineTest'), t('sidebar.toast.offlineTestBody'))
    return
  }
  // probeConnection 直接写回这条 Connection 与底层 card.alive；不再全量刷新，
  // 否则库里的旧 alive 会把刚测到的状态覆盖掉，其他卡片心跳也会闪回旧值。
  const r = await probeConnection(c)
  if (r.success) {
    toast.success(t('sidebar.toast.testOk'), [c.name, r.os || c.os, r.serverInfo].filter(Boolean).join(' · '), 5000)
  } else {
    toast.err(t('sidebar.toast.testFailed'), r.message || c.name, 5000)
  }
}

function editCard(c: Connection): void {
  openCardDialog(cardByName(c.name))
}

async function remove(c: Connection): Promise<void> {
  if (!(await confirmAction(t('sidebar.confirmDeleteCard', { name: c.name }), { okText: t('common.delete') }))) return
  if (online.value) {
    // 真实写操作：删除服务端卡片成功后就地移除这一条（不整表刷新）
    void api
      .deleteShell(c.name)
      .then((r) => {
        if (r.success) {
          removeConnection(c.id)
          toast.ok(t('sidebar.toast.deleted'), c.name)
        } else {
          toast.err(t('sidebar.toast.deleteFailed'), r.message)
        }
      })
      .catch((e: unknown) => toast.err(t('sidebar.toast.deleteFailed'), String(e)))
    return
  }
  removeConnection(c.id)
  toast.info(t('sidebar.toast.deleted'), t('sidebar.toast.deletedOffline', { name: c.name }))
}

/** 移动到分组：只写这一张卡片，成功后就地更新侧栏分组（不整表刷新）。 */
async function moveToGroup(c: Connection, group: string): Promise<void> {
  const card = cardByName(c.name)
  if (!card) {
    toast.info(t('sidebar.toast.offlineTest'), t('sidebar.toast.offlineTestBody'))
    return
  }
  const next = group.trim()
  if ((card.group || '').trim() === next) return
  try {
    const r = await api.updateShell({ ...card, group: next }, card.name)
    if (!r.success) {
      toast.err(t('sidebar.toast.moveGroupFailed'), r.message)
      return
    }
    patchConnectionByName(c.name, { group: next || '未分组' }, { group: next })
    toast.ok(t('sidebar.toast.movedGroup', { group: next || t('sidebar.context.ungrouped') }), c.name)
  } catch (e) {
    toast.err(t('sidebar.toast.moveGroupFailed'), String(e))
  }
}

// ---- 卡片右键菜单（进入 / 测试 / 编辑 / 复制 / 删除）----
// 卡片是整行长条：单击只选中；双击/右键「进入」才测活，成功开页面、失败弹右下角 Toast。
const cardCtx = reactive({ open: false, x: 0, y: 0, groupOpen: false, card: null as Connection | null })

/** 右键菜单「移动到分组」候选：其他分组 +（当前有分组时）移出分组。 */
const moveTargets = computed(() => {
  const cur = (cardCtx.card?.group || '').trim()
  const out = groupNames.value
    .filter((g) => g !== cur)
    .map((g) => ({ label: g, value: g }))
  if (cur) out.push({ label: t('sidebar.context.ungrouped'), value: '' })
  return out
})

function openCardCtx(ev: MouseEvent, c: Connection): void {
  ev.preventDefault()
  ev.stopPropagation()
  closeBlankCtx()
  focusConnection(c.id)
  cardCtx.card = c
  cardCtx.groupOpen = false
  cardCtx.x = Math.max(4, Math.min(ev.clientX, window.innerWidth - 210))
  cardCtx.y = Math.max(4, Math.min(ev.clientY, window.innerHeight - 380))
  cardCtx.open = true
}

function closeCardCtx(): void {
  cardCtx.open = false
}

/** 执行右键菜单动作前先关菜单，避免菜单残留到连接后的界面。 */
function cardAction(fn: (c: Connection) => void): void {
  const c = cardCtx.card
  closeCardCtx()
  if (c) fn(c)
}

// ---- 内存马注入对话框（右键 JSP 卡片打开）----
const memOpen = ref(false)
const memCard = ref<Connection | null>(null)

function openMemshell(c: Connection): void {
  memCard.value = c
  memOpen.value = true
}

/** 仅 JSP 族卡片显示内存马入口（协议由卡片加密器决定，ECDH/MAGIC 才可用）。 */
function memshellVisible(c: Connection | null): boolean {
  return !!c && c.type.trim().toUpperCase() === 'JSP'
}

// ---- 空白区右键菜单（右键列表空白 → 单项「新增 Webshell」）----
const blankCtx = reactive({ open: false, x: 0, y: 0 })

function openBlankCtx(ev: MouseEvent): void {
  const el = ev.target as HTMLElement | null
  if (el?.closest('[data-card-row]')) {
    // 卡片上右键 → 交给卡片自己的菜单（openCardCtx 已 stopPropagation，这里只兜底）
    closeBlankCtx()
    return
  }
  ev.preventDefault()
  // 单菜单项 + 上下 padding，粗估高度 40px；右边留 190px 避免贴边溢出
  blankCtx.x = Math.min(ev.clientX, window.innerWidth - 190)
  blankCtx.y = Math.min(ev.clientY, window.innerHeight - 60)
  blankCtx.open = true
}

function closeBlankCtx(): void {
  blankCtx.open = false
}

function addFromBlank(): void {
  closeBlankCtx()
  openCardDialog()
}

/** 导出单张卡片到文件（进入「已保存文件」浮层）。 */
function exportCard(c: Connection): void {
  void saveTextLocally(`${c.name}.json`, toCardJSON(c))
}

/** 导出全部卡片到文件（进入「已保存文件」浮层）。 */
function exportAllCards(): void {
  closeBlankCtx()
  if (!cards.value.length) return
  void saveTextLocally(`aspartame-cards-${Date.now()}.json`, toCardArrayJSON(cards.value))
}

/** 卡片右键菜单里也提供「新增 Webshell」，与空白区右键一致。 */
function addFromCard(): void {
  closeCardCtx()
  openCardDialog()
}

/**
 * 全局右键兜底（侧栏常驻挂载，覆盖整个应用）：
 * - 输入框 / 文本域保留原生「复制 / 粘贴」菜单；
 * - 其余任何位置一律不显示浏览器 / WebView 默认菜单（刷新 / 另存为 / 打印 / 检查）；
 * - 卡片、文件行、自定义菜单、数据库树等已自行 preventDefault 的地方只关闭本组件的菜单；
 * - 仅 WebShell 卡片框内（侧栏）的空白处弹「新增 Webshell」，其他区域不再提供新增入口。
 */
function onGlobalContextMenu(ev: MouseEvent): void {
  const el = ev.target as HTMLElement | null
  const handled = ev.defaultPrevented
  const editable = !!el?.closest('input, textarea, [contenteditable="true"], [contenteditable=""]')
  if (!editable) ev.preventDefault()
  if (handled || editable || el?.closest('[data-card-row], [data-file-row], [data-ctx-menu], .menu-panel, .dialog-content')) {
    closeBlankCtx()
    closeCardCtx()
    return
  }
  closeCardCtx()
  if (!el?.closest('[data-webshell-list]')) {
    closeBlankCtx()
    return
  }
  openBlankCtx(ev)
}

function onGlobalKeydown(ev: KeyboardEvent): void {
  if (ev.key === 'Escape') {
    closeBlankCtx()
    closeCardCtx()
    return
  }
  // Ctrl/Cmd+C：复制当前选中的卡片 JSON（与右键「复制卡片 JSON」一致）。
  // 输入框、可编辑区、对话框内或存在文本选区时让位给原生复制。
  if (!(ev.ctrlKey || ev.metaKey) || ev.altKey || ev.shiftKey) return
  if (ev.key.toLowerCase() !== 'c') return
  if (document.querySelector('[role="dialog"]')) return
  const el = document.activeElement as HTMLElement | null
  if (el?.isContentEditable || el?.closest('input, textarea, select, [contenteditable="true"]')) return
  const sel = window.getSelection()
  if (sel && !sel.isCollapsed) return
  const c = connections.value.find((x) => x.id === focusedId.value)
  if (!c) return
  ev.preventDefault()
  void copyCardJSON(c)
}

function closeAllCtx(): void {
  closeBlankCtx()
  closeCardCtx()
}

onMounted(() => {
  window.addEventListener('click', closeAllCtx)
  window.addEventListener('contextmenu', onGlobalContextMenu)
  window.addEventListener('keydown', onGlobalKeydown)
})

onBeforeUnmount(() => {
  window.removeEventListener('click', closeAllCtx)
  window.removeEventListener('contextmenu', onGlobalContextMenu)
  window.removeEventListener('keydown', onGlobalKeydown)
})
</script>

<template>
  <aside data-webshell-list class="flex min-h-0 flex-col border-r border-line bg-app">
    <!-- 头部：标题 / 过滤 / 操作同一行，省出纵向空间 -->
    <div class="flex items-center gap-1.5 px-3 pt-3 pb-2">
      <span class="shrink-0 text-[11px] font-semibold tracking-[0.06em] text-ink-3 uppercase"
        >{{ t('sidebar.title') }}</span
      >
      <Badge class="shrink-0" tone="muted">{{ total }}</Badge>
      <div
        class="flex h-7 min-w-0 flex-1 items-center gap-1.5 rounded-md border border-line bg-surface px-2 transition-colors focus-within:border-accent/40"
      >
        <Search class="size-3 shrink-0 text-ink-3" />
        <input
          v-model="filter"
          :placeholder="t('sidebar.filterPlaceholder')"
          class="w-full min-w-0 bg-transparent text-[12px] outline-none placeholder:text-ink-3"
        />
      </div>
      <Tip :label="t('sidebar.refreshTip')">
        <IconBtn size="sm" @click="refresh">
          <RotateCw class="size-3.5" :class="refreshing && 'anim-spin'" />
        </IconBtn>
      </Tip>
      <Tip :label="t('sidebar.newTip')">
        <IconBtn size="sm" @click="openCardDialog()">
          <Plus class="size-3.5" />
        </IconBtn>
      </Tip>
    </div>

    <!-- 分组 chips：单选（默认「最近」= 5 天内）；「全部」在最后 -->
    <div v-if="connections.length > 0" class="flex flex-wrap items-center gap-1 px-3 pb-2">
      <button
        v-for="g in allGroups"
        :key="g.key"
        class="rounded-full border px-2 py-0.5 text-[10.5px] transition-colors"
        :class="
          currentGroup === g.key
            ? 'border-accent/60 bg-accent/15 text-ink'
            : 'border-line bg-surface text-ink-3 hover:text-ink-2'
        "
        @click="selectGroup(g.key)"
      >
        {{ g.name }}
      </button>
      <button
        class="rounded-full border px-2 py-0.5 text-[10.5px] transition-colors"
        :class="
          currentGroup === ''
            ? 'border-accent/60 bg-accent/15 text-ink'
            : 'border-line bg-surface text-ink-3 hover:text-ink-2'
        "
        @click="selectGroup('')"
      >
        {{ t('sidebar.groupAll') }}
      </button>
    </div>

    <!-- 列表 -->
    <Scroll class="min-h-0 flex-1">
      <!-- min-w：窄侧栏时保持各列完整，靠 Scroll 的横向拖动条查看隐藏列 -->
      <div class="@container min-h-full min-w-[934px] px-2 pb-1.5">
        <!-- Excel 式表头：固定列宽与数据列一一对应，滚动时吸顶 -->
        <div
          v-if="filtered.length > 0"
          class="sticky top-0 z-10 -mx-2 flex h-7 items-center gap-1.5 border-b border-line bg-app px-2 text-[10px] font-medium tracking-[0.04em] text-ink-3 select-none"
        >
          <span class="w-[44px] shrink-0" />
          <span class="w-[clamp(6rem,30%,16rem)] shrink-0">{{ t('sidebar.col.name') }}</span>
          <span class="w-[36px] shrink-0 text-center">{{ t('sidebar.col.type') }}</span>
          <span class="w-[68px] shrink-0 text-center">{{ t('sidebar.col.protocol') }}</span>
          <span class="w-[96px] shrink-0 text-right">{{ t('sidebar.col.version') }}</span>
          <span class="w-[118px] shrink-0 text-right">{{ t('sidebar.col.created') }}</span>
          <span class="w-[118px] shrink-0 text-right">{{ t('sidebar.col.lastUsed') }}</span>
          <span class="w-[46px] shrink-0 text-right">{{ t('sidebar.col.latency') }}</span>
          <span class="min-w-0 flex-1">{{ t('sidebar.col.url') }}</span>
        </div>
        <template v-for="g in filtered" :key="g.key">
          <button
            type="button"
            class="flex w-full items-center gap-1.5 px-1.5 pt-1.5 pb-0.5 text-[10.5px] font-medium tracking-[0.05em] text-ink-3 uppercase hover:text-ink-2"
            :title="
              g.key === 'archive'
                ? t('sidebar.group.archiveTip')
                : g.key === 'mid'
                  ? t('sidebar.group.midTip')
                  : ''
            "
            @click="toggleGroupCollapse(g.key)"
          >
            <ChevronRight class="size-3 shrink-0 transition-transform" :class="!isGroupCollapsed(g.key) && 'rotate-90'" />
            <span>{{ g.name }}</span>
            <Badge tone="muted">{{ g.list.length }}</Badge>
          </button>

          <!-- 单行表格化卡片：名称/语言/版本/时间/延迟固定列宽，URL 占满剩余宽度；
               各列逐行对齐，名称与 URL 超长省略；URL 与名称重复时不再显示。 -->
          <template v-if="!isGroupCollapsed(g.key)">
          <button
            v-for="c in g.list"
            :key="c.id"
            data-card-row
            :data-card-name="c.name"
            class="group relative flex h-8 w-full items-center gap-1.5 overflow-hidden rounded-md px-2 text-left transition-colors duration-100"
            :class="focusedId === c.id ? 'bg-active' : 'hover:bg-hover'"
            :title="cardTitle(c)"
            @click="focusCard(c)"
            @dblclick.stop="enterOnDouble(c)"
            @contextmenu.prevent.stop="openCardCtx($event, c)"
          >
            <span
              v-if="focusedId === c.id"
              class="absolute top-1 bottom-1 left-0 w-[2px] rounded-full bg-accent"
            />
            <span class="flex w-[44px] shrink-0 items-center gap-1">
              <img
                :src="heartbeatSrc(c)"
                class="block size-5"
                :class="c.status === 'checking' ? 'anim-pulse-soft opacity-70' : ''"
                alt=""
                draggable="false"
              />
              <img
                v-if="osIconSrc(c)"
                :src="osIconSrc(c)"
                :title="c.os"
                class="block size-5"
                alt=""
                draggable="false"
              />
              <span v-else class="size-5" />
            </span>
            <span class="w-[clamp(6rem,30%,16rem)] shrink-0 truncate text-[13px] font-medium text-ink">
              {{ c.name }}
            </span>
            <span
              class="inline-flex w-[36px] shrink-0 items-center justify-center rounded border border-line bg-surface px-1 text-[9.5px] leading-[14px] text-ink-3"
            >{{ c.type }}</span>
            <span
              class="w-[68px] shrink-0 truncate text-center text-[10px] text-ink-3"
              :title="c.encryptor || ''"
            >{{ c.encryptor || '' }}</span>
            <span
              class="w-[96px] shrink-0 truncate text-right text-[10px] text-ok nums"
              :title="c.version || ''"
            >{{ c.version || '' }}</span>
            <span
              class="w-[118px] shrink-0 truncate text-right text-[10px] text-ink-3 nums"
              :title="c.createTime || ''"
            >{{ c.createTime ? fmtDateTime(c.createTime) : '' }}</span>
            <span
              class="w-[118px] shrink-0 truncate text-right text-[10px] text-ink-3 nums"
              :title="c.lastSeen"
            >{{ c.lastSeen ? fmtDateTime(c.lastSeen) : '' }}</span>
            <span
              class="w-[46px] shrink-0 text-right text-[10px] text-ink-3 nums"
            >{{ c.status === 'online' && c.latencyMs > 0 ? `${c.latencyMs}ms` : '' }}</span>
            <span class="min-w-0 flex-1 truncate font-mono text-[10.5px] text-ink-3" :title="c.url">
              {{ rowUrl(c) }}
            </span>
            <!-- 绕过状态：自动/固定手法，悬停查看详情 -->
            <span
              v-if="bypassStatusOf(c.name)"
              class="grid size-4 shrink-0 place-items-center text-accent"
              :title="bypassTitle(c)"
            >
              <Bug class="size-3" />
            </span>
            <!-- 星标收藏：收藏的未分组卡片归入「收藏」分组 -->
            <span
              class="grid size-4 shrink-0 place-items-center rounded transition-all"
              :class="
                isFavorite(c.name)
                  ? 'text-warn opacity-100'
                  : 'text-ink-3 opacity-0 group-hover:opacity-100 hover:text-warn'
              "
              role="button"
              :title="isFavorite(c.name) ? t('sidebar.context.unfav') : t('sidebar.context.fav')"
              @click.stop="toggleFav(c)"
              @dblclick.stop
            >
              <Star class="size-3" :fill="isFavorite(c.name) ? 'currentColor' : 'none'" />
            </span>
            <span
              v-if="isSessionOpen(c.id)"
              class="shrink-0 text-[9.5px] leading-[14px] text-accent"
              :title="t('sidebar.sessionOpen')"
            >●</span>
          </button>
          </template>
        </template>

        <div v-if="filtered.length === 0" class="flex flex-col items-center gap-1 py-10 text-center">
          <Server class="size-5 text-ink-3" />
          <div class="text-[12px] text-ink-2">{{ t('sidebar.emptyTitle') }}</div>
          <div class="text-[11px] text-ink-3">{{ t('sidebar.emptyHint') }}</div>
          <button
            v-if="currentGroup"
            class="mt-2 rounded-md border border-line bg-surface px-2.5 py-1 text-[11px] text-ink-2 transition-colors hover:bg-hover hover:text-ink"
            @click="selectGroup('')"
          >
            {{ t('sidebar.viewAll') }}
          </button>
        </div>
      </div>
    </Scroll>

    <!-- 空白区右键菜单（右键列表空白 → 单项「新增 Webshell」） -->
    <div
      v-if="blankCtx.open"
      class="menu-panel pop-in fixed z-50"
      :style="{ left: `${blankCtx.x}px`, top: `${blankCtx.y}px` }"
      role="menu"
      @click.stop
      @contextmenu.prevent
    >
      <button class="menu-item" role="menuitem" @click="addFromBlank">
        <Plus class="size-3.5" /> {{ t('sidebar.context.addShell') }}
      </button>
      <div class="menu-sep" />
      <button class="menu-item" role="menuitem" @click="exportAllCards">
        <Download class="size-3.5" /> {{ t('sidebar.context.exportAll') }}
      </button>
    </div>

    <!-- 卡片右键菜单：进入 / 测试 / 编辑 / 复制 / 浏览器 / 删除 -->
    <div
      v-if="cardCtx.open"
      class="menu-panel pop-in fixed z-50 min-w-[196px]"
      :style="{ left: `${cardCtx.x}px`, top: `${cardCtx.y}px` }"
      role="menu"
      data-ctx-menu
      @click.stop
      @contextmenu.prevent.stop
    >
      <button class="menu-item" role="menuitem" @click="cardAction(connect)">
        <Plug class="size-3.5" /> {{ t('sidebar.context.enter') }}
      </button>
      <button class="menu-item" role="menuitem" @click="cardAction((c) => void testConnection(c))">
        <RotateCw class="size-3.5" /> {{ t('sidebar.context.test') }}
      </button>
      <button
        v-if="memshellVisible(cardCtx.card)"
        class="menu-item"
        role="menuitem"
        @click="cardAction(openMemshell)"
      >
        <Bug class="size-3.5" /> {{ t('sidebar.context.memshell') }}
      </button>
      <div class="menu-sep" />
      <button class="menu-item" role="menuitem" @click="cardAction(editCard)">
        <Pencil class="size-3.5" /> {{ t('sidebar.context.edit') }}
      </button>
      <button class="menu-item" role="menuitem" @click="cardAction(toggleFav)">
        <Star
          class="size-3.5"
          :fill="cardCtx.card && isFavorite(cardCtx.card.name) ? 'currentColor' : 'none'"
        />
        {{ cardCtx.card && isFavorite(cardCtx.card.name) ? t('sidebar.context.unfav') : t('sidebar.context.fav') }}
      </button>
      <button class="menu-item" role="menuitem" @click="cardAction((c) => void copyUrl(c))">
        <Copy class="size-3.5" /> {{ t('sidebar.context.copyUrl') }}
      </button>
      <button class="menu-item" role="menuitem" @click="cardAction((c) => void copyCardJSON(c))">
        <Copy class="size-3.5" /> {{ t('sidebar.context.copyCard') }}
      </button>
      <button class="menu-item" role="menuitem" @click="cardAction(exportCard)">
        <Download class="size-3.5" /> {{ t('sidebar.context.exportCard') }}
      </button>
      <div class="menu-sep" />
      <!-- 移动到分组：展开后就地列出其他分组，不额外弹层 -->
      <button
        class="menu-item"
        role="menuitem"
        :aria-expanded="cardCtx.groupOpen"
        @click="cardCtx.groupOpen = !cardCtx.groupOpen"
      >
        <FolderInput class="size-3.5" /> {{ t('sidebar.context.moveGroup') }}
        <ChevronRight
          class="ml-auto size-3.5 transition-transform"
          :class="cardCtx.groupOpen && 'rotate-90'"
        />
      </button>
      <div v-if="cardCtx.groupOpen" class="max-h-44 overflow-y-auto pb-1 pl-5">
        <button
          v-for="g in moveTargets"
          :key="g.value || '__none__'"
          class="menu-item text-ink-2"
          role="menuitem"
          @click="cardAction((c) => void moveToGroup(c, g.value))"
        >
          {{ g.label }}
        </button>
        <div v-if="moveTargets.length === 0" class="px-2 py-1 text-[10.5px] text-ink-3">
          {{ t('sidebar.context.ungrouped') }}
        </div>
      </div>
      <div class="menu-sep" />
      <button class="menu-item" role="menuitem" @click="addFromCard">
        <Plus class="size-3.5" /> {{ t('sidebar.context.addShell') }}
      </button>
      <button class="menu-item danger" role="menuitem" @click="cardAction(remove)">
        <Trash2 class="size-3.5" /> {{ t('sidebar.context.delete') }}
      </button>
    </div>

    <!-- 内存马注入对话框（右键 JSP 卡片 → 内存马注入…） -->
    <MemshellDialog v-if="memCard" v-model:open="memOpen" :name="memCard.name" :type="memCard.type" />
  </aside>
</template>
