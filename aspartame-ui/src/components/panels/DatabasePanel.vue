<script setup lang="ts">
import {
  Copy,
  Database,
  Download,
  LoaderCircle,
  Play,
  Plus,
} from '@lucide/vue'
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'

import { confirmAction } from '../../composables/useConfirm'
import { useToast } from '../../composables/useToast'
import { api } from '../../lib/api'
import { exportPayload, rowsToTsv, saveCsv } from '../../lib/dbExport'
import type { ExportFormat } from '../../lib/dbExport'
import { qualifiedName as buildQualifiedName } from '../../lib/dbIdent'
import { t } from '../../lib/i18n'
import type { DbConfig, DbConnection, DbQueryResult, DbTable } from '../../lib/types'
import { selectedCard } from '../../store'
import Badge from '../ui/Badge.vue'
import AppSelect from '../ui/AppSelect.vue'
import Btn from '../ui/Btn.vue'
import IconBtn from '../ui/IconBtn.vue'
import Tip from '../ui/Tip.vue'
import DbCellViewer from './db/DbCellViewer.vue'
import DbConnDialog from './db/DbConnDialog.vue'
import DbContextMenus from './db/DbContextMenus.vue'
import DbDataTab from './db/DbDataTab.vue'
import DbDesignTab from './db/DbDesignTab.vue'
import DbGrid from './db/DbGrid.vue'
import DbTabBar from './db/DbTabBar.vue'
import DbTree from './db/DbTree.vue'
import type { DataState, DbTab, DesignState, SqlState } from './db/types'

/**
 * 数据库工作台（Stage 6）：
 *  - 所有数据库操作都由目标服务器发起：选中 WebShell 卡片后，测试/查询/元数据
 *    一律交给该卡片目标机的脚本运行时（PHP/JSP/ASP/ASPX）执行；Aspartame 本机
 *    不直连数据库，也不走 agent/SOCKS5/TCP 代理转发，127.0.0.1 / localhost 按
 *    目标机解析。没有卡片时提示先选卡片，不发起任何 DB 请求。
 *  - SQLite 的文件路径同样按目标机解析。
 *  - 左侧连接树：保存的连接（CRUD）/ 库 / 表懒加载；
 *  - 右侧三页：SQL 查询（Ctrl+Enter/运行选中/历史/导出/复制）、数据浏览（分页/排序/筛选/右键复制）、表设计（列 + DDL）。
 */
const toast = useToast()

// ---- 连接树 ----

const conns = ref<DbConnection[]>([])
const active = ref<DbConnection | null>(null)
const status = ref<'idle' | 'connecting' | 'ready' | 'error'>('idle')
const statusMsg = ref('')
const dbs = ref<string[]>([])
const expandedDb = ref('')
const tablesOf = ref<Record<string, DbTable[]>>({})
const loadingTables = ref('')
const tableFilter = ref('')

const dlgOpen = ref(false)
const dlgEditing = ref<DbConnection | null>(null)

// 数据库操作一律由目标服务器执行：这里必须和 DbConnDialog.config() 用同一个
// card，否则会出现“测试成功、打开失败”。没有卡片就不允许发起任何 DB 请求。
const tunnelCard = computed(() => selectedCard.value?.name ?? '')

function cfgOf(c: DbConnection): DbConfig {
  return {
    type: c.type,
    host: c.host,
    port: c.port,
    database: c.database,
    username: c.username,
    password: c.password,
    sid: c.sid, // DB24：Oracle SID / 服务名
    card: tunnelCard.value,
  }
}

/** Oracle 的"库"是 schema；其余驱动 database 即库名。 */
function dbParams(db: string): { database: string; schema: string } {
  return active.value?.type === 'oracle' ? { database: '', schema: db } : { database: db, schema: '' }
}

async function loadConnections(): Promise<void> {
  const card = tunnelCard.value
  if (!card) {
    conns.value = []
    return
  }
  conns.value = await api.dbConnections(card)
}

// 双击连接行会触发两次 click：同一连接正在连接时忽略后续请求；
// 切到另一条连接时用序号丢弃前一条连接的迟到响应，避免把新连接覆盖成旧状态。
let openSeq = 0

async function openConn(c: DbConnection): Promise<void> {
  if (status.value === 'connecting' && active.value?.id === c.id) return
  const seq = ++openSeq
  active.value = c
  status.value = 'connecting'
  statusMsg.value = ''
  dbs.value = []
  expandedDb.value = ''
  tablesOf.value = {}
  tableFilter.value = ''
  tabs.value = []
  activeTabId.value = 0
  for (const k of Object.keys(sqlStates)) delete sqlStates[Number(k)]
  sqlSeq = 0
  if (!tunnelCard.value) {
    status.value = 'error'
    statusMsg.value = t('db.needCardHint')
    return
  }
  const test = await api.dbTest(cfgOf(c))
  if (seq !== openSeq) return
  if (!test.success) {
    status.value = 'error'
    statusMsg.value = test.message
    return
  }
  statusMsg.value = test.message
  const res = await api.dbDatabases(cfgOf(c))
  if (seq !== openSeq) return
  if (!res.success) {
    status.value = 'error'
    statusMsg.value = res.message ?? t('db.err.dbList')
    return
  }
  dbs.value = res.databases
  status.value = 'ready'
  ensureSqlTab()
  if (dbs.value.length === 1) void expandDb(dbs.value[0] as string)
}

async function expandDb(db: string): Promise<void> {
  if (expandedDb.value === db) {
    expandedDb.value = ''
    return
  }
  expandedDb.value = db
  if (tablesOf.value[db] || !active.value) return
  await refreshTables(db)
}

async function refreshTables(db: string): Promise<void> {
  const c = active.value
  if (!c) return
  loadingTables.value = db
  try {
    const p = dbParams(db)
    const res = await api.dbTables(cfgOf(c), p.database, p.schema)
    tablesOf.value = { ...tablesOf.value, [db]: res.detail ?? [] }
    // DB11：节点刷新后失效该库的旧页签缓存（设计列/数据页按需重取）
    for (const tab of tabs.value) {
      if (tab.database !== db) continue
      delete designStates[tab.id]
      delete dataStates[tab.id]
      if (tab.id === activeTabId.value) {
        if (tab.kind === 'data') void loadData(tab, false)
        else if (tab.kind === 'design') void loadDesign(tab)
      }
    }
    if (!res.success && res.message) toast.info(t('db.toast.tableFailed'), res.message)
  } finally {
    loadingTables.value = ''
  }
}

const visibleTables = computed<DbTable[]>(() => {
  const list = tablesOf.value[expandedDb.value] ?? []
  const q = tableFilter.value.trim().toLowerCase()
  return q ? list.filter((t) => t.name.toLowerCase().includes(q)) : list
})

const tableGroups = computed(() => {
  const tables: DbTable[] = []
  const views: DbTable[] = []
  for (const t of visibleTables.value) {
    if ((t.type ?? '').toUpperCase().includes('VIEW')) views.push(t)
    else tables.push(t)
  }
  return [
    { key: 'table', label: t('db.groupTables', { n: tables.length }), list: tables },
    { key: 'view', label: t('db.groupViews', { n: views.length }), list: views },
  ].filter((g) => g.list.length > 0)
})

function editConn(c: DbConnection): void {
  dlgEditing.value = c
  dlgOpen.value = true
}

function openNewConn(): void {
  dlgEditing.value = null
  dlgOpen.value = true
}

async function onDeleteConn(c: DbConnection): Promise<void> {
  // 对齐 Java DatabaseWorkbench.deleteConnection：删除前确认
  if (!(await confirmAction(t('db.confirmDeleteConn', { name: c.name }), { okText: t('common.delete') }))) return
  const card = tunnelCard.value
  if (!card) return
  void (async () => {
    const res = await api.dbConnectionDelete(c.id, card)
    if (!res.success) {
      toast.info(t('db.toast.deleteFailed'), res.message)
      return
    }
    toast.ok(t('db.toast.deleted'), c.name)
    if (active.value?.id === c.id) {
      active.value = null
      status.value = 'idle'
      tabs.value = []
    }
    await loadConnections()
  })()
}

function onSavedConn(saved: DbConnection): void {
  void (async () => {
    await loadConnections()
    const found = [...conns.value].reverse().find((x) => x.name === saved.name)
    if (found) void openConn(found)
  })()
}

// ---- 页签 ----

type Tab = DbTab

const tabs = ref<Tab[]>([])
const activeTabId = ref(0)
let tabSeq = 0
let sqlSeq = 0

const activeTab = computed<Tab | null>(() => tabs.value.find((t) => t.id === activeTabId.value) ?? null)

const sqlStates = reactive<Record<number, SqlState>>({})

// 切换 WebShell 后清空上一个目标的工作台状态：否则界面还会显示 A 的库/表，
// 下一次查询却带上 B 的卡片名，容易误操作。
watch(tunnelCard, () => {
  active.value = null
  status.value = 'idle'
  statusMsg.value = ''
  dbs.value = []
  expandedDb.value = ''
  tablesOf.value = {}
  tableFilter.value = ''
  tabs.value = []
  activeTabId.value = 0
  conns.value = []
  for (const k of Object.keys(sqlStates)) delete sqlStates[Number(k)]
  sqlSeq = 0
  // 连接按 WebShell 隔离：切卡片后重新加载当前卡片的连接。
  void loadConnections()
})

function sqlState(id = activeTabId.value): SqlState {
  if (!sqlStates[id]) sqlStates[id] = { text: 'SELECT * FROM users LIMIT 100;', result: null, history: [], log: [] }
  return sqlStates[id] as SqlState
}

// DB9：每个查询页签独立保存 SQL / 结果 / 历史（对齐 Java DatabaseWorkbench 的「查询-N」多页签）。
const sqlText = computed({
  get: () => sqlState().text,
  set: (v: string) => {
    sqlState().text = v
  },
})
const sqlResult = computed({
  get: () => sqlState().result,
  set: (v: DbQueryResult | null) => {
    sqlState().result = v
  },
})
const sqlHistory = computed({
  get: () => sqlState().history,
  set: (v: string[]) => {
    sqlState().history = v
  },
})

// DB15：执行日志（时间戳 + 成功/失败/DML 结果）
const sqlLog = computed({
  get: () => sqlState().log,
  set: (v: string[]) => {
    sqlState().log = v
  },
})

function logSql(line: string): void {
  const d = new Date()
  const p = (n: number): string => String(n).padStart(2, '0')
  const ts = `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
  sqlLog.value = [...sqlLog.value, `${ts} ${line}`].slice(-200)
}

function ensureSqlTab(): void {
  const n = ++sqlSeq
  const tab: Tab = { id: ++tabSeq, kind: 'sql', title: t('db.sqlTabN', { n }), database: '', table: '' }
  tabs.value = [tab, ...tabs.value]
  activeTabId.value = tab.id
}

function closeTab(id: number): void {
  const idx = tabs.value.findIndex((t) => t.id === id)
  if (idx < 0) return
  tabs.value.splice(idx, 1)
  if (activeTabId.value === id) activeTabId.value = tabs.value[Math.max(0, idx - 1)]?.id ?? 0
}

// ---- SQL 页 ----

const sqlRef = ref<HTMLTextAreaElement | null>(null)
const sqlRunning = ref(false)
const sqlMaxRows = ref(5000)
// DB15：结果 / 日志 视图切换
const sqlView = ref<'result' | 'log'>('result')

// 设为当前库（DB3，会话级；对齐 Java currentDb——只改本面板 SQL 查询的默认库，不落库）
const sessionDb = ref<Record<number, string>>({})

function queryCfg(c: DbConnection): DbConfig {
  const db = sessionDb.value[c.id]
  return db ? { ...cfgOf(c), database: db } : cfgOf(c)
}

function currentSql(): string {
  const el = sqlRef.value
  const full = sqlText.value
  if (el && el.selectionStart !== el.selectionEnd) return full.slice(el.selectionStart, el.selectionEnd)
  return full
}

async function runSql(): Promise<void> {
  const c = active.value
  if (!c || sqlRunning.value) return
  const sql = currentSql().trim()
  if (!sql) return
  sqlRunning.value = true
  sqlResult.value = null
  try {
    const res = await api.dbQuery(queryCfg(c), sql, sqlMaxRows.value)
    sqlResult.value = res
    if (res.success && res.isResultSet) {
      sqlHistory.value = [sql, ...sqlHistory.value.filter((h) => h !== sql)].slice(0, 5)
      logSql(t('db.log.queryOk', { n: res.rowCount ?? 0, ms: res.elapsedMs ?? 0, trunc: res.truncated ? t('db.truncated') : '' }))
    } else if (res.success) {
      logSql(t('db.log.dmlOk', { n: res.updateCount ?? 0, ms: res.elapsedMs ?? 0 }))
      // DDL/DML 后刷新当前展开库的表列表
      const db = expandedDb.value
      if (db) void refreshTables(db)
    } else {
      logSql(t('db.log.failed', { msg: res.message ?? '' }))
    }
  } catch (e) {
    logSql(t('db.log.failed', { msg: String(e) }))
  } finally {
    sqlRunning.value = false
  }
}

const sqlGrid = computed(() => (sqlResult.value?.isResultSet ? (sqlResult.value.columns ?? []) : null))

// ---- 数据页 ----

const dataStates = reactive<Record<number, DataState>>({})

function ensureData(id: number): DataState {
  if (!dataStates[id]) {
    dataStates[id] = {
      loading: false,
      offset: 0,
      limit: 100,
      orderBy: '',
      orderDir: 'asc',
      count: -1,
      err: '',
      result: null,
      filter: '',
    }
  }
  return dataStates[id] as DataState
}

function openDataTab(db: string, tbl: DbTable): void {
  const existing = tabs.value.find((x) => x.kind === 'data' && x.database === db && x.table === tbl.name)
  if (existing) {
    activeTabId.value = existing.id
    return
  }
  const tab: Tab = { id: ++tabSeq, kind: 'data', title: tbl.name, database: db, table: tbl.name }
  tabs.value.push(tab)
  activeTabId.value = tab.id
  void loadData(tab, true)
}

function openDesignTab(db: string, tbl: DbTable): void {
  const existing = tabs.value.find((x) => x.kind === 'design' && x.database === db && x.table === tbl.name)
  if (existing) {
    activeTabId.value = existing.id
    return
  }
  const tab: Tab = { id: ++tabSeq, kind: 'design', title: t('db.designTab', { name: tbl.name }), database: db, table: tbl.name }
  tabs.value.push(tab)
  activeTabId.value = tab.id
  void loadDesign(tab)
}

async function loadData(tab: Tab, resetOffset: boolean): Promise<void> {
  const c = active.value
  if (!c) return
  const st = ensureData(tab.id)
  if (resetOffset) st.offset = 0
  st.loading = true
  st.err = ''
  try {
    const p = dbParams(tab.database)
    const res = await api.dbTableData(
      cfgOf(c), p.database, tab.table, st.limit, st.offset, st.orderBy, st.orderDir, p.schema, st.filter,
    )
    if (!res.success) {
      st.err = res.message ?? t('db.err.queryFailed')
      st.result = null
      return
    }
    st.result = res
    // DB22：始终重算 COUNT（带同一过滤条件），分页/筛选后总数保持一致
    const cnt = await api.dbTableCount(cfgOf(c), p.database, tab.table, p.schema, st.filter)
    st.count = cnt.success ? cnt.count : -1
  } finally {
    st.loading = false
  }
}

function dataOf(tab: Tab): DataState {
  return ensureData(tab.id)
}

const dataRowsFiltered = computed<(string | null)[][]>(() => {
  const tab = activeTab.value
  if (!tab || tab.kind !== 'data') return []
  return dataStates[tab.id]?.result?.rows ?? []
})

function applyDataFilter(tab: Tab): void {
  const st = ensureData(tab.id)
  st.offset = 0
  st.count = -1
  void loadData(tab, true)
}

function sortBy(tab: Tab, col: string): void {
  const st = ensureData(tab.id)
  if (st.orderBy === col) st.orderDir = st.orderDir === 'asc' ? 'desc' : 'asc'
  else {
    st.orderBy = col
    st.orderDir = 'asc'
  }
  void loadData(tab, true)
}

function nextPage(tab: Tab): void {
  const st = ensureData(tab.id)
  st.offset += st.limit
  void loadData(tab, false)
}

function prevPage(tab: Tab): void {
  const st = ensureData(tab.id)
  st.offset = Math.max(0, st.offset - st.limit)
  void loadData(tab, false)
}

// DB14：页大小 / 页码跳转 / 首页 / 末页 / 总页数（对齐 Java TableDataTab 的分页条）。
function totalPages(tab: Tab): number {
  const st = ensureData(tab.id)
  if (st.count < 0) return 1
  return Math.max(1, Math.ceil(st.count / Math.max(1, st.limit)))
}

function currentPage(tab: Tab): number {
  const st = ensureData(tab.id)
  return Math.floor(st.offset / Math.max(1, st.limit)) + 1
}

function firstPage(tab: Tab): void {
  const st = ensureData(tab.id)
  st.offset = 0
  void loadData(tab, true)
}

function lastPage(tab: Tab): void {
  const st = ensureData(tab.id)
  st.offset = Math.max(0, (totalPages(tab) - 1) * st.limit)
  void loadData(tab, true)
}

function jumpToPage(tab: Tab, page: number): void {
  const st = ensureData(tab.id)
  const pages = totalPages(tab)
  const p = Number.isFinite(page) ? Math.min(Math.max(1, Math.floor(page)), pages) : 1
  st.offset = (p - 1) * st.limit
  void loadData(tab, true)
}

// ---- 单元格编辑（DB1：按主键写回，对等 Java TableDataTab.commitEdit） ----

async function commitCellEdit(
  tab: Tab,
  row: (string | null)[],
  column: string,
  value: string | null,
): Promise<void> {
  const c = active.value
  const st = ensureData(tab.id)
  const res = st.result
  if (!c || !res || !column) return
  const pkCols = res.primaryKeys ?? []
  if (pkCols.length === 0) {
    toast.err(t('db.toast.noPk'))
    return
  }
  const p = dbParams(tab.database)
  const pkValues = pkCols.map((pk) => {
    const idx = res.columns.indexOf(pk)
    return idx >= 0 ? (row[idx] ?? null) : null
  })
  try {
    const out = await api.dbTableUpdate(cfgOf(c), p.database, tab.table, p.schema, {
      column,
      value,
      pkColumns: pkCols,
      pkValues,
    })
    if (!out.success) {
      toast.err(t('db.toast.editFailed'), out.message)
      return
    }
    toast.ok(t('db.toast.editOk'), out.message)
    await loadData(tab, false)
  } catch (e) {
    toast.err(t('db.toast.editFailed'), e instanceof Error ? e.message : String(e))
  }
}

function onCellEdit(row: (string | null)[], column: string, value: string | null): void {
  const tab = activeTab.value
  if (tab?.kind === 'data') void commitCellEdit(tab, row, column, value)
}

function hasPk(tab: Tab): boolean {
  return (dataStates[tab.id]?.result?.primaryKeys?.length ?? 0) > 0
}

// ---- 设计页 ----

const designStates = reactive<Record<number, DesignState>>({})

function ensureDesign(id: number): DesignState {
  if (!designStates[id]) designStates[id] = { loading: false, err: '', columns: [], ddl: '' }
  return designStates[id] as DesignState
}

async function loadDesign(tab: Tab): Promise<void> {
  const c = active.value
  if (!c) return
  const st = ensureDesign(tab.id)
  st.loading = true
  st.err = ''
  try {
    const p = dbParams(tab.database)
    const res = await api.dbTableDesign(cfgOf(c), p.database, tab.table, p.schema)
    if (!res.success) {
      st.err = res.message ?? t('db.err.designFailed')
      return
    }
    st.columns = res.columns
    st.ddl = res.ddl
  } finally {
    st.loading = false
  }
}

function designOf(tab: Tab): DesignState {
  return ensureDesign(tab.id)
}

function copyDdl(tab: Tab): void {
  const ddl = ensureDesign(tab.id).ddl
  if (!ddl) return
  void navigator.clipboard.writeText(ddl).then(() => toast.ok(t('db.toast.ddlCopied')))
}

// ---- 导出 / 复制 / 右键菜单 ----

const exportFormat = ref<ExportFormat>('csv')

function copyRows(columns: string[], rows: (string | null)[][]): void {
  void navigator.clipboard.writeText(rowsToTsv(columns, rows)).then(() => toast.ok(t('db.toast.copied'), t('db.toast.copiedBody')))
}

function exportSql(): void {
  const r = sqlResult.value
  if (!r?.isResultSet) return
  void exportPayload(exportFormat.value, 'query', r.columns ?? [], r.rows ?? [], active.value?.type)
}

function exportData(tab: Tab): void {
  const st = ensureData(tab.id)
  if (!st.result) return
  void exportPayload(exportFormat.value, tab.table, st.result.columns, st.result.rows, active.value?.type)
}

function copyActiveRows(): void {
  const tab = activeTab.value
  if (!tab || tab.kind !== 'data') return
  const r = dataStates[tab.id]?.result
  if (r) copyRows(r.columns, r.rows)
}

const ctxMenu = reactive({
  open: false,
  x: 0,
  y: 0,
  cell: '',
  row: [] as (string | null)[],
  column: '',
  tab: null as Tab | null,
})

function onCellContext(ev: MouseEvent, value: string | null, row: (string | null)[], column: string): void {
  ev.preventDefault()
  closeTreeCtx()
  ctxMenu.open = true
  ctxMenu.x = Math.min(ev.clientX, window.innerWidth - 180)
  ctxMenu.y = Math.min(ev.clientY, window.innerHeight - 190)
  ctxMenu.cell = value ?? 'NULL'
  ctxMenu.row = row
  ctxMenu.column = column
  ctxMenu.tab = activeTab.value
}

function closeCtx(): void {
  ctxMenu.open = false
}

function copyCtxCell(): void {
  void navigator.clipboard.writeText(ctxMenu.cell)
  closeCtx()
}

function copyCtxRow(): void {
  void navigator.clipboard.writeText(ctxMenu.row.map((v) => v ?? '').join('\t'))
  closeCtx()
}

function copyCtxColumn(): void {
  void navigator.clipboard.writeText(ctxMenu.column)
  closeCtx()
}

// DB2：查看完整内容（截断单元格的原文，只读弹窗）
const cellView = ref<{ title: string; value: string } | null>(null)

function viewCtxFull(): void {
  cellView.value = { title: t('db.cellTitle', { col: ctxMenu.column }), value: ctxMenu.cell }
  closeCtx()
}

function copyCellView(): void {
  if (!cellView.value) return
  void navigator.clipboard.writeText(cellView.value.value).then(() => toast.ok(t('db.toast.copied')))
}

// DB2：设为 NULL（右键菜单；按主键写回 null）
function setCtxNull(): void {
  const tab = ctxMenu.tab
  const row = ctxMenu.row
  const column = ctxMenu.column
  closeCtx()
  if (!tab || tab.kind !== 'data' || !column) return
  void commitCellEdit(tab, row, column, null)
}

// ---- 树节点右键菜单（DB3：连接/库/表菜单；DB4：快速查询/TRUNCATE/DROP）----

type TreeCtxKind = 'conn' | 'db' | 'table'

const treeCtx = reactive({
  open: false,
  x: 0,
  y: 0,
  kind: '' as '' | TreeCtxKind,
  conn: null as DbConnection | null,
  db: '',
  table: null as DbTable | null,
})

function openTreeCtx(
  ev: MouseEvent,
  kind: TreeCtxKind,
  conn: DbConnection,
  db = '',
  table: DbTable | null = null,
): void {
  ev.preventDefault()
  closeCtx()
  treeCtx.open = true
  treeCtx.kind = kind
  treeCtx.conn = conn
  treeCtx.db = db
  treeCtx.table = table
  // 底边钳制按菜单高度粗估（表节点项最多）
  const h = kind === 'table' ? 400 : kind === 'conn' ? 250 : 120
  treeCtx.x = Math.min(ev.clientX, window.innerWidth - 200)
  treeCtx.y = Math.min(ev.clientY, window.innerHeight - h)
}

function closeTreeCtx(): void {
  treeCtx.open = false
}

// —— 连接节点 ——

function menuOpenConn(): void {
  const c = treeCtx.conn
  closeTreeCtx()
  if (c) void openConn(c)
}

// DB12：关闭连接（断开 + 清空库/表/页签，对齐 Java DatabaseWorkbench.closeConnection）
function menuCloseConn(): void {
  const c = treeCtx.conn
  closeTreeCtx()
  if (!c || active.value?.id !== c.id) return
  active.value = null
  status.value = 'idle'
  statusMsg.value = ''
  dbs.value = []
  expandedDb.value = ''
  tablesOf.value = {}
  tableFilter.value = ''
  tabs.value = []
  activeTabId.value = 0
  for (const k of Object.keys(sqlStates)) delete sqlStates[Number(k)]
  sqlSeq = 0
  toast.ok(t('db.toast.closed'), c.name)
}

function menuNewQuery(): void {
  const c = treeCtx.conn
  closeTreeCtx()
  if (!c) return
  if (active.value?.id === c.id && status.value === 'ready') ensureSqlTab()
  else void openConn(c) // 连接成功后 openConn 内部建 SQL 页
}

function menuEditConn(): void {
  const c = treeCtx.conn
  closeTreeCtx()
  if (!c) return
  dlgEditing.value = c
  dlgOpen.value = true
}

async function menuTestConn(): Promise<void> {
  const c = treeCtx.conn
  closeTreeCtx()
  if (!c) return
  await testConn(c)
}

// DB20：连接状态点 + 测试连接（耗时 ms）——对齐 Java DatabaseWorkbench 的在线/离线/错误图标与测试动作。
const connStates = reactive<Record<number, { state: 'unknown' | 'ok' | 'error'; ms: number }>>({})

async function testConn(c: DbConnection): Promise<void> {
  if (!tunnelCard.value) {
    toast.err(t('db.needCard'), t('db.needCardHint'))
    return
  }
  const start = performance.now()
  const res = await api.dbTest(cfgOf(c))
  const ms = Math.round(performance.now() - start)
  connStates[c.id] = { state: res.success ? 'ok' : 'error', ms }
  if (res.success) toast.ok(t('db.toast.testOk', { ms }))
  else toast.err(t('db.toast.testFailed'), res.message)
}

function menuRefreshConn(): void {
  const c = treeCtx.conn
  closeTreeCtx()
  if (!c) return
  void (async () => {
    await loadConnections()
    const fresh = conns.value.find((x) => x.id === c.id)
    if (fresh && active.value?.id === c.id) active.value = fresh
    if (active.value?.id === c.id && expandedDb.value) await refreshTables(expandedDb.value)
  })()
}

function menuDeleteConn(): void {
  const c = treeCtx.conn
  closeTreeCtx()
  if (c) onDeleteConn(c)
}

// —— 库节点 ——

function menuSetCurrentDb(): void {
  const c = treeCtx.conn
  const db = treeCtx.db
  closeTreeCtx()
  if (!c || !db) return
  sessionDb.value = { ...sessionDb.value, [c.id]: db }
  toast.ok(t('db.toast.currentDb', { name: db }))
}

function menuRefreshDb(): void {
  const db = treeCtx.db
  closeTreeCtx()
  if (db) void refreshTables(db)
}

// —— 表节点（DB4）——

// 引用名（与后端 dbwork.qualified 同口径）
function qualifiedName(db: string, table: string): string {
  const p = dbParams(db)
  return buildQualifiedName(active.value?.type, p.database, p.schema, table)
}

function menuOpenTable(): void {
  const { db, table } = treeCtx
  closeTreeCtx()
  if (table) openDataTab(db, table)
}

function menuOpenDesign(): void {
  const { db, table } = treeCtx
  closeTreeCtx()
  if (table) openDesignTab(db, table)
}

// DB11：表节点刷新（重取该库表列表 + 当前表页签缓存）
function menuRefreshTable(): void {
  const { db } = treeCtx
  closeTreeCtx()
  if (db) void refreshTables(db)
}

// 对齐 Java quickQuery：SELECT * FROM <引用名> LIMIT 100;
function menuQuickQuery(): void {
  const { db, table } = treeCtx
  closeTreeCtx()
  if (!table) return
  ensureSqlTab()
  sqlText.value = `SELECT * FROM ${qualifiedName(db, table.name)} LIMIT 100;`
  sqlResult.value = null
}

async function menuCountRows(): Promise<void> {
  const c = treeCtx.conn
  const { db, table } = treeCtx
  closeTreeCtx()
  if (!c || !table) return
  const p = dbParams(db)
  const res = await api.dbTableCount(cfgOf(c), p.database, table.name, p.schema)
  if (res.success) toast.ok(t('db.toast.countOk', { name: table.name, n: res.count }))
  else toast.err(t('db.toast.countFailed'))
}

// 对齐 Java exportTable：取快照直接导出 CSV（上限 1000 行为 Go table-data 硬顶，Java 为 10000）
async function menuExportTable(): Promise<void> {
  const c = treeCtx.conn
  const { db, table } = treeCtx
  closeTreeCtx()
  if (!c || !table) return
  const p = dbParams(db)
  const res = await api.dbTableData(cfgOf(c), p.database, table.name, 1000, 0, '', 'asc', p.schema)
  if (!res.success) {
    toast.err(t('db.toast.exportFailed'), res.message)
    return
  }
  void saveCsv(`${table.name}-${Date.now()}.csv`, res.columns, res.rows)
  toast.ok(t('db.toast.exportOk', { n: res.rowCount }))
}

function menuCopyTableName(): void {
  const { table } = treeCtx
  closeTreeCtx()
  if (table) void navigator.clipboard.writeText(table.name).then(() => toast.ok(t('db.toast.copied')))
}

// 破坏性操作（对齐 Java runDangerSql：SQL 文案 + 二次确认；执行后刷新树并收尾页签）
async function menuDanger(kind: 'truncate' | 'drop'): Promise<void> {
  const c = treeCtx.conn
  const { db, table } = treeCtx
  closeTreeCtx()
  if (!c || !table) return
  const sql =
    kind === 'truncate'
      ? `TRUNCATE TABLE ${qualifiedName(db, table.name)};`
      : `DROP TABLE ${qualifiedName(db, table.name)};`
  if (!(await confirmAction(t('db.danger.confirm', { sql })))) return
  void (async () => {
    const res = await api.dbQuery(cfgOf(c), sql)
    if (!res.success) {
      toast.err(t('db.toast.dangerFailed'), res.message)
      return
    }
    toast.ok(t('db.toast.dangerOk', { sql }))
    await refreshTables(db)
    for (const tab of [...tabs.value]) {
      if (tab.database !== db || tab.table !== table.name) continue
      if (kind === 'drop') closeTab(tab.id)
      else if (tab.kind === 'data') void loadData(tab, true)
    }
  })()
}

// ---- 生命周期 ----

onMounted(() => {
  void loadConnections()
  window.addEventListener('click', closeMenus)
})

onBeforeUnmount(() => {
  window.removeEventListener('click', closeMenus)
})

function closeMenus(): void {
  closeCtx()
  closeTreeCtx()
}

const runDisabled = computed(() => !active.value || sqlRunning.value)

// DB16：常用语句模板（对齐 Java SqlQueryTab 的模板菜单；{table} 会被当前库/表替换）。
const SQL_TEMPLATES = [
  { id: 'select', sql: 'SELECT * FROM {table} LIMIT 100;' },
  { id: 'count', sql: 'SELECT COUNT(*) FROM {table};' },
  { id: 'showTables', sql: 'SHOW TABLES;' },
  { id: 'showProcesslist', sql: 'SHOW PROCESSLIST;' },
  { id: 'showVariables', sql: "SHOW VARIABLES LIKE '%version%';" },
  { id: 'informationSchema', sql: 'SELECT table_name, table_rows FROM information_schema.tables;' },
]

function currentTableName(): string {
  const tab = activeTab.value
  if (tab && (tab.kind === 'data' || tab.kind === 'design') && tab.table) return tab.table
  const db = expandedDb.value
  const tables = tablesOf.value[db ?? ''] ?? []
  return tables[0]?.name ?? 'table'
}

function applyTemplate(id: string): void {
  const tpl = SQL_TEMPLATES.find((x) => x.id === id)
  if (!tpl) return
  const db = expandedDb.value
  const raw = currentTableName()
  const qualified = db && db !== 'main' && !raw.includes('.') ? `${db}.${raw}` : raw
  sqlText.value = tpl.sql.replace('{table}', qualified)
  void nextTick(() => sqlRef.value?.focus())
}

function clearSql(): void {
  sqlText.value = ''
  sqlResult.value = null
  void nextTick(() => sqlRef.value?.focus())
}

</script>

<template>
  <div class="flex h-full min-h-0">
    <DbTree
      v-model:table-filter="tableFilter"
      :conns="conns"
      :active="active"
      :status="status"
      :dbs="dbs"
      :expanded-db="expandedDb"
      :loading-tables="loadingTables"
      :table-groups="tableGroups"
      :tunnel-card="tunnelCard"
      :conn-states="connStates"
      @new-conn="openNewConn"
      @refresh-list="loadConnections"
      @open-conn="openConn"
      @expand-db="expandDb"
      @refresh-tables="refreshTables"
      @open-tree-ctx="openTreeCtx"
      @open-data-tab="openDataTab"
      @open-design-tab="openDesignTab"
      @test-conn="testConn"
      @edit-conn="editConn"
      @delete-conn="onDeleteConn"
    />

    <!-- 主区 -->
    <div class="flex min-w-0 flex-1 flex-col">
      <!-- 页签条 -->
      <DbTabBar
        v-if="active && tabs.length"
        :tabs="tabs"
        :active-tab-id="activeTabId"
        @activate="activeTabId = $event"
        @close="closeTab"
        @new-sql="ensureSqlTab"
      />

      <!-- 空状态 -->
      <div v-if="!active" class="flex flex-1 flex-col items-center justify-center gap-3 px-6 text-center text-ink-3">
        <Database class="size-7" />
        <p class="max-w-80 text-[12.5px]" :class="!tunnelCard && 'text-warn'">
          {{ !tunnelCard ? t('db.needCardHint') : conns.length === 0 ? t('db.emptyForShell') : t('db.pickConn') }}
        </p>
        <Btn variant="outline" size="sm" :disabled="!tunnelCard" @click="openNewConn">
          <Plus class="size-3.5" />{{ t('db.newConn') }}
        </Btn>
      </div>

      <div v-else-if="status === 'error'" class="flex flex-1 items-start justify-center overflow-auto px-6 py-8">
        <div class="w-full max-w-2xl rounded-lg border border-danger/30 bg-danger/5 p-4">
          <div class="flex items-center gap-2">
            <span class="size-1.5 shrink-0 rounded-full bg-danger" />
            <span class="text-[13px] font-medium text-danger">{{ t('db.connectFailed') }}</span>
            <span class="min-w-0 flex-1 truncate text-[10.5px] text-ink-3">{{ active.name }} · {{ active.type }}</span>
          </div>
          <p
            class="mt-2 max-h-48 overflow-auto rounded-md bg-app/60 p-2.5 font-mono text-[11.5px] leading-relaxed break-all whitespace-pre-wrap text-ink-2 select-text"
          >
            {{ statusMsg || t('db.connectFailed') }}
          </p>
          <p class="mt-2 text-[10.5px] text-ink-3">{{ t('db.driverHint') }}</p>
          <div class="mt-3 flex items-center gap-2">
            <Btn variant="primary" size="sm" @click="openConn(active)">{{ t('db.retry') }}</Btn>
            <Btn variant="outline" size="sm" @click="editConn(active)">{{ t('db.editConn') }}</Btn>
          </div>
        </div>
      </div>

      <div v-else-if="status === 'connecting'" class="flex flex-1 items-center justify-center gap-2 text-ink-3">
        <LoaderCircle class="size-4 anim-spin" />
        <span class="text-[12px]">{{ t('db.connectingName', { name: active.name }) }}</span>
      </div>

      <template v-else-if="activeTab">
        <!-- SQL 页 -->
        <div v-if="activeTab.kind === 'sql'" class="flex min-h-0 flex-1 flex-col">
          <div class="flex shrink-0 items-center gap-2 border-b border-line px-3 py-2">
            <Btn variant="primary" size="sm" :disabled="runDisabled" :loading="sqlRunning" @click="runSql">
              <Play class="size-3" />{{ t('db.run') }}
            </Btn>
            <span class="text-[10.5px] text-ink-3">{{ t('db.runHint') }}</span>
            <!-- DB16：常用语句模板 + 清空 -->
            <AppSelect
              :model-value="''"
              :options="[{ value: '', label: t('db.templates') }, ...SQL_TEMPLATES.map((tpl) => ({ value: tpl.id, label: tpl.sql }))]"
              class="h-6.5 rounded-md border border-line bg-app px-1.5 text-[10.5px] outline-none focus:border-accent/40"
              :title="t('db.templates')"
              @update:model-value="(v) => applyTemplate(String(v))"
            />
            <Btn variant="ghost" size="sm" :disabled="!sqlText" @click="clearSql">{{ t('db.clear') }}</Btn>
            <AppSelect
              v-model="sqlMaxRows"
              :options="[{ value: 500, label: '500' }, { value: 1000, label: '1000' }, { value: 5000, label: '5000' }, { value: 10000, label: '10000' }, { value: 1000000, label: t('db.unlimited') }]"
              class="h-6.5 rounded-md border border-line bg-app px-1.5 text-[10.5px] outline-none focus:border-accent/40"
              :title="t('db.maxRows')"
            />
            <span class="flex-1" />
            <span v-if="sqlResult" class="text-[10.5px] text-ink-3">
              {{
                sqlResult.success
                  ? sqlResult.isResultSet
                    ? t('db.rowsMs', { n: sqlResult.rowCount, ms: sqlResult.elapsedMs })
                    : t('db.affectedMs', { n: sqlResult.updateCount, ms: sqlResult.elapsedMs })
                  : ''
              }}
            </span>
            <Badge v-if="sqlResult?.truncated" tone="warn">{{ t('db.truncated') }}</Badge>
            <Tip :label="t('db.copyTsv')">
              <IconBtn size="sm" :disabled="!sqlGrid" @click="sqlResult?.isResultSet && copyRows(sqlResult.columns ?? [], sqlResult.rows ?? [])">
                <Copy class="size-3.5" />
              </IconBtn>
            </Tip>
            <AppSelect
              v-model="exportFormat"
              :options="[{ value: 'csv', label: 'CSV' }, { value: 'json', label: 'JSON' }, { value: 'sql', label: 'SQL' }]"
              class="h-6.5 rounded-md border border-line bg-app px-1.5 text-[10.5px] outline-none focus:border-accent/40"
              :title="t('db.exportFormat')"
            />
            <Tip :label="t('db.exportCsv')">
              <IconBtn size="sm" :disabled="!sqlGrid" @click="exportSql">
                <Download class="size-3.5" />
              </IconBtn>
            </Tip>
          </div>

          <div class="shrink-0 border-b border-line p-3">
            <div class="overflow-hidden rounded-lg border border-line bg-app focus-within:border-accent/40">
              <textarea
                ref="sqlRef"
                v-model="sqlText"
                rows="5"
                spellcheck="false"
                class="w-full resize-y bg-transparent p-3 font-mono text-[12.5px] leading-[1.6] text-ink outline-none placeholder:text-ink-3"
                :placeholder="t('db.sqlPlaceholder')"
                @keydown.ctrl.enter.prevent="runSql"
                @keydown.meta.enter.prevent="runSql"
                @keydown.f5.prevent="runSql"
              />
            </div>
            <div v-if="sqlHistory.length" class="mt-2 flex items-center gap-1.5">
              <span class="text-[10.5px] text-ink-3">{{ t('db.recent') }}</span>
              <button
                v-for="h in sqlHistory"
                :key="h"
                class="max-w-[220px] truncate rounded border border-line bg-surface px-1.5 py-0.5 font-mono text-[10.5px] text-ink-3 transition-colors hover:border-line-strong hover:text-ink"
                @click="sqlText = h"
              >
                {{ h }}
              </button>
            </div>
          </div>

          <div class="min-h-0 flex-1">
            <!-- DB15：结果 / 执行日志 两页签 -->
            <div class="flex h-7 shrink-0 items-center gap-1 border-b border-line px-3">
              <button
                class="h-full px-2 text-[11px] transition-colors"
                :class="sqlView === 'result' ? 'border-b-2 border-accent text-ink' : 'text-ink-3 hover:text-ink-2'"
                @click="sqlView = 'result'"
              >
                {{ t('db.tab.result') }}
              </button>
              <button
                class="h-full px-2 text-[11px] transition-colors"
                :class="sqlView === 'log' ? 'border-b-2 border-accent text-ink' : 'text-ink-3 hover:text-ink-2'"
                @click="sqlView = 'log'"
              >
                {{ t('db.tab.log') }}<span v-if="sqlLog.length" class="ml-1 text-[10px] text-ink-3">({{ sqlLog.length }})</span>
              </button>
            </div>
            <div v-if="sqlView === 'log'" class="h-full overflow-auto p-3">
              <pre v-if="sqlLog.length" class="font-mono text-[11px] leading-[1.7] whitespace-pre-wrap text-ink-2">{{ sqlLog.join('\n') }}</pre>
              <div v-else class="grid h-full place-items-center text-[11.5px] text-ink-3">{{ t('db.logEmpty') }}</div>
            </div>
            <div v-else class="h-full">
            <DbGrid
              v-if="sqlResult?.isResultSet"
              :columns="sqlResult.columns ?? []"
              :rows="sqlResult.rows ?? []"
              @cell-context="onCellContext"
            />
            <div v-else-if="sqlResult && !sqlResult.success" class="p-4 text-[12px] text-danger">
              {{ sqlResult.message }}
            </div>
            <div v-else-if="sqlResult" class="p-4 text-[12px] text-ink-2">{{ sqlResult.message }}</div>
            <div v-else class="flex h-full items-center justify-center text-[11.5px] text-ink-3">
              {{ t('db.runEmpty') }}
            </div>
            </div>
          </div>
        </div>

        <!-- 数据页 -->
        <DbDataTab
          v-else-if="activeTab.kind === 'data'"
          v-model:export-format="exportFormat"
          :state="dataOf(activeTab)"
          :rows="dataRowsFiltered"
          :has-pk="hasPk(activeTab)"
          :current-page="currentPage(activeTab)"
          :total-pages="totalPages(activeTab)"
          @refresh="loadData(activeTab, false)"
          @apply-filter="applyDataFilter(activeTab)"
          @first-page="firstPage(activeTab)"
          @prev-page="prevPage(activeTab)"
          @next-page="nextPage(activeTab)"
          @last-page="lastPage(activeTab)"
          @jump-page="jumpToPage(activeTab, $event)"
          @sort="sortBy(activeTab, $event)"
          @cell-context="onCellContext"
          @cell-edit="onCellEdit"
          @copy-rows="copyActiveRows"
          @export-data="exportData(activeTab)"
        />

        <!-- 设计页 -->
        <DbDesignTab
          v-else
          :table="activeTab.table"
          :state="designOf(activeTab)"
          @refresh="loadDesign(activeTab)"
          @copy-ddl="copyDdl(activeTab)"
        />
      </template>

      <div v-else class="flex flex-1 items-center justify-center text-[11.5px] text-ink-3">
        {{ t('db.designHint') }}
      </div>
    </div>

    <DbContextMenus
      :cell-menu="{ open: ctxMenu.open, x: ctxMenu.x, y: ctxMenu.y, tabKind: ctxMenu.tab?.kind ?? '' }"
      :tree-menu="{ open: treeCtx.open, x: treeCtx.x, y: treeCtx.y, kind: treeCtx.kind }"
      @copy-cell="copyCtxCell"
      @copy-row="copyCtxRow"
      @copy-column="copyCtxColumn"
      @view-full="viewCtxFull"
      @set-null="setCtxNull"
      @open-conn="menuOpenConn"
      @new-query="menuNewQuery"
      @edit-conn="menuEditConn"
      @test-conn="menuTestConn"
      @refresh-conn="menuRefreshConn"
      @close-conn="menuCloseConn"
      @delete-conn="menuDeleteConn"
      @set-current-db="menuSetCurrentDb"
      @refresh-db="menuRefreshDb"
      @open-table="menuOpenTable"
      @open-design="menuOpenDesign"
      @quick-query="menuQuickQuery"
      @count-rows="menuCountRows"
      @export-table="menuExportTable"
      @copy-table-name="menuCopyTableName"
      @refresh-table="menuRefreshTable"
      @truncate="menuDanger('truncate')"
      @drop="menuDanger('drop')"
    />

    <!-- 单元格查看器（DB2：对齐 Java showCellDetail 的只读弹窗） -->
    <DbCellViewer
      v-if="cellView"
      :title="cellView.title"
      :value="cellView.value"
      @close="cellView = null"
      @copy="copyCellView"
    />

    <DbConnDialog v-model:open="dlgOpen" :editing="dlgEditing" @saved="onSavedConn" />
  </div>
</template>
