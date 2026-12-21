import {
  fakeAV,
  fakeAgentGenerate,
  fakeAgentHandshake,
  fakeAgentLogs,
  fakeAgentTunnelStart,
  fakeAgentTunnels,
  fakeAgentUpload,
  fakeBypassExec,
  fakeBypassMethods,
  fakeBypassProbe,
  fakeDbConnections,
  fakeDbTables,
  fakeFiles,
  fakeMigrateImport,
  fakeMigrateSources,
  fakeNetstat,
  fakePorts,
  fakeProbe,
  fakeProcesses,
  fakeQuery,
  fakeRevshellMethods,
  fakeScan,
  fakeScript,
  fakeSegments,
  fakeSysInfo,
  fakeWebshellConnect,
  fakeWebshellGenerate,
  fakeWebshellOptions,
  fakeWebshellUpload,
} from './fake'
import type {
  AgentGenerateResult,
  AttackSurfaceDiscoveryResult,
  AttackSurfaceResult,
  AgentHandshakeResult,
  AgentLogsResult,
  AgentTunnelInfo,
  AgentTunnelStartResult,
  AgentUploadResult,
  AVDetectResult,
  AVKillProbeResult,
  AVKillStartResult,
  AVKillStatusResult,
  AVKillStopResult,
  CollectCredsResult,
  CollectKerberosResult,
  CollectScanResult,
  CollectScreenResult,
  CollectSitrepResult,
  CollectVulnResult,
  CredListResult,
  CollectClearResult,
  LateralExecResult,
  MimikatzUploadDeleteResult,
  MimikatzUploadResult,
  MimikatzUploadStatusResult,
  ReuseProbeResult,
  AuditStatus,
  AuthLoginResult,
  AuthPasswordResult,
  AuthStatus,
  BindShellPlan,
  BindShellResult,
  BypassAssetsResult,
  BypassBatchResult,
  BypassCompleteResult,
  BypassCreateResult,
  BypassExecResult,
  BypassPrepareResult,
  BypassMethodsResult,
  BypassProbeResult,
  DbConfig,
  DbConnection,
  DbDataResult,
  DbCellUpdateResult,
  DbDesignResult,
  DbQueryResult,
  DbTablesResult,
  DbTestResult,
  DiskResult,
  EgressResult,
  EncryptorList,
  FileBytesResult,
  FileContentResult,
  FileList,
  FileStatResult,
  Health,
  AppInfo,
  MigrateImportResult,
  MigrateSourcesResult,
  NetstatResult,
  NoteResult,
  OpenPortsResult,
  ProbeResult,
  ProcessListResult,
  DomainResult,
  DomainAttackResult,
  ZeroLogonVerifyResult,
  PrivescAssetUploadResult,
  PrivescJobResult,
  PrivescProbeResult,
  LocalListResult,
  LocalRootsResult,
  LocalSaveResult,
  PotatoConsoleResult,
  PotatoExecResult,
  PotatoJobResult,
  PotatoProbeResult,
  PotatoRestoreResult,
  PotatoUploadResult,
  PotatoAieResult,
  PotatoMimikatzResult,
  PotatoServiceScanResult,
  PotatoServiceRunResult,
  ProxyTemplate,
  RSAKeyBrief,
  RevShellExecuteResult,
  RevShellGenerateResult,
  RevShellHistory,
  RevShellMethods,
  RevShellRequest,
  RevShellTestAllResult,
  ScanResult,
  SearchResult,
  SegmentsResult,
  SettingsData,
  BatchDeleteResult,
  ShellCard,
  SimpleResult,
  SplashUploadResult,
  SysInfoResult,
  SyncActionResult,
  WebshellConnectResult,
  WebshellGenerateResult,
  WebshellOptionsResult,
  WebshellUploadResult,
  SyncKeyInfo,
  TestResult,
  ToolCatalogResult,
  ToolCleanupResult,
  ToolImportResult,
  ToolItem,
  TransfersResult,
  ToolUploadResult,
  ToolUploadsResult,
  TreeResult,
  UploadResult,
  VersionInfo,
  WorkspaceResult, UpdateCheckResult} from './types'

/**
 * 数据层：默认打 Go 服务（同源 /api，dev 下由 vite 代理到 127.0.0.1:7717）。
 * 服务不可达时自动回落到本地假数据，UI 仍可完整演示。
 */
const BASE = (import.meta.env.VITE_API_BASE as string | undefined) ?? ''

let offline = false
export const isOffline = () => offline

/** 登录态丢失通知（login 模式下 401）：App 监听后切回登录页。 */
export const authBus: { lost: (() => void) | null } = { lost: null }

async function req<T>(path: string, init?: RequestInit, timeoutMs = 35_000): Promise<T> {
  const ctrl = new AbortController()
  const timer = setTimeout(() => ctrl.abort(), timeoutMs)
  const external = init?.signal
  const onAbort = (): void => ctrl.abort()
  if (external) {
    if (external.aborted) ctrl.abort()
    else external.addEventListener('abort', onAbort, { once: true })
  }
  try {
    const res = await fetch(BASE + path, { ...init, signal: ctrl.signal })
    const text = await res.text()
    let data: unknown
    try {
      data = text ? JSON.parse(text) : undefined
    } catch {
      data = undefined
    }
    if (!res.ok) {
      // login 模式（§8.11）会话过期/被吊销 → 通知 App 切回登录页（auth 端点自身除外）
      if (res.status === 401 && path.startsWith('/api/') && !path.startsWith('/api/auth/')) {
        authBus.lost?.()
      }
      // 服务端 4xx 也带 {"error":{...}} 或 {"message":...}：透出人话，别让调用方只看到状态码
      const msg =
        (data as { message?: string } | undefined)?.message ??
        (data as { error?: { message?: string } } | undefined)?.error?.message ??
        `${res.status} ${res.statusText}`
      throw new Error(msg)
    }
    offline = false
    return data as T
  } catch (err) {
    if (err instanceof TypeError) offline = true // fetch 层失败（连不上）
    throw err
  } finally {
    clearTimeout(timer)
    external?.removeEventListener('abort', onAbort)
  }
}

async function fallback<T>(live: () => Promise<T>, fb: () => T): Promise<T> {
  try {
    return await live()
  } catch {
    return fb()
  }
}

/** X-Transfer-Id：UI 自带传输 id，请求一发出就能盯进度（不必等响应回来）。 */
export const TRANSFER_HEADER = 'X-Transfer-Id'

const jsonInit = (method: string, body: unknown, transferId?: string): RequestInit => ({
  method,
  headers: { 'Content-Type': 'application/json', ...(transferId ? { [TRANSFER_HEADER]: transferId } : {}) },
  body: JSON.stringify(body),
})

const formInit = (fd: FormData, transferId?: string): RequestInit => ({
  method: 'POST',
  headers: transferId ? { [TRANSFER_HEADER]: transferId } : undefined,
  body: fd,
})

/** 设置读取短缓存：启动阶段 i18n/zoom/主题各读一次，合并成同一个请求。 */
let settingsPromise: Promise<SettingsData> | null = null
let settingsAt = 0
function cachedSettings(): Promise<SettingsData> {
  const now = Date.now()
  if (!settingsPromise || now - settingsAt > 1500) {
    settingsAt = now
    settingsPromise = fallback(() => req<SettingsData>('/api/settings'), () => ({ language: 'zh' }))
  }
  return settingsPromise
}

export interface MemshellRecord {
  id: number
  card: string
  filterName: string
  urlPattern: string
  protocol: string
  className: string
  createdAt: string
}

export const api = {
  // 命令执行（一次性）：POST /api/command，text/plain。WS 断线时的兜底。
  execCommand: async (name: string, command: string, allowBypass = false): Promise<string> => {
    const ctrl = new AbortController()
    const timer = setTimeout(() => ctrl.abort(), 35_000)
    try {
      const res = await fetch(BASE + '/api/command', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, command, allowBypass }),
        signal: ctrl.signal,
      })
      const text = await res.text()
      if (res.status === 401) authBus.lost?.()
      if (!res.ok) throw new Error(text.trim() || `HTTP ${res.status}`)
      return text
    } finally {
      clearTimeout(timer)
    }
  },

  /** 当前与近期传输（进度、速率、剩余时间都在服务端算好）。 */
  transfers: () => req<TransfersResult>('/api/transfers', undefined, 5000),

  cancelTransfer: (id: string) => req<SimpleResult>('/api/transfers/cancel', jsonInit('POST', { id }), 8000),

  /** 清空已结束的传输记录（进行中的保留）。 */
  clearTransfers: () => req<SimpleResult>('/api/transfers/clear', jsonInit('POST', {}), 8000),

  health: () =>
    fallback(() => req<Health>('/api/health', undefined, 2500), (): Health => ({
      ok: false,
      service: 'offline',
      version: '',
      uptimeSec: 0,
      time: new Date().toISOString(),
    })),

  version: () =>
    fallback(() => req<VersionInfo>('/api/version'), () => ({
      service: 'offline',
      version: '',
      commit: '',
      date: '',
      go: '',
      os: '',
      arch: '',
    })),

  /** 真实卡片列表（Go 服务）。服务不可达时回落空数组，由调用方决定是否用演示数据。 */
  shells: () => fallback(() => req<ShellCard[]>('/api/shells'), () => []),

  /** 新建卡片（POST /api/shells）。 */
  createShell: (card: Partial<ShellCard>) => req<SimpleResult>('/api/shells', jsonInit('POST', card)),

  /** 更新卡片（POST /api/shells/update?name=原名）。 */
  updateShell: (card: Partial<ShellCard>, originalName: string) =>
    req<SimpleResult>(`/api/shells/update?name=${encodeURIComponent(originalName)}`, jsonInit('POST', card)),

  /** 删除卡片（真实写操作；离线时调用方不应调用）。 */
  deleteShell: (name: string) =>
    req<SimpleResult>(`/api/shells/${encodeURIComponent(name)}`, { method: 'DELETE' }),

  /** 测试连接（GET /api/test?name=）。探活会真实出网；连接建立默认只等 5s。 */
  testShell: (name: string, timeoutMs = 30_000) =>
    req<TestResult>(`/api/test?name=${encodeURIComponent(name)}`, undefined, timeoutMs),

  /** 测试连接（POST /api/test：表单内存 payload 直测，不落库；SH1 卡片编辑用）。 */
  testShellPayload: (card: Partial<ShellCard>) =>
    req<TestResult>('/api/test', jsonInit('POST', card), 30_000),

  /** 粘贴导入（三形态 JSON；请求体就是粘贴的文本）。 */
  importShells: (text: string) =>
    req<SyncActionResult>('/api/shells/import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: text,
    }, 15_000),

  /** 各语言加密器清单（含 ECDH/MAGIC 隧道协议伪条目）。 */
  encryptors: () =>
    fallback(() => req<EncryptorList>('/api/encryptors'), () => ({ success: false, languages: {} })),

  /** 代理模板列表（卡片编辑的模板下拉）。 */
  proxyTemplates: () =>
    fallback(
      () => req<{ success: boolean; templates: ProxyTemplate[] }>('/api/proxy-templates'),
      () => ({ success: true, templates: [] }),
    ),

  /** 新增代理模板（GL3；name 唯一，重名服务端拒绝）。 */
  createProxyTemplate: (t: Partial<ProxyTemplate>) =>
    req<SimpleResult>('/api/proxy-templates', jsonInit('POST', t)),

  /** 更新代理模板（GL3；按 id 定位，整行覆盖）。 */
  updateProxyTemplate: (t: ProxyTemplate) =>
    req<SimpleResult>('/api/proxy-templates', jsonInit('PUT', t)),

  /** 删除代理模板（GL3；DELETE /api/proxy-templates?id=N）。 */
  deleteProxyTemplate: (id: number) =>
    req<SimpleResult>(`/api/proxy-templates?id=${id}`, { method: 'DELETE' }),

  /** 应用设置（GET /api/settings；language 等，GL1 起使用）。 */
  settings: cachedSettings,

  /** 保存设置（POST /api/settings；部分更新，未提供的键保持原值）。 */
  saveSettings: (patch: Partial<SettingsData>) => {
    settingsPromise = null
    return req<SimpleResult>('/api/settings', jsonInit('POST', patch))
  },

  /**
   * 导入启动画面图片（POST /api/settings/splash-image，JSON: localPath）。
   * 自绘选择器只给本机路径，由服务端读盘复制，不再触发浏览器文件选择框。
   */
  uploadSplashImage: (localPath: string) =>
    req<SplashUploadResult>('/api/settings/splash-image', jsonInit('POST', { localPath }), 60_000),

  /** 全局 Markdown 笔记（GET/POST /api/note）。 */
  getNote: () => req<NoteResult>('/api/note', undefined, 30_000),
  saveNote: (markdown: string) =>
    req<NoteResult>('/api/note', jsonInit('POST', { markdown }), 30_000),

  /** Bind Shell 框架：dry-run 计划与只读会话列表（执行端未启用）。 */
  bindShellList: () => req<BindShellResult>('/api/bindshell', undefined, 30_000),
  bindShellPlan: (plan: BindShellPlan) =>
    req<BindShellResult>('/api/bindshell', jsonInit('POST', plan), 30_000),
  bindShellStart: (plan: BindShellPlan) =>
    req<BindShellResult>('/api/bindshell/start', jsonInit('POST', plan), 30_000),
  bindShellStop: (id: string) =>
    req<BindShellResult>('/api/bindshell/stop', jsonInit('POST', { id }), 30_000),

  /** RSA 密钥（列表 / 生成 / 删除）。 */
  rsaKeys: () =>
    fallback(
      () => req<{ success: boolean; keys: RSAKeyBrief[] }>('/api/rsa-keys'),
      () => ({ success: true, keys: [] }),
    ),
  createRSAKey: (name: string) =>
    req<{ success: boolean; message: string; key?: RSAKeyBrief & { publicKey: string; privateKey: string } }>(
      '/api/rsa-keys',
      jsonInit('POST', { name }),
    ),
  deleteRSAKey: (name: string) =>
    req<SimpleResult>(`/api/rsa-keys/${encodeURIComponent(name)}`, { method: 'DELETE' }),

  /** 同步密钥配置（默认掩码；plain=true 才取明文——需要用户显式点“查看”）。 */
  syncKey: (plain = false) => req<SyncKeyInfo>(`/api/sync-key${plain ? '?plain=1' : ''}`),
  saveSyncKey: (payload: { key?: string; keyId?: string; webUrl?: string }) =>
    req<{ success: boolean; enabled: boolean; message: string }>('/api/sync-key', jsonInit('POST', payload)),

  /** 出站同步动作（ping / push / pull），对端地址与密钥来自本地配置。 */
  syncRemote: (action: 'ping' | 'push' | 'pull') =>
    req<SyncActionResult>(`/api/sync/remote/${action}`, { method: 'POST' }, 30_000),

  /** 本机 / 运行信息（真实数据；服务不可达时由面板提示，不再用假数据兜底）。 */
  info: () => req<AppInfo>('/api/info'),

  /** Linux 服务版只读审计：当前登录 IP / 登录记录 / 平台同步记录。 */
  audit: () => req<AuditStatus>('/api/audit'),

  files: (path: string) =>
    fallback(() => req<FileList>(`/api/files?path=${encodeURIComponent(path)}`), () => fakeFiles(path)),

  // ---- 文件管理（Stage 4；均需卡片名 name；失败抛错由面板提示）----

  /** 目录列表。 */
  listFiles: (name: string, path: string) =>
    req<FileList>(
      `/api/files?name=${encodeURIComponent(name)}&path=${encodeURIComponent(path)}`,
      undefined,
      20_000,
    ),

  /** 目录树（只含目录；depth 1–3）。 */
  fileTree: (name: string, path: string, depth = 1) =>
    req<TreeResult>(
      `/api/tree?name=${encodeURIComponent(name)}&path=${encodeURIComponent(path)}&depth=${depth}`,
      undefined,
      20_000,
    ),

  /** 工作目录探测（失败时调用方回落 "/"）。 */
  workspace: (name: string) =>
    req<WorkspaceResult>(`/api/shell/workspace?name=${encodeURIComponent(name)}`, undefined, 12_000),

  /** 磁盘容量（df / wmic）。 */
  diskInfo: (name: string) =>
    req<DiskResult>(`/api/fs/disk?name=${encodeURIComponent(name)}`, undefined, 20_000),

  /** 新建目录（path 为完整目标路径）。 */
  mkdir: (name: string, path: string) =>
    req<SimpleResult>('/api/folder', jsonInit('POST', { name, path }), 15_000),

  /** 删除文件/目录。 */
  deleteFile: (name: string, path: string, isDirectory: boolean) =>
    req<SimpleResult>(
      `/api/file?name=${encodeURIComponent(name)}&path=${encodeURIComponent(path)}&isDirectory=${isDirectory}`,
      { method: 'DELETE' },
      15_000,
    ),

  /** 批量删除：一次请求、目标端一次发包循环删除（多选删除用）。 */
  fsBatchDelete: (name: string, items: { path: string; isDirectory: boolean }[]) =>
    req<BatchDeleteResult>('/api/fs/batch-delete', jsonInit('POST', { name, items }), 120_000),

  /** 重命名/移动（newPath 为完整目标路径）。 */
  renamePath: (name: string, oldPath: string, newPath: string) =>
    req<SimpleResult>('/api/file/rename', jsonInit('POST', { name, oldPath, newPath }), 15_000),

  /** 复制（FM1；dest 可选=完整目标路径——同目录粘贴自动 `<name>_copy.ext` 时用）。 */
  copyPath: (name: string, src: string, destDir: string, dest = '') =>
    req<SimpleResult>('/api/fs/copy', jsonInit('POST', { name, src, destDir, dest }), 60_000),

  /** 读文本（服务端自动探测编码）。 */
  fileContent: (name: string, path: string) =>
    req<FileContentResult>(
      `/api/file/content?name=${encodeURIComponent(name)}&path=${encodeURIComponent(path)}`,
      undefined,
      60_000,
    ),

  /** 保存文本（UTF-8 写回；对目标端就是一次上传，可带传输 id）。 */
  saveFile: (name: string, path: string, content: string, transferId?: string) =>
    req<SimpleResult>('/api/file/save', jsonInit('POST', { name, path, content }, transferId), 120_000),

  /** HEX 预读（base64；max ≤ 8MB）。 */
  fileBytes: (name: string, path: string, max = 1 << 20) =>
    req<FileBytesResult>(
      `/api/file-bytes?name=${encodeURIComponent(name)}&path=${encodeURIComponent(path)}&max=${max}`,
      undefined,
      60_000,
    ),

  /** 从目标下载并直接转存到本机导出目录（不经过浏览器下载面板）。 */
  saveRemoteDownload: (name: string, path: string, transferId?: string) =>
    req<LocalSaveResult>('/api/download/save', jsonInit('POST', { name, path }, transferId), 30 * 60_000),

  /** 生成内容直接落盘到本机导出目录（webshell 源码 / 导出表格 / 扫描输出等）。 */
  saveLocalText: (name: string, content: string) =>
    req<LocalSaveResult>('/api/local/file/save', jsonInit('POST', { name, content }), 120_000),

  /** 打开所在目录并选中文件（系统资源管理器/访达）。 */
  revealLocalFile: (path: string) =>
    req<SimpleResult>('/api/local/reveal', jsonInit('POST', { path }), 15_000),

  /** 本机文件选择器：常用入口（主目录 / 下载 / 桌面 / 盘符）。 */
  localRoots: () => req<LocalRootsResult>('/api/local/fs/roots', undefined, 15_000),

  /** 本机文件选择器：列出目录（缺省为主目录）。 */
  localList: (path?: string) =>
    req<LocalListResult>(
      `/api/local/fs/list${path ? `?path=${encodeURIComponent(path)}` : ''}`,
      undefined,
      15_000,
    ),

  /** 内容搜索（Linux grep / Windows findstr 翻译）。 */
  searchContent: (name: string, path: string, keyword: string) =>
    req<SearchResult>('/api/fs/search', jsonInit('POST', { name, path, keyword }), 60_000),

  /** 压缩为 ZIP（zipName 空则服务端默认）。 */
  compressPath: (name: string, path: string, zipName = '') =>
    req<SimpleResult & { extraInfo?: string }>(
      '/api/fs/compress',
      jsonInit('POST', { name, path, zipName }),
      130_000,
    ),

  /** 文件属性；hash=false 只取基础属性，大文件哈希由用户按需触发。 */
  fileStat: (name: string, path: string, hash = true) =>
    req<FileStatResult>(
      `/api/fs/stat?name=${encodeURIComponent(name)}&path=${encodeURIComponent(path)}&hash=${hash ? 1 : 0}`,
      undefined,
      hash ? 300_000 : 30_000,
    ),

  /** 修改权限（3 位八进制，如 644）。 */
  chmodPath: (name: string, path: string, mode: string) =>
    req<SimpleResult>('/api/fs/chmod', jsonInit('POST', { name, path, mode }), 15_000),

  /**
   * 上传（multipart；用 XHR 是为了能取消）。进度不再走本地 onprogress：
   * 那一程只是浏览器→本机，真正慢的本机→目标端只有服务端看得见。
   */
  uploadFile: (
    name: string,
    dir: string,
    file: File,
    transferId?: string,
    signal?: AbortSignal,
  ): Promise<UploadResult> =>
    new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest()
      xhr.open('POST', `${BASE}/api/upload`)
      xhr.timeout = 120_000
      if (transferId) xhr.setRequestHeader(TRANSFER_HEADER, transferId)
      xhr.onload = () => {
        try {
          const data = JSON.parse(xhr.responseText) as UploadResult
          if (!xhr.status || xhr.status >= 400) reject(new Error(data.message || `HTTP ${xhr.status}`))
          else resolve(data)
        } catch {
          reject(new Error(xhr.responseText || '上传失败'))
        }
      }
      xhr.onerror = () => reject(new Error('上传失败：网络错误'))
      xhr.ontimeout = () => reject(new Error('上传超时（120s）'))
      xhr.onabort = () => reject(new DOMException('上传已取消', 'AbortError'))
      if (signal) {
        if (signal.aborted) {
          reject(new DOMException('上传已取消', 'AbortError'))
          return
        }
        signal.addEventListener('abort', () => xhr.abort(), { once: true })
      }
      const fd = new FormData()
      fd.append('name', name)
      fd.append('path', dir)
      fd.append('file', file, file.name)
      xhr.send(fd)
    }),

  /** 上传本机路径（自绘文件选择器选中的文件由服务端读盘，不经过浏览器文件框）。 */
  uploadLocalFile: (
    name: string,
    dir: string,
    localPath: string,
    transferId?: string,
    signal?: AbortSignal,
  ): Promise<UploadResult> =>
    req<UploadResult>(
      '/api/upload',
      { ...jsonInit('POST', { name, path: dir, localPath }, transferId), signal },
      120_000,
    ),

  // ---- 数据库工作台（Stage 6）----

  dbConnections: (card: string) =>
    fallback(
      () => req<DbConnection[]>(`/api/db/connections?card=${encodeURIComponent(card)}`),
      () => fakeDbConnections(card),
    ),

  dbConnectionSave: (c: DbConnection) =>
    fallback(
      () =>
        c.id > 0
          ? req<SimpleResult>(`/api/db/connections/${c.id}`, {
              method: 'PUT',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(c),
            })
          : req<SimpleResult & { id: number }>('/api/db/connections', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(c),
            }),
      () => ({ success: true, id: 0, message: '离线演示（未落库）' }),
    ),

  dbConnectionDelete: (id: number, card: string) =>
    fallback(
      () => req<SimpleResult>(`/api/db/connections/${id}?card=${encodeURIComponent(card)}`, { method: 'DELETE' }),
      () => ({ success: true, message: '离线演示（未落库）' }),
    ),

  dbTest: (config: DbConfig) =>
    fallback(
      () =>
        req<DbTestResult>('/api/db/test', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ config }),
        }),
      () => ({ success: true, message: '连接成功：MySQL 8.0-demo（离线）', product: 'MySQL', version: '8.0-demo' }),
    ),

  dbDatabases: (config: DbConfig) =>
    fallback<{ success: boolean; databases: string[]; message?: string }>(
      () =>
        req<{ success: boolean; databases: string[]; message?: string }>('/api/db/databases', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ config }),
        }),
      () => ({ success: true, databases: ['demo'] }),
    ),

  dbTables: (config: DbConfig, database: string, schema = '') =>
    fallback<DbTablesResult>(
      () =>
        req<DbTablesResult>('/api/db/tables', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ config, database, schema }),
        }),
      () => {
        const detail = fakeDbTables()
        return { success: true, tables: detail.map((t) => t.name), detail }
      },
    ),

  dbTableDesign: (config: DbConfig, database: string, table: string, schema = '') =>
    fallback(
      () =>
        req<DbDesignResult>('/api/db/table-design', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ config, database, schema, table }),
        }),
      () => {
        const columns = [
          { name: 'id', type: 'INT', size: 10, nullable: false, key: 'PK', default: null },
          { name: 'name', type: 'VARCHAR', size: 128, nullable: false, key: '', default: null },
          { name: 'memo', type: 'TEXT', size: 0, nullable: true, key: '', default: null },
        ]
        const ddl = `CREATE TABLE \`${table}\` (\n  \`id\` INT NOT NULL,\n  \`name\` VARCHAR(128) NOT NULL,\n  \`memo\` TEXT\n  , PRIMARY KEY (\`id\`)\n);`
        return { success: true, columns, ddl }
      },
    ),

  dbTableData: (config: DbConfig, database: string, table: string, limit: number, offset: number, orderBy = '', orderDir = '', schema = '', filter = '') =>
    fallback(
      () =>
        req<DbDataResult>('/api/db/table-data', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ config, database, schema, table, limit, offset, orderBy, orderDir, filter }),
        }),
      () => {
        const q = fakeQuery(`select * from ${table}`)
        return {
          success: true,
          columns: q.columns ?? [],
          rows: q.rows ?? [],
          rowCount: q.rowCount ?? 0,
          primaryKeys: (q.columns ?? []).includes('id') ? ['id'] : [],
          sql: `SELECT * FROM \`${table}\` LIMIT ${limit} OFFSET ${offset}`,
          offset,
          limit,
        }
      },
    ),

  /** 按主键更新单元格（DB1；value=null → 写 SQL NULL）。 */
  dbTableUpdate: (
    config: DbConfig,
    database: string,
    table: string,
    schema: string,
    payload: { column: string; value: string | null; pkColumns: string[]; pkValues: (string | null)[] },
  ) =>
    req<DbCellUpdateResult>('/api/db/table-update', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ config, database, schema, table, ...payload }),
    }),

  dbTableCount: (config: DbConfig, database: string, table: string, schema = '', filter = '') =>
    fallback(
      () =>
        req<{ success: boolean; count: number }>('/api/db/table-count', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ config, database, schema, table, filter }),
        }),
      () => ({ success: true, count: fakeQuery(`select * from ${table}`).rowCount ?? 0 }),
    ),

  dbQuery: (config: DbConfig, sql: string, maxRows = 500) =>
    fallback(
      () =>
        req<DbQueryResult>('/api/db/query', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ config, sql, maxRows }),
        }),
      () => fakeQuery(sql),
    ),

  // ---- 系统信息 / 内网 / 安全（Stage 7）----

  sysinfo: (name: string) =>
    fallback(
      () => req<SysInfoResult>('/api/sysinfo', jsonInit('POST', { name }), 35_000),
      () => fakeSysInfo(),
    ),

  pingTest: (name: string, targets: string) =>
    fallback(
      () => req<ProbeResult>('/api/ping-test', jsonInit('POST', { name, targets }), 95_000),
      () => fakeProbe('ping', targets),
    ),

  dnsTest: (name: string, targets: string) =>
    fallback(
      () => req<ProbeResult>('/api/dns-test', jsonInit('POST', { name, targets }), 95_000),
      () => fakeProbe('dns', targets),
    ),

  /** 出网探测（一次请求打完连通性 + DNS；没有 ping/curl 命令也能工作）。 */
  egressTest: (name: string, pingTargets: string, dnsTargets: string) =>
    fallback(
      () =>
        req<EgressResult>(
          '/api/egress-test',
          jsonInit('POST', { name, pingTargets, dnsTargets }),
          70_000,
        ),
      () => ({
        success: true,
        ping: pingTargets.trim() ? fakeProbe('ping', pingTargets) : undefined,
        dns: dnsTargets.trim() ? fakeProbe('dns', dnsTargets) : undefined,
      }),
    ),

  intranetScan: (name: string, segment: string, signal?: AbortSignal) =>
    fallback(
      () => req<ScanResult>('/api/intranet/scan', { ...jsonInit('POST', { name, segment }), signal }, 10.5 * 60 * 1000),
      () => fakeScan(),
    ),

  intranetPorts: (name: string, ip: string) =>
    fallback(
      () => req<OpenPortsResult>('/api/intranet/ports', jsonInit('POST', { name, ip }), 125_000),
      () => fakePorts(ip),
    ),

  discoverSegments: (name: string) =>
    fallback(
      () => req<SegmentsResult>('/api/intranet/discover-segments', jsonInit('POST', { name }), 95_000),
      () => fakeSegments(),
    ),

  avDetect: (name: string) =>
    fallback(
      () => req<AVDetectResult>('/api/av-detect', jsonInit('POST', { name }), 65_000),
      () => fakeAV(),
    ),

  processList: (name: string) =>
    fallback(
      () => req<ProcessListResult>('/api/process-list', jsonInit('POST', { name }), 65_000),
      () => fakeProcesses(),
    ),

  netstat: (name: string) =>
    fallback(
      () => req<NetstatResult>('/api/netstat', jsonInit('POST', { name }), 65_000),
      () => fakeNetstat(),
    ),

  // ---- 关闭杀软（lsass 注入，AVKiller 思路）----

  avkillProbe: (name: string) =>
    req<AVKillProbeResult>('/api/avkill/probe', jsonInit('POST', { name }), 95_000),

  avkillStart: (body: {
    name: string
    dir?: string
    names?: string
    interval?: number
    mode?: string
    once?: boolean
    transferId?: string
  }, timeoutMs = 45_000) =>
    req<AVKillStartResult>('/api/avkill/start', jsonInit('POST', body, body.transferId), timeoutMs),

  avkillStatus: (body: { name: string; log: string }) =>
    req<AVKillStatusResult>('/api/avkill/status', jsonInit('POST', body), 65_000),

  avkillStop: (body: { name: string; log?: string; cleanup?: boolean; paths?: string[] }) =>
    req<AVKillStopResult>('/api/avkill/stop', jsonInit('POST', body), 95_000),

  // ---- 提权信息收集（PEASS-ng）----

  privescProbe: (name: string) =>
    req<PrivescProbeResult>('/api/privesc/probe', jsonInit('POST', { name }), 95_000),

  privescStart: (body: {
    name: string
    dir?: string
    lite?: boolean
    full?: boolean
    quick?: boolean
    refresh?: boolean
    transferId?: string
  }) => req<PrivescJobResult>('/api/privesc/start', jsonInit('POST', body, body.transferId), 95_000),

  privescStatus: (id: string, since?: number, epoch?: number) => {
    const q = new URLSearchParams({ id })
    if (typeof since === 'number' && since > 0) q.set('since', String(since))
    if (typeof epoch === 'number' && epoch > 0) q.set('epoch', String(epoch))
    return req<PrivescJobResult>(`/api/privesc/status?${q.toString()}`, undefined, 95_000)
  },

  privescCancel: (id: string) =>
    req<PrivescJobResult>('/api/privesc/cancel', jsonInit('POST', { id }), 95_000),

  privescCleanup: (id: string) =>
    req<SimpleResult>('/api/privesc/cleanup', jsonInit('POST', { id }), 95_000),

  privescUploadAsset: (localPath: string, transferId?: string) =>
    req<PrivescAssetUploadResult>(
      '/api/privesc/upload',
      jsonInit('POST', { localPath }, transferId),
      30 * 60 * 1000,
    ),

  // ---- Windows Potato 家族提权 ----

  potatoProbe: (name: string) =>
    req<PotatoProbeResult>('/api/potato/probe', jsonInit('POST', { name }), 125_000),

  potatoUpload: (tool: string, localPath: string, transferId?: string) =>
    req<PotatoUploadResult>(
      '/api/potato/upload',
      jsonInit('POST', { tool, localPath }, transferId),
      10 * 60 * 1000,
    ),

  potatoStart: (body: {
    name: string
    tool: string
    dir?: string
    listenPort?: number
    clsid?: string
    redirector?: string
    persistIIS?: boolean
    createShell?: boolean
    shellName?: string
    shellURL?: string
    shellDir?: string
    transferId?: string
  }) => req<PotatoJobResult>('/api/potato/start', jsonInit('POST', body, body.transferId), 95_000),

  potatoStatus: (id: string) =>
    req<PotatoJobResult>(`/api/potato/status?id=${encodeURIComponent(id)}`, undefined, 95_000),

  potatoExec: (body: {
    name: string
    tool: string
    dir?: string
    listenPort?: number
    clsid?: string
    redirector?: string
    command: string
    transferId?: string
  }) => req<PotatoExecResult>('/api/potato/exec', jsonInit('POST', body, body.transferId), 330_000),

  potatoConsole: (body: { name: string; session?: string; command?: string }) =>
    req<PotatoConsoleResult>('/api/potato/console', jsonInit('POST', body), 130_000),

  potatoRestore: (body: {
    name: string
    appPool: string
    identity: string
    userName?: string
  }) => req<PotatoRestoreResult>('/api/potato/restore', jsonInit('POST', body), 270_000),

  potatoCleanup: (id: string) =>
    req<SimpleResult>('/api/potato/cleanup', jsonInit('POST', { id }), 120_000),

  potatoAieRun: (body: {
    name: string
    dir?: string
    command?: string
    transferId?: string
  }) => req<PotatoAieResult>('/api/potato/aie/run', jsonInit('POST', body, body.transferId), 540_000),

  potatoServiceScan: (name: string) =>
    req<PotatoServiceScanResult>('/api/potato/svc/scan', jsonInit('POST', { name }), 420_000),

  potatoServiceRun: (body: {
    name: string
    service: string
    command?: string
    dir?: string
    transferId?: string
  }) => req<PotatoServiceRunResult>('/api/potato/svc/run', jsonInit('POST', body, body.transferId), 540_000),

  potatoMimikatz: (body: {
    name: string
    tool?: string
    dir?: string
    listenPort?: number
    clsid?: string
    redirector?: string
    useUploaded?: boolean
    transferId?: string
  }) => req<PotatoMimikatzResult>('/api/potato/mimikatz', jsonInit('POST', body, body.transferId), 660_000),

  // ---- Windows 域环境信息收集（9 层）----

  domainCollect: (name: string, sections: string[]) =>
    req<DomainResult>('/api/domain/collect', jsonInit('POST', { name, sections }), 7 * 60_000),

  domainAttacks: (name: string) =>
    req<DomainAttackResult>('/api/domain/attacks', jsonInit('POST', { name }), 3 * 60_000),

  domainAttackVerify: (name: string, technique: string) =>
    req<ZeroLogonVerifyResult>('/api/domain/attacks/verify', jsonInit('POST', { name, technique }), 3 * 60_000),

  // ---- 常用工具包 ----

  toolsCatalog: () => req<ToolCatalogResult>('/api/tools'),

  toolsSave: (body: { tools: ToolItem[]; groups: string[]; dirLinux: string; dirWindows: string }) =>
    req<ToolCatalogResult>('/api/tools', jsonInit('POST', body)),

  toolsImport: (localPath: string, transferId?: string) =>
    req<ToolImportResult>('/api/tools/import', jsonInit('POST', { localPath }, transferId), 30 * 60 * 1000),

  toolsUpload: (name: string, id: string, dir: string, transferId?: string) =>
    req<ToolUploadResult>('/api/tools/upload', jsonInit('POST', { name, id, dir }, transferId), 30 * 60 * 1000),

  /** 该目标上通过工具箱上传过的文件（恢复「已上传」状态 / 清理）。 */
  toolsUploads: (name: string) =>
    req<ToolUploadsResult>(`/api/tools/uploads?name=${encodeURIComponent(name)}`, undefined, 15_000),

  /** 一键清理该目标上通过工具箱上传的全部文件。 */
  toolsCleanup: (name: string) =>
    req<ToolCleanupResult>('/api/tools/cleanup', jsonInit('POST', { name }), 10 * 60 * 1000),

  // ---- 反弹 Shell（Stage 8）----

  revshellMethods: () =>
    fallback(
      () => req<RevShellMethods>('/api/reverse-shell/methods'),
      () => fakeRevshellMethods(),
    ),

  revshellGenerate: (body: RevShellRequest) =>
    req<RevShellGenerateResult>('/api/reverse-shell/generate', jsonInit('POST', body), 60_000),

  revshellExecute: (body: RevShellRequest) =>
    req<RevShellExecuteResult>('/api/reverse-shell/execute', jsonInit('POST', body), 120_000),

  /** 一键测试全部 CS Shellcode 加载方式（按顺序尝试，成功即停止）。 */
  revshellTestAll: (body: RevShellRequest) =>
    req<RevShellTestAllResult>('/api/reverse-shell/test-all', jsonInit('POST', body), 180_000),

  revshellHistory: () => req<RevShellHistory>('/api/reverse-shell/history'),

  // ---- PHP disable_functions 绕过（Stage 8）----

  bypassMethods: () =>
    fallback(
      () => req<BypassMethodsResult>('/api/php-bypass/methods'),
      () => fakeBypassMethods(),
    ),

  bypassProbe: (name: string) =>
    fallback(
      () => req<BypassProbeResult>('/api/php-bypass/probe', jsonInit('POST', { name })),
      () => fakeBypassProbe(name),
    ),

  bypassExec: (name: string, command: string, method: string, transferId?: string) =>
    fallback(
      () => req<BypassExecResult>('/api/php-bypass/exec', jsonInit('POST', { name, command, method }, transferId)),
      () => fakeBypassExec(method, command),
    ),

  bypassComplete: (name: string, command: string, method: string) =>
    req<BypassCompleteResult>('/api/php-bypass/complete', jsonInit('POST', { name, command, method }), 45_000),

  bypassCreateCard: (fd: FormData, transferId?: string) =>
    req<BypassCreateResult>('/api/php-bypass/create-card', formInit(fd, transferId), 180_000),

  bypassBatch: (body: { name: string; proxy?: string; trigger?: string; soURL?: string; transferId?: string }) =>
    req<BypassBatchResult>('/api/php-bypass/batch', jsonInit('POST', body, body.transferId), 180_000),

  bypassAssets: () => req<BypassAssetsResult>('/api/php-bypass/assets'),

  bypassPrepare: (body: { proxy?: string; soURL?: string; force?: boolean }) =>
    req<BypassPrepareResult>('/api/php-bypass/prepare', jsonInit('POST', body), 120_000),

  // ---- 桌面窗口（最小化/最大化/关闭，Web 模式不可用） ----
  desktopWindow: (action: 'minimise' | 'toggle-maximise' | 'close') =>
    req<SimpleResult>('/api/desktop/window', jsonInit('POST', { action }), 8_000),

  // ---- 自动更新 ----
  updateCheck: (force = false) =>
    req<UpdateCheckResult>(`/api/update/check${force ? '?force=1' : ''}`, undefined, 25_000),
  updateConfig: (url: string) => req<SimpleResult>('/api/update/config', jsonInit('POST', { url })),
  updateDownload: (transferId?: string) =>
    req<SimpleResult & { path?: string; version?: string }>(
      '/api/update/download',
      jsonInit('POST', {}, transferId),
      30 * 60 * 1000,
    ),
  updateApply: () => req<SimpleResult>('/api/update/apply', jsonInit('POST', {}), 15_000),

  // ---- Webshell 生成器（Stage 8）----

  webshellOptions: () =>
    fallback(
      () => req<WebshellOptionsResult>('/api/webshell/options'),
      () => fakeWebshellOptions(),
    ),

  webshellGenerate: (body: Record<string, unknown>) =>
    fallback(
      () => req<WebshellGenerateResult>('/api/webshell/generate', jsonInit('POST', body)),
      () => fakeWebshellGenerate(body),
    ),

  webshellUpload: (body: Record<string, unknown>, transferId?: string) =>
    fallback(
      () => req<WebshellUploadResult>('/api/webshell/upload', jsonInit('POST', body, transferId)),
      () => fakeWebshellUpload(body),
    ),

  webshellConnect: (body: Record<string, unknown>) =>
    fallback(
      () => req<WebshellConnectResult>('/api/webshell/connect', jsonInit('POST', body)),
      () => fakeWebshellConnect(body),
    ),

  // ---- 内存马（Filter 型，P1：JSP + ECDH/MAGIC + Tomcat javax）----

  memshellInject: (name: string, urlPattern = '') =>
    req<{
      success: boolean
      message?: string
      filterName?: string
      urlPattern?: string
      protocol?: string
      className?: string
      output?: string
    }>('/api/memshell/inject', jsonInit('POST', { name, urlPattern }), 120_000),

  memshellUninstall: (name: string, filterName: string) =>
    req<{ success: boolean; message?: string; output?: string }>(
      '/api/memshell/uninstall',
      jsonInit('POST', { name, filterName }),
      120_000,
    ),

  memshellRecords: (name: string) =>
    req<{ success: boolean; message?: string; records: MemshellRecord[] }>(
      `/api/memshell/records?name=${encodeURIComponent(name)}`,
      undefined,
      10_000,
    ),

  // ---- Agent 隧道（Stage 8）----

  agentGenerate: (name: string, lang?: string) =>
    fallback(
      () => req<AgentGenerateResult>('/api/agent/generate', jsonInit('POST', { name, lang })),
      () => fakeAgentGenerate(name),
    ),

  agentUpload: (
    name: string,
    dir: string,
    extra?: { code?: string; aesKeyBase64?: string; ivBase64?: string; hmacKeyBase64?: string; filename?: string },
    transferId?: string,
  ) =>
    fallback(
      () => req<AgentUploadResult>('/api/agent/upload', jsonInit('POST', { name, dir, ...extra }, transferId)),
      () => fakeAgentUpload(name, dir),
    ),

  agentHandshake: (body: Record<string, unknown>) =>
    fallback(
      () => req<AgentHandshakeResult>('/api/agent/handshake', jsonInit('POST', body)),
      () => fakeAgentHandshake(),
    ),

  agentTunnelStart: (body: Record<string, unknown>) =>
    fallback(
      () => req<AgentTunnelStartResult>('/api/agent/tunnel/start', jsonInit('POST', body)),
      () => fakeAgentTunnelStart(),
    ),

  agentTunnelStop: (url: string) =>
    fallback(
      () => req<{ success: boolean; message?: string }>('/api/agent/tunnel/stop', jsonInit('POST', { url })),
      () => ({ success: true, message: '已停止（离线演示）' }),
    ),

  agentTunnels: () =>
    fallback(
      () => req<AgentTunnelInfo[]>('/api/agent/tunnels'),
      () => fakeAgentTunnels(),
    ),

  agentLogs: (url: string) =>
    fallback(
      () => req<AgentLogsResult>(`/api/agent/logs?url=${encodeURIComponent(url)}`),
      () => fakeAgentLogs(),
    ),

  // ---- 迁移向导（Stage 9）----

  migrateSources: () =>
    fallback(
      () => req<MigrateSourcesResult>('/api/migrate/sources'),
      () => fakeMigrateSources(),
    ),

  migrateImport: (path: string) =>
    fallback(
      () => req<MigrateImportResult>('/api/migrate/import', jsonInit('POST', { path })),
      () => fakeMigrateImport(path),
    ),

  // ---- 服务版强制登录（§8.11）----

  authStatus: () =>
    fallback(
      () => req<AuthStatus>('/api/auth/status', undefined, 2500),
      () => ({ required: false, authed: true, ttlHours: 12, passwordSet: false }),
    ),

  authLogin: (password: string) =>
    req<AuthLoginResult>('/api/auth/login', jsonInit('POST', { password }), 8000),

  authLogout: () => req<SimpleResult>('/api/auth/logout', jsonInit('POST', {}), 8000),

  authChangePassword: (oldPassword: string, newPassword: string, ttlHours?: number) =>
    req<AuthPasswordResult>(
      '/api/auth/password',
      jsonInit('POST', { oldPassword, newPassword, ttlHours }),
      8000,
    ),

  // ---- 凭据收集 / 敏感文件 / 态势 / 漏洞 / 域 / 截屏 ----
  collectCreds: (name: string) => req<CredListResult>(`/api/collect/creds?name=${encodeURIComponent(name)}`, undefined, 15_000),

  collectRun: (name: string) =>
    req<CollectCredsResult>('/api/collect/creds', jsonInit('POST', { name }), 3 * 60 * 1000),

  collectClear: (name: string) =>
    req<CollectClearResult>('/api/collect/creds/clear', jsonInit('POST', { name }), 15_000),

  mimikatzUploadStatus: (name: string) =>
    req<MimikatzUploadStatusResult>(
      `/api/collect/mimikatz/upload?name=${encodeURIComponent(name)}`,
      undefined,
      20_000,
    ),

  mimikatzUpload: (name: string, dir: string, transferId?: string) =>
    req<MimikatzUploadResult>(
      '/api/collect/mimikatz/upload',
      jsonInit('POST', { name, dir }, transferId),
      5 * 60 * 1000,
    ),

  mimikatzUploadDelete: (name: string) =>
    req<MimikatzUploadDeleteResult>(
      '/api/collect/mimikatz/upload',
      jsonInit('DELETE', { name }),
      60_000,
    ),

  collectScan: (name: string, roots: string[]) =>
    req<CollectScanResult>('/api/collect/scan', jsonInit('POST', { name, roots }), 8 * 60 * 1000),

  collectSitrep: (name: string) =>
    req<CollectSitrepResult>('/api/collect/sitrep', jsonInit('POST', { name }), 4 * 60 * 1000),

  collectVuln: (name: string) =>
    req<CollectVulnResult>('/api/collect/vuln', jsonInit('POST', { name }), 3 * 60 * 1000),

  collectAttackSurface: (name: string, exchangeUrl: string, adcsUrl: string) =>
    req<AttackSurfaceResult>(
      '/api/collect/attack-surface',
      jsonInit('POST', { name, exchangeUrl, adcsUrl }),
      30_000,
    ),

  collectAttackSurfaceDiscover: (name: string) =>
    req<AttackSurfaceDiscoveryResult>(
      '/api/collect/attack-surface/discover',
      jsonInit('POST', { name }),
      40_000,
    ),

  collectKerberos: (name: string) =>
    req<CollectKerberosResult>('/api/collect/kerberos', jsonInit('POST', { name }), 3 * 60 * 1000),

  collectScreen: (name: string, kind: 'screenshot' | 'clipboard') =>
    req<CollectScreenResult>('/api/collect/screen', jsonInit('POST', { name, kind }), 2 * 60 * 1000),

  collectReuse: (name: string, hosts: string[], method: string, user: string, secret: string) =>
    req<ReuseProbeResult>('/api/collect/reuse', jsonInit('POST', { name, hosts, method, user, secret }), 5 * 60 * 1000),

  collectLateral: (name: string, host: string, method: string, user: string, secret: string, command: string) =>
    req<LateralExecResult>('/api/collect/lateral', jsonInit('POST', { name, host, method, user, secret, command }), 3 * 60 * 1000),
}

/**
 * 离线时本地执行命令（模拟输出）；onDone 在最后一行输出后触发。
 * 在线执行走 WebSocket（TerminalPanel 内直连，见 Stage 5）。
 */
export function termExecLocal(cmd: string, onLine: (line: string) => void, onDone?: () => void): void {
  const lines = fakeScript(cmd)
  lines.forEach((line, i) => {
    window.setTimeout(() => onLine(line), i * 70)
  })
  if (onDone) window.setTimeout(onDone, lines.length * 70 + 40)
}
