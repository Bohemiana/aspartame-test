<script setup lang="ts">
import { LoaderCircle } from '@lucide/vue'
import { computed, onMounted } from 'vue'


import { useGlobalPaste } from '../composables/useGlobalPaste'
import { useHotkey } from '../composables/useHotkeys'
import { t } from '../lib/i18n'
import { startTransferPolling } from '../lib/transfers'
import {
  connectingCard,
  loadConnections,
  minimizeAllSessions,
  noteOpen,
  openSessionIds,
  paletteOpen,
  checkUpdates,
  selected,
  sidebarCollapsed,
  workspaceCollapsed,
  sidebarWidth,
  tab,
  workspaceMinimized,
} from '../store'

// 支持 ?tab=files|terminal|database|info|sysinfo|intranet|sec-*|revshell|webshell|agent|proxy（演示/截图用）。
// agent = 已连接 WebShell 内的代理；proxy = 独立的外部代理生成页。
// 旧链接的 ?tab=security 兼容映射到「杀软识别」。
const tabParam = new URLSearchParams(window.location.search).get('tab')
if (tabParam === 'security') {
  tab.value = 'sec-av'
} else if (
  tabParam === 'files' ||
  tabParam === 'terminal' ||
  tabParam === 'database' ||
  tabParam === 'sysinfo' ||
  tabParam === 'intranet' ||
  tabParam === 'domain' ||
  tabParam === 'attack' ||
  tabParam === 'sec-av' ||
  tabParam === 'sec-avkill' ||
  tabParam === 'sec-process' ||
  tabParam === 'sec-netstat' ||
  tabParam === 'sec-bypass' ||
  tabParam === 'privesc' ||
  tabParam === 'potato' ||
  tabParam === 'creds' ||
  tabParam === 'toolbox' ||
  tabParam === 'revshell' ||
  tabParam === 'webshell' ||
  tabParam === 'webupload' ||
  tabParam === 'agent' ||
  tabParam === 'proxy' ||
  tabParam === 'toolbox-out'
) {
  tab.value = tabParam
}
import CommandPalette from './CommandPalette.vue'
import CardDialog from './CardDialog.vue'
import ConfirmDialog from './ConfirmDialog.vue'
import LocalFilePicker from './LocalFilePicker.vue'
import SavedFilesPanel from './SavedFilesPanel.vue'
import AuthDialog from './AuthDialog.vue'
import ResizeHandle from './ResizeHandle.vue'
import SessionTabs from './SessionTabs.vue'
import SettingsDialog from './SettingsDialog.vue'
import LocalTerminalDialog from './LocalTerminalDialog.vue'
import MiniWindowsBar from './MiniWindowsBar.vue'
import MinimizedSessionsBar from './MinimizedSessionsBar.vue'
import NoteDrawer from './NoteDrawer.vue'
import AboutDialog from './AboutDialog.vue'
import SidebarConnections from './SidebarConnections.vue'
import StatusBar from './StatusBar.vue'
import SyncDialog from './SyncDialog.vue'
import Toaster from './Toaster.vue'
import TopBar from './TopBar.vue'
import TransferPanel from './TransferPanel.vue'
import WorkspaceTabs from './WorkspaceTabs.vue'
import DatabasePanel from './panels/DatabasePanel.vue'
import AVKillPanel from './panels/AVKillPanel.vue'
import AgentPanel from './panels/AgentPanel.vue'
import DomainPanel from './panels/DomainPanel.vue'
import FilesPanel from './panels/FilesPanel.vue'
import IntranetPanel from './panels/IntranetPanel.vue'
import PrivescPanel from './panels/PrivescPanel.vue'
import CollectPanel from './panels/CollectPanel.vue'
import CredsPanel from './panels/CredsPanel.vue'
import DomainAttackPanel from './panels/DomainAttackPanel.vue'
import PotatoPanel from './panels/PotatoPanel.vue'
import RevShellPanel from './panels/RevShellPanel.vue'
import SecurityPanel from './panels/SecurityPanel.vue'
import SysInfoPanel from './panels/SysInfoPanel.vue'
import TerminalPanel from './panels/TerminalPanel.vue'
import ToolsPanel from './panels/ToolsPanel.vue'
import WebshellPanel from './panels/WebshellPanel.vue'
import WebshellUploadPanel from './panels/WebshellUploadPanel.vue'

onMounted(() => {
  void loadConnections()
  // 传输进度是全局的：切标签、折叠会话都不该丢掉正在跑的上传视图。
  startTransferPolling()
  // 自动更新：启动后延迟检查一次（服务端 24h 缓存，不会频繁请求更新源）
  window.setTimeout(() => void checkUpdates(), 3000)
})

// SH5：全局 Ctrl+V 粘贴导入卡片（输入框/对话框内让位原生粘贴）
useGlobalPaste()

useHotkey('mod+k', () => {
  paletteOpen.value = !paletteOpen.value
})
// 快捷键顺序：系统信息 / 命令执行 / 文件 / 数据库 / 杀软识别 /
// 内网信息 / 反弹 / 生成器 / 代理生成 / 信息。
useHotkey('mod+1', () => (tab.value = 'sysinfo'))
useHotkey('mod+2', () => (tab.value = 'terminal'))
useHotkey('mod+3', () => (tab.value = 'files'))
useHotkey('mod+4', () => (tab.value = 'database'))
useHotkey('mod+5', () => (tab.value = 'sec-av'))
useHotkey('mod+6', () => (tab.value = 'intranet'))
// 折叠/展开左侧连接栏（列表首页整窗展示时无意义，忽略）
useHotkey('mod+b', () => {
  if (!homeView.value) sidebarCollapsed.value = !sidebarCollapsed.value
})
// 外部生成器 / 代理生成：进入时最小化所有已打开的 WebShell 工作区。
useHotkey('mod+8', () => openGlobalTool('webshell'))
useHotkey('mod+9', () => openGlobalTool('proxy'))

function openGlobalTool(next: 'webshell' | 'proxy' | 'toolbox-out'): void {
  minimizeAllSessions()
  tab.value = next
}

function onResize(delta: number): void {
  sidebarWidth.value = Math.min(420, Math.max(220, sidebarWidth.value + delta))
}

const panels = {
  files: FilesPanel,
  terminal: TerminalPanel,
  database: DatabasePanel,
  sysinfo: SysInfoPanel,
  intranet: IntranetPanel,
  domain: DomainPanel,
  'sec-av': SecurityPanel,
  'sec-avkill': AVKillPanel,
  'sec-process': SecurityPanel,
  'sec-netstat': SecurityPanel,
  'sec-bypass': SecurityPanel,
  privesc: PrivescPanel,
  collect: CollectPanel,
  creds: CredsPanel,
  attack: DomainAttackPanel,
  potato: PotatoPanel,
  toolbox: ToolsPanel,
  revshell: RevShellPanel,
  webshell: WebshellPanel,
  webupload: WebshellUploadPanel,
  agent: AgentPanel,
  proxy: AgentPanel,
  'toolbox-out': ToolsPanel,
} as const

const securitySections = {
  'sec-av': 'av',
  'sec-process': 'process',
  'sec-netstat': 'netstat',
  'sec-bypass': 'bypass',
} as const

const currentPanel = computed(() => panels[tab.value])
const panelProps = computed(() => {
  const section = securitySections[tab.value as keyof typeof securitySections]
  if (section) return { section }
  if (tab.value === 'agent') return { mode: 'inside' as const }
  if (tab.value === 'proxy' || tab.value === 'toolbox-out') return { mode: 'outside' as const }
  return {}
})

/** 生成器/代理生成/常用工具是外部全局工具，不依赖卡片连接。 */
const toolTab = computed(() => ['webshell', 'proxy', 'toolbox-out'].includes(tab.value))

/**
 * 卡片列表首页：没有已打开的 WebShell（或已全部最小化），也没有打开外部工具时，
 * 左侧卡片栏占满整个窗口，不显示右侧「未连接」占位页。
 */
const homeView = computed(
  () => (openSessionIds.value.length === 0 || workspaceMinimized.value) && !toolTab.value,
)

/** 分栏布局下侧栏是否折叠（列表首页始终占满整窗，不受折叠影响）。 */
// 工作区整体隐藏时左栏必须顶上来：两边同时隐藏会得到一整个空白窗口。
const sidebarHidden = computed(
  () => !homeView.value && !workspaceCollapsed.value && sidebarCollapsed.value,
)

/** 右侧工作区是否整体隐藏（只留左侧栏）。 */
const workspaceHidden = computed(() => !homeView.value && workspaceCollapsed.value)
</script>

<template>
  <div class="app-scroll h-full w-full overflow-auto">
    <div class="app-shell flex h-full flex-col overflow-hidden bg-app">
      <TopBar />

    <div class="relative flex min-h-0 flex-1">
      <!-- 没有打开的 WebShell 时，卡片列表占满整窗，不显示右侧占位页 -->
      <!-- v-show：侧栏收起时仍保持挂载，全局右键拦截（屏蔽浏览器默认菜单）才不会失效 -->
      <SidebarConnections
        v-show="!sidebarHidden"
        :collapsible="!homeView"
        :style="homeView || workspaceHidden ? undefined : { width: `${sidebarWidth}px` }"
        :class="homeView || workspaceHidden ? 'min-w-0 flex-1' : 'shrink-0'"
      />
      <ResizeHandle v-if="!homeView && !sidebarHidden && !workspaceHidden" @resize="onResize" />

      <main v-if="!homeView && !workspaceHidden" class="relative flex min-w-0 flex-1 flex-col bg-surface">
        <SessionTabs />
        <template v-if="selected || toolTab">
          <WorkspaceTabs v-if="selected && !toolTab" />
          <div class="relative min-h-0 flex-1 overflow-hidden">
            <Transition name="panel" mode="out-in">
              <KeepAlive>
                <component :is="currentPanel" :key="tab" v-bind="panelProps" class="h-full" />
              </KeepAlive>
            </Transition>
          </div>
        </template>
      </main>
    </div>

    <!-- 双击连接：超过 300ms 才显示；不拦截任何点击，连接期间可以继续操作 -->
    <Transition name="panel">
      <div
        v-if="connectingCard"
        class="pointer-events-none fixed bottom-9 left-1/2 z-[140] -translate-x-1/2"
      >
        <div class="flex items-center gap-2 rounded-full border border-line bg-elevated/95 px-3.5 py-1.5 shadow-pop backdrop-blur">
          <LoaderCircle class="size-3.5 anim-spin text-accent" />
          <span class="text-[12px] font-medium text-ink">
            {{ t('connect.loadingTitle', { name: connectingCard.name }) }}
          </span>
          <span class="text-[10.5px] text-ink-3">{{ t('connect.loadingHint') }}</span>
        </div>
      </div>
    </Transition>

    <MinimizedSessionsBar />
    <MiniWindowsBar />
    <StatusBar />

    <CommandPalette />
    <CardDialog />
    <ConfirmDialog />
    <LocalFilePicker />
    <SyncDialog />
    <SettingsDialog />
    <SavedFilesPanel />
    <LocalTerminalDialog />
    <AboutDialog />
    <NoteDrawer v-if="noteOpen" />
    <AuthDialog />
    <Toaster />
    <TransferPanel />
    </div>
  </div>
</template>
