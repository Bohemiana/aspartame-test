<script setup lang="ts">
import { FileCode2, Info, Languages, LockKeyhole, Maximize2, Minus, NotebookPen, Package, PanelLeftClose, PanelLeftOpen, PanelRightClose, PanelRightOpen, RefreshCw, Search, Settings2, Square, SquareTerminal, Waypoints, X } from '@lucide/vue'
import { computed, onMounted, ref } from 'vue'

import {
  aboutOpen,
  authOpen,
  authRequired,
  localTerminalEnabled,
  localTerminalOpen,
  minimizeAllSessions,
  noteOpen,
  toggleNote,
  openSessionIds,
  paletteOpen,
  restoreFirstSession,
  serverVersion,
  settingsOpen,
  sidebarCollapsed,
  syncOpen,
  tab,
  workspaceCollapsed,
  updateInfo,
  workspaceMinimized,
} from '../store'
import { api } from '../lib/api'
import { t, toggleLocale } from '../lib/i18n'
import AuditBadge from './AuditBadge.vue'
import Kbd from './ui/Kbd.vue'
import Tip from './ui/Tip.vue'
import IconBtn from './ui/IconBtn.vue'
import ThemeToggle from './ThemeToggle.vue'

const isMac = navigator.platform.toLowerCase().includes('mac')

// 桌面壳能力位：可自定义窗口按钮 / 本机终端入口
const desktopWindow = ref(false)
onMounted(async () => {
  try {
    const info = await api.info()
    localTerminalEnabled.value = info.os === 'linux' && !!info.localTerminal
    desktopWindow.value = !!info.desktopWindow
  } catch {
    /* 离线/无权限：不显示入口 */
  }
})

/** 右侧工作区是否可整体隐藏（有会话或外部工具页时才有意义）。 */
const canToggleWorkspace = computed(
  () =>
    openSessionIds.value.length > 0 ||
    tab.value === 'webshell' ||
    tab.value === 'proxy' ||
    tab.value === 'toolbox-out',
)

function toggleSidebar(): void {
  sidebarCollapsed.value = !sidebarCollapsed.value
}

function toggleWorkspace(): void {
  const next = !workspaceCollapsed.value
  workspaceCollapsed.value = next
  // 收起工作区后只留连接列表：左侧栏若也是收起状态，两边都会消失（整窗空白）。
  if (next && sidebarCollapsed.value) sidebarCollapsed.value = false
}

function windowAction(action: 'minimise' | 'toggle-maximise' | 'close'): void {
  void api.desktopWindow(action).catch(() => {})
}

/** 右上角生成器 / 代理生成 = 外部功能：先最小化全部 WebShell 工作区。 */
function openGlobalTool(next: 'webshell' | 'proxy' | 'toolbox-out'): void {
  minimizeAllSessions()
  tab.value = next
}
</script>

<template>
  <header
    class="flex h-11 shrink-0 items-stretch border-b border-line bg-app"
    style="--wails-draggable: drag; app-region: drag; -webkit-app-region: drag"
  >
    <!-- 标题栏主体：按钮区 no-drag，其余空白可拖动窗口 -->
    <div
      class="flex min-w-0 flex-1 items-center gap-3 pl-3"
      :class="desktopWindow ? 'pr-0' : 'pr-3'"
    >
    <!-- 左侧栏显示/隐藏（标题栏风格） -->
    <div class="flex items-center" style="--wails-draggable: no-drag; app-region: no-drag; -webkit-app-region: no-drag">
      <Tip :label="sidebarCollapsed ? t('sidebar.expand') : t('sidebar.collapse')">
        <IconBtn @click="toggleSidebar">
          <PanelLeftOpen v-if="sidebarCollapsed" class="size-4" />
          <PanelLeftClose v-else class="size-4" />
        </IconBtn>
      </Tip>
    </div>

    <!-- 品牌 -->
    <div class="flex items-center gap-2 pr-1">
      <div
        class="grid size-[22px] place-items-center rounded-[7px] bg-accent text-[12px] font-bold text-accent-ink shadow-[0_1px_2px_rgb(0_0_0/0.2)]"
      >
        A
      </div>
      <span class="text-[13px] font-semibold tracking-[-0.01em]">Aspartame</span>
      <span
        class="rounded border border-line bg-hover px-1 py-px text-[9.5px] leading-[14px] font-medium text-ink-3"
        >{{ serverVersion ? `v${serverVersion}` : 'DEV' }}</span
      >
    </div>

    <!-- 全局搜索 -->
    <div class="flex flex-1 justify-center">
      <button
        class="group flex h-7.5 w-full max-w-[420px] items-center gap-2 rounded-lg border border-line bg-surface px-2.5 text-ink-3 transition-colors hover:border-line-strong hover:bg-elevated"
        style="--wails-draggable: no-drag; app-region: no-drag; -webkit-app-region: no-drag"
        @click="paletteOpen = true"
      >
        <Search class="size-3.5 shrink-0" />
        <span class="flex-1 text-left text-[12.5px]">{{ t('topbar.searchPlaceholder') }}</span>
        <Kbd :text="isMac ? '⌘ K' : 'Ctrl K'" />
      </button>
    </div>

    <!-- 右侧操作 -->
    <div class="flex items-center gap-0.5" style="--wails-draggable: no-drag; app-region: no-drag; -webkit-app-region: no-drag">
      <Tip v-if="canToggleWorkspace" :label="workspaceCollapsed ? t('workspace.show') : t('workspace.hide')">
        <IconBtn @click="toggleWorkspace">
          <PanelRightOpen v-if="workspaceCollapsed" class="size-4" />
          <PanelRightClose v-else class="size-4" />
        </IconBtn>
      </Tip>
      <span v-if="canToggleWorkspace" class="mx-1 h-4 w-px bg-line" />
      <!-- Linux 服务版：只读登录 / 平台同步审计（Windows/桌面版不显示） -->
      <AuditBadge />
      <!-- 外部全局工具（不依赖连接）：点击时最小化所有已打开 WebShell -->
      <span class="mx-1 h-4 w-px bg-line" />
      <Tip v-if="openSessionIds.length > 0 && workspaceMinimized" :label="t('session.restore', { n: openSessionIds.length })">
        <IconBtn @click="restoreFirstSession">
          <Maximize2 class="size-4" />
        </IconBtn>
      </Tip>
      <Tip :label="t('tools.webshell')">
        <IconBtn :active="tab === 'webshell'" @click="openGlobalTool('webshell')">
          <FileCode2 class="size-4" />
        </IconBtn>
      </Tip>
      <Tip :label="t('tools.proxy')">
        <IconBtn :active="tab === 'proxy'" @click="openGlobalTool('proxy')">
          <Waypoints class="size-4" />
        </IconBtn>
      </Tip>
      <Tip :label="t('tools.toolbox')">
        <IconBtn :active="tab === 'toolbox-out'" @click="openGlobalTool('toolbox-out')">
          <Package class="size-4" />
        </IconBtn>
      </Tip>
      <Tip v-if="localTerminalEnabled" :label="t('topbar.localTerminal')">
        <IconBtn @click="localTerminalOpen = true">
          <SquareTerminal class="size-4" />
        </IconBtn>
      </Tip>
      <span class="mx-1 h-4 w-px bg-line" />
      <Tip :label="t('topbar.note')">
        <IconBtn :active="noteOpen" @click="toggleNote()">
          <NotebookPen class="size-4" />
        </IconBtn>
      </Tip>
      <ThemeToggle />
      <Tip :label="t('topbar.langTip')">
        <IconBtn @click="toggleLocale">
          <Languages class="size-4" />
        </IconBtn>
      </Tip>
      <Tip :label="t('topbar.sync')">
        <IconBtn @click="syncOpen = true">
          <RefreshCw class="size-4" />
        </IconBtn>
      </Tip>
      <Tip v-if="authRequired" :label="t('topbar.auth')">
        <IconBtn @click="authOpen = true">
          <LockKeyhole class="size-4" />
        </IconBtn>
      </Tip>
      <Tip :label="t('topbar.about')">
        <IconBtn @click="aboutOpen = true">
          <Info class="size-4" />
        </IconBtn>
      </Tip>
      <Tip :label="t('topbar.settings')">
        <span class="relative inline-flex">
          <IconBtn @click="settingsOpen = true">
            <Settings2 class="size-4" />
          </IconBtn>
          <span
            v-if="updateInfo?.available"
            class="pointer-events-none absolute top-1 right-1 size-1.5 rounded-full bg-danger ring-2 ring-app"
          />
        </span>
      </Tip>
    </div>
    </div>

    <!-- 桌面壳自定义窗口按钮（贴着窗口右缘，无缝隙；Web/服务模式不显示） -->
    <div
      v-if="desktopWindow"
      class="flex shrink-0 items-stretch"
      style="--wails-draggable: no-drag; app-region: no-drag; -webkit-app-region: no-drag"
    >
      <button
        type="button"
        class="grid w-11 place-items-center text-ink-2 transition-colors hover:bg-hover hover:text-ink"
        :title="t('window.minimise')"
        @click="windowAction('minimise')"
      >
        <Minus class="size-4" />
      </button>
      <button
        type="button"
        class="grid w-11 place-items-center text-ink-2 transition-colors hover:bg-hover hover:text-ink"
        :title="t('window.maximise')"
        @click="windowAction('toggle-maximise')"
      >
        <Square class="size-3.5" />
      </button>
      <button
        type="button"
        class="grid w-11 place-items-center text-ink-2 transition-colors hover:bg-danger hover:text-white"
        :title="t('window.close')"
        @click="windowAction('close')"
      >
        <X class="size-4" />
      </button>
    </div>
  </header>
</template>
