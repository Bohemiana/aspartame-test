<script setup lang="ts">
import { ChevronDown, ChevronRight, LoaderCircle, RefreshCw } from '@lucide/vue'
import { computed, inject, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import type { Ref } from 'vue'

import { api } from '../../lib/api'
import { t } from '../../lib/i18n'
import type { TreeDirNode } from '../../lib/types'

/**
 * 目录树节点（懒加载）：展开时才拉一层子目录（GET /api/tree?depth=1）。
 * 卡片名 / 导航 / 当前路径经 inject 从 FilesPanel 传入，避免逐层 emit。
 *
 * FM9：节点右键菜单（刷新 / 展开全部 / 折叠全部）。
 * FM10：当前路径变化时自动展开到目标并高亮。
 * FM11：加载失败显示错误节点 + 重试。
 */
const props = defineProps<{ node: TreeDirNode; depth: number }>()

const getCard = inject<() => string>('fileTreeCard')!
const navigate = inject<(p: string) => void>('fileTreeNav')!
const getActive = inject<() => string>('fileTreeActive')!
const refreshTree = inject<(p: string) => void>('fileTreeRefresh')!
const expandAll = inject<Ref<number>>('fileTreeExpandAll')!
const collapseAll = inject<Ref<number>>('fileTreeCollapseAll')!

// Windows 的虚拟根：名字为空，不显示 "/" 行，直接把盘符作为顶层节点。
const virtualRoot = computed(() => props.node.name === '')
// 根节点（depth=0）自动展开：Linux 从 "/" 开始，不展开的话
// 用户看到的是空白树，还得再点一次。盘符节点（depth=0 但路径是
// "C:/"）不自动展开：所有盘符一起预加载子目录是无谓的往返，
// 需要时由 FM10 展开逻辑（当前路径在其下）或手动点箭头展开。
const open = ref(
  virtualRoot.value || (props.depth === 0 && !/^[a-zA-Z]:[\\/]?$/.test(props.node.path)),
)
const busy = ref(false)
const failed = ref(false)
const children = ref<TreeDirNode[] | null>(props.node.children?.length ? props.node.children : null)
const hasChildren = ref(props.node.hasChildren)
const nodeRow = ref<HTMLElement | null>(null)

let loadPromise: Promise<void> | null = null
async function loadChildren(): Promise<void> {
  // 同一节点并发展开（挂载初始加载 + FM10 自动展开可能同时触发）只拉一次。
  if (loadPromise) return loadPromise
  loadPromise = (async () => {
    busy.value = true
    failed.value = false
    try {
      const res = await api.fileTree(getCard(), props.node.path, 1)
      if (res.success === false) throw new Error(res.message || t('files.treeLoadFailed'))
      // 兼容旧版 core：老版本 /api/tree 会把 `.` / `..` 一起返回，
      // 左侧树一旦出现自引用节点会重复递归，这里再兜底过滤一次。
      children.value = (res.tree ?? []).filter((c) => c.name !== '.' && c.name !== '..')
      hasChildren.value = children.value.length > 0
    } catch {
      failed.value = true
      children.value = []
    } finally {
      busy.value = false
    }
  })()
  try {
    await loadPromise
  } finally {
    loadPromise = null
  }
}

/** 展开本节点并按需加载一层子目录（祖先链与当前目录节点共用）。 */
async function expandAndLoad(): Promise<void> {
  open.value = true
  if (children.value === null && hasChildren.value) await loadChildren()
}

async function toggle(): Promise<void> {
  open.value = !open.value
  if (!open.value || children.value !== null || !hasChildren.value) return
  await loadChildren()
}

// FM9：右键菜单
const ctxOpen = ref(false)
const ctxX = ref(0)
const ctxY = ref(0)

function openCtx(ev: MouseEvent): void {
  ev.preventDefault()
  ev.stopPropagation()
  ctxX.value = Math.min(ev.clientX, window.innerWidth - 160)
  ctxY.value = Math.min(ev.clientY, window.innerHeight - 120)
  ctxOpen.value = true
}

function closeCtx(): void {
  ctxOpen.value = false
}

function doRefresh(): void {
  closeCtx()
  children.value = null
  loadPromise = null // 右键刷新必须真正重拉，不吃并发展开的去重结果
  refreshTree(props.node.path)
  if (!open.value) {
    open.value = true
    void loadChildren()
  }
}

function doExpandAll(): void {
  closeCtx()
  open.value = true
  if (children.value === null && hasChildren.value) void loadChildren()
  expandAll.value += 1
}

function doCollapseAll(): void {
  closeCtx()
  collapseAll.value += 1
}

// Windows 路径大小写不敏感：盘符与目录名可能一处大写一处小写，
// 自动展开/高亮不能按 Linux 的严格比较。Linux 路径仍保持大小写敏感。
function normalizeForTree(p: string): string {
  const s = p.replace(/\\/g, '/')
  return /^[a-zA-Z]:/.test(s) ? s.toLowerCase() : s
}

function isActiveNode(): boolean {
  return normalizeForTree(getActive()) === normalizeForTree(props.node.path)
}

function isUnderActive(active: string): boolean {
  const a = normalizeForTree(active)
  const b = normalizeForTree(props.node.path)
  return a.startsWith(b.endsWith('/') ? b : `${b}/`)
}

onMounted(() => {
  if (typeof window !== 'undefined') window.addEventListener('click', closeCtx)
  // 根节点默认是展开状态，但 Linux 的 "/" 不是虚拟根：必须在这里主动拉第一层，
  // 否则目录树看起来是空白的（要先把根节点折叠再展开才会触发加载）。
  if (open.value && children.value === null && hasChildren.value) void loadChildren()
  // 默认展开到当前目录这一层：当前目录节点自身也要展开并拉子目录，
  // 否则树只展开祖先链、当前目录仍是收起状态（子目录看不到）。
  if (isActiveNode()) {
    void expandAndLoad().then(() => revealActive())
  } else {
    void revealActive()
  }
})
onBeforeUnmount(() => {
  if (typeof window !== 'undefined') window.removeEventListener('click', closeCtx)
})
watch(virtualRoot, (v) => {
  if (!v) return
  open.value = true
  if (children.value === null && hasChildren.value) void loadChildren()
})
// FM9：展开全部 / 折叠全部（父面板用计数器广播，节点各自响应）
watch(expandAll, () => {
  open.value = true
  if (children.value === null && hasChildren.value) void loadChildren()
})
watch(collapseAll, () => {
  // 虚拟根不能折叠：它没有可点击的行，折叠后盘符会整体消失。
  if (!virtualRoot.value) open.value = false
})
/** 当前目录自动展开后，把对应行滚到目录树可视区（大目录不再停在最上方）。 */
async function revealActive(): Promise<void> {
  if (!isActiveNode()) return
  await nextTick()
  if (!isActiveNode() || !nodeRow.value) return
  nodeRow.value.scrollIntoView({ block: 'center', inline: 'nearest' })
}

// FM10：导航到目标路径时自动展开祖先链并高亮；当前目录节点本身也展开一层
// 子目录（默认就展开到当前层）；节点展开/加载后把当前行滚到可视区。
watch(
  () => getActive(),
  async (active) => {
    if (!active) return
    if (isActiveNode()) {
      await expandAndLoad()
      await revealActive()
      return
    }
    if (!isUnderActive(active)) return
    await expandAndLoad()
    await revealActive()
  },
  { immediate: true },
)
</script>

<template>
  <div>
    <div
      v-if="!virtualRoot"
      ref="nodeRow"
      class="group flex h-6.5 cursor-default items-center rounded-md text-[12px] transition-colors hover:bg-hover"
      :class="isActiveNode() ? 'bg-active text-ink' : 'text-ink-2'"
      :style="{ paddingLeft: `${depth * 12 + 2}px` }"
      data-ctx-menu
      @contextmenu="openCtx"
    >
      <button
        class="grid size-5 shrink-0 place-items-center rounded text-ink-3 hover:text-ink"
        :class="!hasChildren && 'invisible'"
        @click.stop="toggle"
      >
        <LoaderCircle v-if="busy" class="size-3 anim-spin" />
        <ChevronDown v-else-if="open" class="size-3" />
        <ChevronRight v-else class="size-3" />
      </button>
      <button class="flex min-w-0 flex-1 items-center gap-1.5 py-0.5 text-left" @click="navigate(node.path)">
        <img src="/icons/folder.png" class="size-3.5 shrink-0" alt="" draggable="false" />
        <span class="truncate">{{ node.name }}</span>
      </button>
    </div>

    <!-- FM11：加载失败显示错误节点 + 重试 -->
    <div
      v-if="failed"
      class="flex items-center gap-1.5 py-0.5 pl-6 text-[11px] text-danger"
      :style="{ paddingLeft: `${(virtualRoot ? depth : depth + 1) * 12 + 2}px` }"
    >
      <span>{{ t('files.treeLoadFailed') }}</span>
      <button class="flex items-center gap-0.5 text-ink-3 hover:text-ink" @click.stop="loadChildren">
        <RefreshCw class="size-3" />{{ t('files.retry') }}
      </button>
    </div>

    <template v-if="open && children">
      <FileTreeNode
        v-for="c in children"
        :key="c.path"
        :node="c"
        :depth="virtualRoot ? depth : depth + 1"
      />
    </template>

    <!-- FM9：目录树右键菜单 -->
    <div
      v-if="ctxOpen"
      class="fixed z-50 min-w-36 rounded-lg border border-line bg-surface py-1 shadow-pop"
      :style="{ left: `${ctxX}px`, top: `${ctxY}px` }"
      data-ctx-menu
      @contextmenu.prevent
      @click.stop
    >
      <button class="menu-item" @click="doRefresh">
        <RefreshCw class="size-3.5" /> {{ t('files.tree.refresh') }}
      </button>
      <button class="menu-item" @click="doExpandAll">{{ t('files.tree.expandAll') }}</button>
      <button class="menu-item" @click="doCollapseAll">{{ t('files.tree.collapseAll') }}</button>
    </div>
  </div>
</template>
