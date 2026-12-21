<script setup lang="ts">
import { ClipboardPaste, Copy, Plus, RefreshCw, Terminal as TerminalIcon, TextSelect, Trash2, X } from '@lucide/vue'
import { computed, ref, toValue, watch } from 'vue'
import type { ComponentPublicInstance, Ref } from 'vue'

import { t } from '../../lib/i18n'
import { selected, selectedCard } from '../../store'
import IconBtn from '../ui/IconBtn.vue'
import Tip from '../ui/Tip.vue'
import TerminalSession from './terminal/TerminalSession.vue'

/**
 * 终端多标签宿主：每个标签一个独立的 TerminalSession（各自一条 WebSocket 会话）。
 * 只有用户点「+」才会新建终端；切标签用 v-show，不销毁已有会话。
 */
interface ShellTab {
  id: number
  title: string
  // 固定引用的函数 ref：内联箭头函数每次渲染都会解绑/重绑，配合响应式表会死循环。
  refFn: (el: Element | ComponentPublicInstance | null) => void
}

const cardName = computed(() => selectedCard.value?.name ?? selected.value?.name ?? '')
const tabs = ref<ShellTab[]>([])
const activeId = ref(0)
let seq = 0

interface SessionExposed {
  user: Ref<string>
  reconnectNow: () => void
  clearScreen: () => void
  copySelection: () => void
  pasteFromClipboard: () => void
  selectAllOutput: () => void
}

// 会话头合并到标签栏：右侧的 www / 刷新等按钮和终端标签在同一行。
const sessionRefs = ref<Record<number, SessionExposed>>({})
function setSessionRef(id: number, el: Element | ComponentPublicInstance | null): void {
  // 函数 ref 在每次渲染都会被调用：只有实例真的变化才更新响应式表，
  // 否则“更新表 → 触发重渲染 → 再调用 ref”会形成死循环（WebView2 会直接卡死/崩溃）。
  const prev = sessionRefs.value[id]
  const next = (el ?? undefined) as SessionExposed | undefined
  if (prev === next) return
  const record = { ...sessionRefs.value }
  if (next) record[id] = next
  else delete record[id]
  sessionRefs.value = record
}
const activeSession = computed(() => sessionRefs.value[activeId.value])
const activeUser = computed(() => String(toValue(activeSession.value?.user) ?? ''))
function reconnectActive(): void {
  activeSession.value?.reconnectNow()
}
function clearActive(): void {
  activeSession.value?.clearScreen()
}
function copyActive(): void {
  activeSession.value?.copySelection()
}
function pasteActive(): void {
  activeSession.value?.pasteFromClipboard()
}
function selectAllActive(): void {
  activeSession.value?.selectAllOutput()
}

function newTab(): ShellTab {
  seq += 1
  const tab: ShellTab = {
    id: seq,
    title: t('term.tabTitle', { n: seq }),
    refFn: () => {},
  }
  tab.refFn = (el) => setSessionRef(tab.id, el)
  return tab
}

function addTab(): void {
  if (!cardName.value) return
  const tab = newTab()
  tabs.value.push(tab)
  activeId.value = tab.id
}

function closeTab(id: number): void {
  if (tabs.value.length <= 1) return
  const i = tabs.value.findIndex((x) => x.id === id)
  if (i < 0) return
  tabs.value.splice(i, 1)
  if (activeId.value === id) {
    const next = tabs.value[Math.min(i, tabs.value.length - 1)]
    if (next) activeId.value = next.id
  }
}

// 换卡片：重置为一个终端标签（旧卡片的会话随组件卸载关闭）
watch(
  cardName,
  (name) => {
    tabs.value = []
    seq = 0
    if (name) {
      const tab = newTab()
      tabs.value.push(tab)
      activeId.value = tab.id
    }
  },
  { immediate: true },
)
</script>

<template>
  <div class="flex h-full min-h-0 flex-col">
    <!-- 终端标签栏 + 当前会话操作（合并为一行） -->
    <div class="flex h-9 shrink-0 items-stretch gap-1 border-b border-line bg-app px-2">
      <TerminalIcon class="my-auto size-3.5 shrink-0 text-ink-3" />
      <div class="flex min-w-0 flex-1 items-stretch gap-1 overflow-x-auto">
        <button
          v-for="tab in tabs"
          :key="tab.id"
          type="button"
          class="group relative my-1 flex min-w-[92px] max-w-[180px] items-center gap-1.5 rounded px-2 text-[11.5px] transition-colors"
          :class="tab.id === activeId ? 'bg-surface text-ink shadow-sm' : 'text-ink-3 hover:bg-hover hover:text-ink-2'"
          @click="activeId = tab.id"
        >
          <span class="truncate">{{ tab.title }}</span>
          <span
            v-if="tabs.length > 1"
            class="ml-auto grid size-4 shrink-0 place-items-center rounded text-ink-3 opacity-0 transition-opacity group-hover:opacity-100 hover:bg-hover hover:text-ink"
            :title="t('term.closeTab')"
            @click.stop="closeTab(tab.id)"
          >
            <X class="size-3" />
          </span>
        </button>
      </div>
      <span v-if="activeUser" class="my-auto max-w-[110px] shrink-0 truncate text-[11px] text-ink-3" :title="activeUser">
        {{ activeUser }}
      </span>
      <Tip :label="t('term.reconnectTip')">
        <IconBtn size="sm" class="my-auto" :disabled="!activeSession" @click="reconnectActive">
          <RefreshCw class="size-3.5" />
        </IconBtn>
      </Tip>
      <Tip :label="t('term.clearTip')">
        <IconBtn size="sm" class="my-auto" :disabled="!activeSession" @click="clearActive">
          <Trash2 class="size-3.5" />
        </IconBtn>
      </Tip>
      <Tip :label="t('term.copyTip')">
        <IconBtn size="sm" class="my-auto" :disabled="!activeSession" @click="copyActive">
          <Copy class="size-3.5" />
        </IconBtn>
      </Tip>
      <Tip :label="t('term.pasteTip')">
        <IconBtn size="sm" class="my-auto" :disabled="!activeSession" @click="pasteActive">
          <ClipboardPaste class="size-3.5" />
        </IconBtn>
      </Tip>
      <Tip :label="t('term.selectAllTip')">
        <IconBtn size="sm" class="my-auto" :disabled="!activeSession" @click="selectAllActive">
          <TextSelect class="size-3.5" />
        </IconBtn>
      </Tip>
      <span class="mx-1 my-auto h-4 w-px shrink-0 bg-line" />
      <Tip :label="t('term.newTab')">
        <IconBtn size="sm" class="my-auto" :disabled="!cardName" @click="addTab">
          <Plus class="size-3.5" />
        </IconBtn>
      </Tip>
    </div>

    <div v-if="!cardName" class="grid min-h-0 flex-1 place-items-center text-[11.5px] text-ink-3">
      {{ t('term.noCard') }}
    </div>
    <!-- 每个标签独立会话：v-show 保持后台终端存活，输出不丢 -->
    <div v-else class="relative min-h-0 flex-1">
      <div
        v-for="tab in tabs"
        v-show="tab.id === activeId"
        :key="`${cardName}-${tab.id}`"
        class="absolute inset-0"
      >
        <TerminalSession
          :ref="tab.refFn"
          :card-name="cardName"
          :active="tab.id === activeId"
        />
      </div>
    </div>
  </div>
</template>
