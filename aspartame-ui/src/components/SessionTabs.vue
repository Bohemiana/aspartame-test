<script setup lang="ts">
/**
 * 顶部 WebShell 会话栏：每个已打开的目标一个标签，可同时打开多个目标并切换。
 * 每个会话各自记住上次停留的功能页签（见 store.sessionTabs）。
 */
import { Minimize2, X } from '@lucide/vue'
import { computed } from 'vue'

import { confirmAction } from '../composables/useConfirm'
import { useConnect } from '../composables/useConnection'
import { t } from '../lib/i18n'
import type { Connection } from '../lib/types'
import {
  activateSession,
  closeAllSessions,
  closeSession,
  connections,
  minimizeAllSessions,
  openSessionIds,
  selectedId,
} from '../store'

const { connect } = useConnect()

const sessions = computed(() =>
  openSessionIds.value
    .map((id) => connections.value.find((c) => c.id === id))
    .filter((c): c is Connection => !!c),
)

/** 在线会话直接切换；掉线的会话先重连，成功再切过去，失败只弹 Toast。 */
function openSessionTab(c: Connection): void {
  if (c.status === 'online') activateSession(c.id)
  else void connect(c)
}

async function closeAll(): Promise<void> {
  if (openSessionIds.value.length === 0) return
  if (!(await confirmAction(t('session.confirmCloseAll', { n: openSessionIds.value.length }), { danger: false }))) return
  closeAllSessions()
}
</script>

<template>
  <div
    v-if="sessions.length"
    class="flex h-9 shrink-0 items-stretch border-b border-line bg-app/55"
  >
    <div
      class="session-scroll flex min-w-0 flex-1 items-center gap-1 overflow-x-auto px-2"
      role="tablist"
      :aria-label="t('session.list')"
    >
      <div
        v-for="c in sessions"
        :key="c.id"
        role="tab"
        :aria-selected="selectedId === c.id"
        class="group flex h-7 max-w-[230px] min-w-[130px] shrink-0 cursor-pointer items-center gap-1.5 rounded-md border px-2 transition-colors"
        :class="
          selectedId === c.id
            ? 'border-accent/35 bg-active text-ink'
            : 'border-line/70 bg-surface text-ink-2 hover:bg-hover hover:text-ink'
        "
        :title="`${c.name}\n${c.url}`"
        @click="openSessionTab(c)"
      >
        <span
          class="size-1.5 shrink-0 rounded-full"
          :class="
            c.status === 'online'
              ? 'bg-ok'
              : c.status === 'checking'
                ? 'bg-warn anim-pulse-soft'
                : 'bg-danger/80'
          "
        />
        <span class="min-w-0 truncate text-[11.5px] font-medium">{{ c.name }}</span>
        <span class="shrink-0 rounded border border-line bg-app/60 px-1 text-[9px] leading-[13px] text-ink-3">
          {{ c.type }}
        </span>
        <span class="flex-1" />
        <button
          class="grid size-4 shrink-0 place-items-center rounded text-ink-3 transition-colors hover:bg-danger/15 hover:text-danger"
          :title="t('session.close')"
          :aria-label="t('session.close')"
          @click.stop="closeSession(c.id)"
        >
          <X class="size-3" />
        </button>
      </div>
    </div>

    <!-- 一键最小化 / 全部关闭 -->
    <div class="flex shrink-0 items-center gap-0.5 border-l border-line px-1.5">
      <button
        class="grid size-6 place-items-center rounded-md text-ink-3 transition-colors hover:bg-hover hover:text-ink"
        :title="t('session.minimizeAll')"
        :aria-label="t('session.minimizeAll')"
        @click="minimizeAllSessions"
      >
        <Minimize2 class="size-3.5" />
      </button>
      <button
        class="grid size-6 place-items-center rounded-md text-ink-3 transition-colors hover:bg-danger/12 hover:text-danger"
        :title="t('session.closeAll')"
        :aria-label="t('session.closeAll')"
        @click="closeAll"
      >
        <X class="size-3.5" />
      </button>
    </div>
  </div>
</template>

<style scoped>
.session-scroll {
  scrollbar-width: none;
}
.session-scroll::-webkit-scrollbar {
  display: none;
}
</style>
