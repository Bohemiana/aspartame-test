<script setup lang="ts">
/**
 * 最小化会话条：点会话栏的「最小化」后工作区收起，但已打开的 WebShell 仍保留；
 * 这一条固定在状态栏上方，单击任一会话即可恢复工作区。整个条只有一行。
 */
import { Maximize2, Minimize2, X } from '@lucide/vue'
import { computed } from 'vue'

import { t } from '../lib/i18n'
import type { Connection } from '../lib/types'
import { activateSession, closeSession, connections, openSessionIds, workspaceMinimized } from '../store'

const sessions = computed(() =>
  openSessionIds.value
    .map((id) => connections.value.find((c) => c.id === id))
    .filter((c): c is Connection => !!c),
)

function restore(c: Connection): void {
  activateSession(c.id)
}
</script>

<template>
  <div
    v-if="workspaceMinimized && sessions.length"
    class="flex h-8 shrink-0 items-center gap-2 border-t border-line bg-app px-2.5"
  >
    <Minimize2 class="size-3.5 shrink-0 text-ink-3" />
    <span class="shrink-0 text-[10.5px] text-ink-3">{{ t('session.minimizedBar') }}</span>
    <div class="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto">
      <div
        v-for="c in sessions"
        :key="c.id"
        class="flex h-6 max-w-[260px] min-w-[130px] shrink-0 items-center gap-1 rounded-md border border-line bg-surface px-2 text-[11px] text-ink-2"
      >
        <button
          type="button"
          class="flex min-w-0 flex-1 items-center gap-1.5 transition-colors hover:text-ink"
          :title="`${c.name}\n${c.url}`"
          @click="restore(c)"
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
          <span class="min-w-0 truncate font-medium">{{ c.name }}</span>
          <span class="shrink-0 rounded border border-line bg-app/60 px-1 text-[9px] leading-[13px] text-ink-3">
            {{ c.type }}
          </span>
          <span v-if="c.latencyMs" class="nums shrink-0 text-[9px] text-ink-3">{{ c.latencyMs }}ms</span>
          <Maximize2 class="ml-auto size-3 shrink-0 text-ink-3" />
        </button>
        <button
          type="button"
          class="grid size-4 shrink-0 place-items-center rounded text-ink-3 transition-colors hover:bg-danger/15 hover:text-danger"
          :title="t('session.close')"
          @click.stop="closeSession(c.id)"
        >
          <X class="size-3" />
        </button>
      </div>
    </div>
  </div>
</template>