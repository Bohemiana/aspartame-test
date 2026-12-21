<script setup lang="ts">
// 传输明细面板：进行中的排在前面，已结束的服务端保留 90 秒后自动回收。
import { computed } from 'vue'
import { AnimatePresence, motion } from 'motion-v'
import { Eraser, X } from '@lucide/vue'

import { t } from '../lib/i18n'
import { saveRemoteLocally } from '../lib/saveLocal'
import { beginTransfer, clearFinishedTransfers, recentTransfers, trayOpen } from '../lib/transfers'
import type { TransferInfo } from '../lib/types'
import { connections, openSession, requestFilesCwd, selectedId, tab } from '../store'
import TransferRow from './TransferRow.vue'

const rows = computed(() => recentTransfers.value.slice(0, 40))
const hasActive = computed(() => recentTransfers.value.some((r) => r.state === 'active'))
const hasFinished = computed(() => recentTransfers.value.some((r) => r.state !== 'active'))

function byId(id: string): TransferInfo | undefined {
  return recentTransfers.value.find((r) => r.id === id)
}

/** 失败下载重试：重新发起服务端转存（同一条传输会以新 id 重新登记进度）。 */
function retryById(id: string): void {
  const r = byId(id)
  if (!r || !r.card || !r.path) return
  const transferId = beginTransfer('down')
  void saveRemoteLocally(r.card, r.path, transferId)
}

/** 打开传输所在目录：切到对应会话的文件页并导航（目录来自传输记录的远端路径）。 */
function revealById(id: string): void {
  const r = byId(id)
  if (!r || !r.card || !r.path) return
  const dir = r.path.replace(/[\\/][^\\/]*$/, '') || '/'
  const conn = connections.value.find((c) => c.name === r.card)
  if (!conn) return
  if (selectedId.value !== conn.id) openSession(conn.id, 'files')
  else tab.value = 'files'
  requestFilesCwd(r.card, dir)
}
</script>

<template>
  <Teleport to="body">
    <AnimatePresence :initial="false">
      <motion.div
        v-if="trayOpen"
        :initial="{ opacity: 0, y: 12, scale: 0.98 }"
        :animate="{ opacity: 1, y: 0, scale: 1 }"
        :exit="{ opacity: 0, y: 10, scale: 0.98 }"
        :transition="{ duration: 0.2, ease: [0.32, 0.72, 0, 1] }"
        class="fixed right-5 bottom-9 z-[110] flex max-h-[46vh] w-[392px] flex-col overflow-hidden rounded-lg border border-line bg-elevated shadow-pop"
      >
        <div class="flex items-center gap-2 border-b border-line px-2.5 py-1.5 text-[11.5px]">
          <span class="font-medium">{{ t('tray.title') }}</span>
          <span v-if="hasActive" class="nums text-[10.5px] text-accent">
            {{ t('tray.running', { n: recentTransfers.filter((r) => r.state === 'active').length }) }}
          </span>
          <span class="flex-1" />
          <button
            v-if="hasFinished"
            class="flex items-center gap-1 rounded px-1.5 py-0.5 text-[10.5px] text-ink-3 transition-colors hover:bg-hover hover:text-ink"
            @click="clearFinishedTransfers()"
          >
            <Eraser class="size-3" />{{ t('tray.clearDone') }}
          </button>
          <button
            class="grid size-5 place-items-center rounded text-ink-3 transition-colors hover:bg-hover hover:text-ink"
            :title="t('tray.close')"
            @click="trayOpen = false"
          >
            <X class="size-3" />
          </button>
        </div>

        <div class="min-h-0 flex-1 divide-y divide-line overflow-y-auto">
          <TransferRow
            v-for="r in rows"
            :key="r.id"
            :info="r"
            @retry="retryById"
            @reveal="revealById"
          />
          <div v-if="!rows.length" class="px-3 py-6 text-center text-[11.5px] text-ink-3">
            {{ t('tray.empty') }}
          </div>
        </div>
      </motion.div>
    </AnimatePresence>
  </Teleport>
</template>
