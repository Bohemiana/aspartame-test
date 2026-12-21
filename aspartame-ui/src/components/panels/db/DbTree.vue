<script setup lang="ts">
import {
  ChevronDown,
  ChevronRight,
  Copy,
  Database,
  LoaderCircle,
  Pencil,
  Plug,
  Plus,
  RefreshCw,
  Table2,
  Trash2,
} from '@lucide/vue'

import { t } from '../../../lib/i18n'
import type { DbConnection, DbTable } from '../../../lib/types'
import Badge from '../../ui/Badge.vue'
import IconBtn from '../../ui/IconBtn.vue'
import Tip from '../../ui/Tip.vue'

const props = defineProps<{
  conns: DbConnection[]
  active: DbConnection | null
  status: 'idle' | 'connecting' | 'ready' | 'error'
  dbs: string[]
  expandedDb: string
  loadingTables: string
  tableGroups: { key: string; label: string; list: DbTable[] }[]
  tunnelCard: string
  connStates: Record<number, { state: 'unknown' | 'ok' | 'error'; ms: number }>
}>()

const tableFilter = defineModel<string>('tableFilter', { required: true })

const emit = defineEmits<{
  newConn: []
  refreshList: []
  openConn: [c: DbConnection]
  expandDb: [db: string]
  refreshTables: [db: string]
  openTreeCtx: [ev: MouseEvent, kind: 'conn' | 'db' | 'table', conn: DbConnection, db?: string, table?: DbTable | null]
  openDataTab: [db: string, tbl: DbTable]
  openDesignTab: [db: string, tbl: DbTable]
  testConn: [c: DbConnection]
  editConn: [c: DbConnection]
  deleteConn: [c: DbConnection]
}>()

function connState(c: DbConnection): 'unknown' | 'ok' | 'error' {
  if (props.active?.id === c.id) {
    if (props.status === 'ready') return 'ok'
    if (props.status === 'error') return 'error'
  }
  return props.connStates[c.id]?.state ?? 'unknown'
}
</script>

<template>
  <div class="flex w-[250px] shrink-0 flex-col border-r border-line">
    <div class="flex h-9 shrink-0 items-center gap-1.5 border-b border-line px-3">
      <Database class="size-3.5 text-ink-3" />
      <span class="shrink-0 text-[12px] font-medium">{{ t('db.title') }}</span>
      <span class="min-w-0 flex-1 truncate text-[10px] text-ink-3" :title="tunnelCard || t('db.needCardHint')">
        {{ tunnelCard || t('db.needCard') }}
      </span>
      <Tip :label="t('db.newConn')">
        <IconBtn size="sm" :disabled="!tunnelCard" @click="emit('newConn')"><Plus class="size-3.5" /></IconBtn>
      </Tip>
      <Tip :label="t('db.refreshList')">
        <IconBtn size="sm" @click="emit('refreshList')"><RefreshCw class="size-3.5" /></IconBtn>
      </Tip>
    </div>

    <div class="min-h-0 flex-1 overflow-y-auto px-2 py-2">
      <p v-if="conns.length === 0" class="px-2 py-3 text-[11.5px] text-ink-3">
        {{ tunnelCard ? t('db.emptyForShell') : t('db.needCardHint') }}
      </p>

      <div v-for="c in conns" :key="c.id" class="mb-0.5">
        <div
          class="group flex cursor-pointer items-center gap-1.5 rounded-md px-2 py-1.5 transition-colors hover:bg-hover"
          :class="active?.id === c.id && 'bg-active'"
          data-ctx-menu
          @click="emit('openConn', c)"
          @contextmenu="emit('openTreeCtx', $event, 'conn', c)"
        >
          <!-- DB20：连接状态点（在线/离线/错误） -->
          <span
            class="size-1.5 shrink-0 rounded-full"
            :class="{
              'bg-ok': connState(c) === 'ok',
              'bg-danger': connState(c) === 'error',
              'bg-ink-3/50': connState(c) === 'unknown',
            }"
            :title="connState(c) === 'ok' ? t('db.connected') : connState(c) === 'error' ? t('db.failed') : t('db.unknownState')"
          />
          <span class="min-w-0 flex-1 truncate text-[12px] text-ink">{{ c.name }}</span>
          <span v-if="connStates[c.id]?.state === 'ok'" class="shrink-0 text-[10px] text-ink-3">{{ connStates[c.id]?.ms }}ms</span>
          <span class="hidden shrink-0 items-center gap-0.5 group-hover:flex">
            <Tip :label="t('db.menu.testConn')">
              <IconBtn size="sm" @click.stop="emit('testConn', c)"><Plug class="size-3" /></IconBtn>
            </Tip>
            <IconBtn size="sm" @click.stop="emit('editConn', c)"><Pencil class="size-3" /></IconBtn>
            <IconBtn size="sm" @click.stop="emit('deleteConn', c)"><Trash2 class="size-3" /></IconBtn>
          </span>
          <Badge v-show="!(active?.id === c.id)" tone="muted" class="shrink-0 group-hover:hidden">
            {{ c.type }}
          </Badge>
        </div>

        <!-- 库 / 表（仅当前连接） -->
        <template v-if="active?.id === c.id && status === 'ready'">
          <div v-for="db in dbs" :key="db" class="mb-0.5">
            <div
              class="flex cursor-pointer items-center gap-1 rounded-md py-1 pr-2 pl-4 transition-colors hover:bg-hover"
              data-ctx-menu
              @click="emit('expandDb', db)"
              @contextmenu="emit('openTreeCtx', $event, 'db', c, db)"
            >
              <ChevronDown v-if="expandedDb === db" class="size-3 shrink-0 text-ink-3" />
              <ChevronRight v-else class="size-3 shrink-0 text-ink-3" />
              <span class="min-w-0 flex-1 truncate font-mono text-[11.5px] text-ink-2" :title="db">{{ db }}</span>
              <LoaderCircle v-if="loadingTables === db" class="size-3 anim-spin text-ink-3" />
              <button v-else class="text-ink-3 hover:text-accent" :title="t('db.refresh')" @click.stop="emit('refreshTables', db)">
                <RefreshCw class="size-3" />
              </button>
            </div>

            <template v-if="expandedDb === db">
              <div class="px-4 pb-1">
                <input
                  v-model="tableFilter"
                  :placeholder="t('db.filterTables')"
                  class="h-6 w-full rounded border border-line bg-app px-2 text-[11px] outline-none placeholder:text-ink-3 focus:border-accent/40"
                />
              </div>
              <div v-for="g in tableGroups" :key="g.key">
                <div class="flex items-center gap-1 py-1 pr-2 pl-6 text-[10.5px] font-medium text-ink-3">
                  <span>{{ g.label }}</span>
                  <span class="flex-1" />
                  <button class="text-ink-3 hover:text-accent" :title="t('db.refresh')" @click.stop="emit('refreshTables', db)">
                    <RefreshCw class="size-3" />
                  </button>
                </div>
                <button
                  v-for="tbl in g.list"
                  :key="tbl.name"
                  class="group flex w-full items-center gap-1.5 rounded-md py-1 pr-2 pl-7 text-left transition-colors hover:bg-hover"
                  data-ctx-menu
                  @click="emit('openDataTab', db, tbl)"
                  @contextmenu="emit('openTreeCtx', $event, 'table', c, db, tbl)"
                >
                  <component :is="(tbl.type ?? '').toUpperCase().includes('VIEW') ? Copy : Table2" class="size-3 shrink-0 text-ink-3" />
                  <span class="min-w-0 flex-1 truncate font-mono text-[11.5px] text-ink">{{ tbl.name }}</span>
                  <span class="hidden shrink-0 text-[10px] text-ink-3 hover:text-accent group-hover:inline" @click.stop="emit('openDesignTab', db, tbl)">
                    {{ t('db.design') }}
                  </span>
                </button>
              </div>
            </template>
          </div>
        </template>
      </div>
    </div>
  </div>
</template>
