<script setup lang="ts">
import { Copy, Download, LoaderCircle, RefreshCw } from '@lucide/vue'

import type { ExportFormat } from '../../../lib/dbExport'
import { t } from '../../../lib/i18n'
import Badge from '../../ui/Badge.vue'
import AppSelect from '../../ui/AppSelect.vue'
import Btn from '../../ui/Btn.vue'
import IconBtn from '../../ui/IconBtn.vue'
import Tip from '../../ui/Tip.vue'
import DbGrid from './DbGrid.vue'
import type { DataState } from './types'

defineProps<{
  state: DataState
  rows: (string | null)[][]
  hasPk: boolean
  currentPage: number
  totalPages: number
}>()

const exportFormat = defineModel<ExportFormat>('exportFormat', { required: true })

const emit = defineEmits<{
  refresh: []
  applyFilter: []
  firstPage: []
  prevPage: []
  nextPage: []
  lastPage: []
  jumpPage: [page: number]
  sort: [col: string]
  cellContext: [ev: MouseEvent, value: string | null, row: (string | null)[], column: string]
  cellEdit: [row: (string | null)[], column: string, value: string | null]
  copyRows: []
  exportData: []
}>()
</script>

<template>
  <!-- 数据页 -->
  <div class="flex min-h-0 flex-1 flex-col">
    <div class="flex shrink-0 items-center gap-2 border-b border-line px-3 py-2">
      <Tip :label="t('db.refresh')">
        <IconBtn size="sm" @click="emit('refresh')"><RefreshCw class="size-3.5" /></IconBtn>
      </Tip>
      <input
        v-model="state.filter"
        :placeholder="t('db.filterWhere')"
        class="h-6.5 w-64 rounded-md border border-line bg-app px-2 font-mono text-[11px] outline-none placeholder:text-ink-3 focus:border-accent/40"
        @keydown.enter.prevent="emit('applyFilter')"
      />
      <Btn variant="ghost" size="sm" :disabled="state.loading" @click="emit('applyFilter')">
        {{ t('db.applyFilter') }}
      </Btn>
      <span class="text-[10.5px] text-ink-3">
        <template v-if="state.count >= 0">{{ t('db.totalRows', { n: state.count }) }}</template>
        {{ t('db.rowRange', { a: state.offset + 1, b: state.offset + (state.result?.rowCount ?? 0) }) }}
      </span>
      <Badge v-if="state.result && !hasPk" tone="warn" :title="t('db.toast.noPk')">
        {{ t('db.viewOnly') }}
      </Badge>
      <span v-else-if="state.result" class="text-[10.5px] text-ink-3">{{ t('db.cellEditHint') }}</span>
      <span class="flex-1" />
      <!-- DB14：页大小 + 页码跳转 + 首页/末页 + 总页数（对齐 Java TableDataTab） -->
      <AppSelect
        v-model="state.limit"
        :options="[{ value: 100, label: '100' }, { value: 200, label: '200' }, { value: 500, label: '500' }, { value: 1000, label: '1000' }, { value: 5000, label: '5000' }]"
        class="h-6.5 rounded-md border border-line bg-app px-1.5 text-[10.5px] outline-none focus:border-accent/40"
        :title="t('db.pageSize')"
        @update:model-value="emit('applyFilter')"
      />
      <Btn variant="ghost" size="sm" :disabled="state.offset === 0" @click="emit('firstPage')">{{ t('db.firstPage') }}</Btn>
      <Btn variant="ghost" size="sm" :disabled="state.offset === 0" @click="emit('prevPage')">{{ t('db.prevPage') }}</Btn>
      <input
        :value="currentPage"
        type="number"
        min="1"
        :max="totalPages"
        class="h-6.5 w-14 rounded-md border border-line bg-app px-1.5 text-center font-mono text-[10.5px] outline-none focus:border-accent/40"
        :title="t('db.gotoPage')"
        @keydown.enter.prevent="emit('jumpPage', Number(($event.target as HTMLInputElement).value))"
      />
      <span class="text-[10.5px] text-ink-3">/ {{ totalPages }}</span>
      <Btn
        variant="ghost"
        size="sm"
        :disabled="(state.result?.rowCount ?? 0) < state.limit"
        @click="emit('nextPage')"
      >
        {{ t('db.nextPage') }}
      </Btn>
      <Btn
        variant="ghost"
        size="sm"
        :disabled="state.count < 0 || state.offset + state.limit >= state.count"
        @click="emit('lastPage')"
      >
        {{ t('db.lastPage') }}
      </Btn>
      <Tip :label="t('db.copyTsv')">
        <IconBtn size="sm" :disabled="!state.result" @click="emit('copyRows')"><Copy class="size-3.5" /></IconBtn>
      </Tip>
      <AppSelect
        v-model="exportFormat"
        :options="[{ value: 'csv', label: 'CSV' }, { value: 'json', label: 'JSON' }, { value: 'sql', label: 'SQL' }]"
        class="h-6.5 rounded-md border border-line bg-app px-1.5 text-[10.5px] outline-none focus:border-accent/40"
        :title="t('db.exportFormat')"
      />
      <Tip :label="t('db.exportCsv')">
        <IconBtn size="sm" :disabled="!state.result" @click="emit('exportData')"><Download class="size-3.5" /></IconBtn>
      </Tip>
    </div>

    <div class="relative min-h-0 flex-1">
      <LoaderCircle v-if="state.loading" class="absolute top-2 right-3 z-10 size-3.5 anim-spin text-ink-3" />
      <DbGrid
        v-if="state.result"
        :columns="state.result.columns"
        :rows="rows"
        sortable
        :editable="hasPk"
        :primary-keys="state.result.primaryKeys ?? []"
        :order-by="state.orderBy"
        :order-dir="state.orderDir"
        @sort="emit('sort', $event)"
        @cell-context="(ev, value, row, column) => emit('cellContext', ev, value, row, column)"
        @cell-edit="(row, column, value) => emit('cellEdit', row, column, value)"
      />
      <div v-else-if="state.err" class="p-4 text-[12px] text-danger">{{ state.err }}</div>
    </div>

    <div
      v-if="state.result?.sql"
      class="shrink-0 truncate border-t border-line px-3 py-1.5 font-mono text-[10.5px] text-ink-3"
      :title="state.result?.sql"
    >
      {{ state.result?.sql }}
    </div>
  </div>
</template>
