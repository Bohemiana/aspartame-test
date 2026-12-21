<script setup lang="ts">
import { Copy, RefreshCw } from '@lucide/vue'

import { t } from '../../../lib/i18n'
import Badge from '../../ui/Badge.vue'
import Btn from '../../ui/Btn.vue'
import IconBtn from '../../ui/IconBtn.vue'
import Tip from '../../ui/Tip.vue'
import type { DesignState } from './types'

defineProps<{ table: string; state: DesignState }>()

const emit = defineEmits<{ refresh: []; copyDdl: [] }>()
</script>

<template>
  <!-- 设计页 -->
  <div class="flex min-h-0 flex-1 flex-col">
    <div class="flex shrink-0 items-center gap-2 border-b border-line px-3 py-2">
      <span class="text-[12px] font-medium">{{ table }}</span>
      <Badge tone="muted">{{ t('db.designCols', { n: state.columns.length }) }}</Badge>
      <span class="flex-1" />
      <!-- DB17：设计页刷新 -->
      <Tip :label="t('db.refresh')">
        <IconBtn size="sm" :loading="state.loading" @click="emit('refresh')"><RefreshCw class="size-3.5" /></IconBtn>
      </Tip>
      <Btn variant="outline" size="sm" :disabled="!state.ddl" @click="emit('copyDdl')">
        <Copy class="size-3" />{{ t('db.copyDdl') }}
      </Btn>
    </div>
    <div class="min-h-0 flex-1 overflow-y-auto p-3">
      <div v-if="state.err" class="text-[12px] text-danger">{{ state.err }}</div>
      <template v-else>
        <table class="w-full border-collapse text-[11.5px]">
          <thead>
            <tr class="text-left text-ink-3">
              <th class="border-b border-line px-2 py-1.5 font-medium">{{ t('db.colName') }}</th>
              <th class="border-b border-line px-2 py-1.5 font-medium">{{ t('db.colType') }}</th>
              <th class="border-b border-line px-2 py-1.5 font-medium">{{ t('db.colSize') }}</th>
              <th class="border-b border-line px-2 py-1.5 font-medium">{{ t('db.colNullable') }}</th>
              <th class="border-b border-line px-2 py-1.5 font-medium">{{ t('db.colKey') }}</th>
              <th class="border-b border-line px-2 py-1.5 font-medium">{{ t('db.colDefault') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="c in state.columns" :key="c.name">
              <td class="border-b border-line/60 px-2 py-1 font-mono text-ink">{{ c.name }}</td>
              <td class="border-b border-line/60 px-2 py-1 font-mono text-ink-2">{{ c.type }}</td>
              <td class="border-b border-line/60 px-2 py-1 font-mono text-ink-3">{{ c.size || '—' }}</td>
              <td class="border-b border-line/60 px-2 py-1 text-ink-2">{{ c.nullable ? t('db.yes') : t('db.no') }}</td>
              <td class="border-b border-line/60 px-2 py-1">
                <Badge v-if="c.key" tone="accent">{{ c.key }}</Badge>
              </td>
              <td class="max-w-[220px] truncate border-b border-line/60 px-2 py-1 font-mono text-ink-3">
                {{ c.default ?? '—' }}
              </td>
            </tr>
          </tbody>
        </table>

        <pre
          class="mt-4 overflow-x-auto rounded-lg border border-line bg-term p-3 font-mono text-[11.5px] leading-[1.6] text-term-ink"
        >{{ state.ddl }}</pre>
      </template>
    </div>
  </div>
</template>
