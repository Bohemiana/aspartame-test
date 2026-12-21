<script setup lang="ts">
import { Database, Plus, Table2, X } from '@lucide/vue'

import { t } from '../../../lib/i18n'
import IconBtn from '../../ui/IconBtn.vue'
import Tip from '../../ui/Tip.vue'

type TabKind = 'sql' | 'data' | 'design'
interface DbTab {
  id: number
  kind: TabKind
  title: string
}

defineProps<{
  tabs: DbTab[]
  activeTabId: number
}>()

const emit = defineEmits<{ activate: [id: number]; close: [id: number]; newSql: [] }>()

function tabIcon(kind: TabKind) {
  return kind === 'sql' ? Database : Table2
}
</script>

<template>
  <!-- 页签条 -->
  <div class="flex h-9 shrink-0 items-center gap-1 border-b border-line px-2">
    <button
      v-for="tab in tabs"
      :key="tab.id"
      class="group flex h-6.5 max-w-[180px] items-center gap-1.5 rounded-md px-2 text-[11.5px] transition-colors"
      :class="activeTabId === tab.id ? 'bg-active text-ink' : 'text-ink-2 hover:bg-hover hover:text-ink'"
      @click="emit('activate', tab.id)"
    >
      <component :is="tabIcon(tab.kind)" class="size-3 shrink-0 text-ink-3" />
      <span class="min-w-0 truncate font-mono">{{ tab.title }}</span>
      <X
        v-if="tab.kind !== 'sql' || tabs.length > 1"
        class="size-3 shrink-0 text-ink-3 opacity-0 group-hover:opacity-100 hover:text-danger"
        @click.stop="emit('close', tab.id)"
      />
    </button>
    <span class="flex-1" />
    <Tip :label="t('db.sqlPageTip')">
      <IconBtn size="sm" @click="emit('newSql')"><Plus class="size-3.5" /></IconBtn>
    </Tip>
  </div>
</template>
