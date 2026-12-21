<script setup lang="ts">
/**
 * 数据库结果网格（SQL 页与数据页共用）：
 *  - 列头点击排序（sortable 时 emit sort）；
 *  - NULL 显示为灰色斜体；单元格双击复制（只读）/ 编辑（editable，DB1）；
 *  - 右键 emit cell-context（面板自定菜单）；
 *  - 行虚拟化（@tanstack/vue-virtual）：大结果集只渲染可视区域，滚动不卡。
 */
import { ArrowDown, ArrowUp } from '@lucide/vue'
import { useVirtualizer } from '@tanstack/vue-virtual'
import { computed, nextTick, ref } from 'vue'
import type { ComponentPublicInstance } from 'vue'

const props = withDefaults(
  defineProps<{
    columns: string[]
    rows: (string | null)[][]
    sortable?: boolean
    orderBy?: string
    orderDir?: 'asc' | 'desc'
    /** 可编辑（数据页且表有主键时由面板传入：双击进入编辑，Enter/失焦提交，Esc 取消）。 */
    editable?: boolean
    /** DB21：主键列（列头加 🔑 标记）。 */
    primaryKeys?: string[]
  }>(),
  { sortable: false, orderBy: '', orderDir: 'asc', editable: false, primaryKeys: () => [] },
)

const emit = defineEmits<{
  (e: 'sort', col: string): void
  (e: 'cell-context', ev: MouseEvent, value: string | null, row: (string | null)[], column: string): void
  (e: 'cell-edit', row: (string | null)[], column: string, value: string | null): void
}>()

function copyCell(v: string | null): void {
  void navigator.clipboard.writeText(v ?? '')
}

// ---- 行虚拟化 ----
const scrollEl = ref<HTMLElement | null>(null)
const ROW_HEIGHT = 23

const virtualizer = useVirtualizer(
  computed(() => ({
    count: props.rows.length,
    getScrollElement: () => scrollEl.value,
    estimateSize: () => ROW_HEIGHT,
    overscan: 12,
  })),
)
const virtualRows = computed(() => virtualizer.value.getVirtualItems())
const padTop = computed(() => virtualRows.value[0]?.start ?? 0)
const padBottom = computed(() => {
  const last = virtualRows.value[virtualRows.value.length - 1]
  return last ? virtualizer.value.getTotalSize() - last.end : 0
})

// ---- 单元格编辑（DB1）----
const editing = ref<{ r: number; c: number } | null>(null)
const editValue = ref('')
const editInput = ref<HTMLInputElement | null>(null)

async function startEdit(r: number, c: number): Promise<void> {
  if (!props.editable) {
    copyCell(props.rows[r]?.[c] ?? null)
    return
  }
  editing.value = { r, c }
  editValue.value = props.rows[r]?.[c] ?? ''
  await nextTick()
  editInput.value?.focus()
  editInput.value?.select()
}

function commitEdit(): void {
  const e = editing.value
  if (!e) return
  editing.value = null
  const original = props.rows[e.r]?.[e.c] ?? null
  const next = editValue.value
  // 原是 NULL 且未输入 → 保持 NULL（避免误把 NULL 改成空串）；其余按原样提交
  const value = original === null && next === '' ? null : next
  if (value === original) return
  emit('cell-edit', props.rows[e.r]!, props.columns[e.c] ?? '', value)
}

function cancelEdit(): void {
  editing.value = null
}

// 函数 ref：v-for 内不能用普通模板 ref（会收集成数组）
function bindEditInput(el: Element | ComponentPublicInstance | null): void {
  editInput.value = (el as HTMLInputElement | null) ?? null
}
</script>

<template>
  <div ref="scrollEl" class="h-full overflow-auto">
    <table class="min-w-full border-collapse font-mono text-[11.5px] leading-[17px]">
      <thead class="sticky top-0 z-1">
        <tr>
          <th
            v-for="c in columns"
            :key="c"
            class="border-b border-line bg-surface px-2.5 py-1.5 text-left font-medium whitespace-nowrap text-ink-2 select-none"
            :class="sortable ? 'cursor-pointer hover:text-ink' : ''"
            @click="sortable && emit('sort', c)"
          >
            <span class="inline-flex items-center gap-1">
              <!-- DB21：主键列标记（对齐 Java TableDataTab 的列头 🔑） -->
              <span v-if="props.primaryKeys.includes(c)" class="text-warn" title="PRIMARY KEY">🔑</span>
              {{ c }}
              <template v-if="sortable && orderBy === c">
                <ArrowUp v-if="orderDir === 'asc'" class="size-3 text-accent" />
                <ArrowDown v-else class="size-3 text-accent" />
              </template>
            </span>
          </th>
        </tr>
      </thead>
      <tbody>
        <!-- 虚拟滚动占位：保持 table 总高度，只渲染可视行 -->
        <tr v-if="padTop > 0" aria-hidden="true">
          <td :colspan="Math.max(columns.length, 1)" :style="{ height: `${padTop}px`, padding: 0, border: 0 }" />
        </tr>
        <tr
          v-for="vi in virtualRows"
          :key="String(vi.key)"
          class="h-[23px]"
          :class="vi.index % 2 === 1 ? 'bg-app/40' : ''"
        >
          <td
            v-for="(v, j) in props.rows[vi.index]"
            :key="j"
            class="max-w-[340px] truncate border-b border-line/60 px-2.5 py-[3px] text-ink"
            :title="v ?? 'NULL'"
            data-ctx-menu
            @dblclick="startEdit(vi.index, j)"
            @contextmenu="emit('cell-context', $event, v, props.rows[vi.index]!, columns[j] ?? '')"
          >
            <input
              v-if="editing && editing.r === vi.index && editing.c === j"
              :ref="bindEditInput"
              v-model="editValue"
              class="w-full min-w-[90px] rounded border border-accent/50 bg-surface px-1 py-px text-[11.5px] text-ink outline-none"
              @click.stop
              @keydown.enter.prevent="commitEdit"
              @keydown.esc.prevent="cancelEdit"
              @blur="commitEdit"
            />
            <span v-else-if="v === null" class="text-ink-3 italic">NULL</span>
            <template v-else>{{ v }}</template>
          </td>
        </tr>
        <tr v-if="padBottom > 0" aria-hidden="true">
          <td :colspan="Math.max(columns.length, 1)" :style="{ height: `${padBottom}px`, padding: 0, border: 0 }" />
        </tr>
        <tr v-if="rows.length === 0">
          <td :colspan="Math.max(columns.length, 1)" class="px-2.5 py-4 text-center text-ink-3">（无数据）</td>
        </tr>
      </tbody>
    </table>
  </div>
</template>
