<script setup lang="ts">
import { ChevronDown } from '@lucide/vue'
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

import { activeSelectHolder } from './activeSelect'

/**
 * 自绘下拉框：替代原生 <select>（原生弹出层由浏览器/WebView 绘制，样式不可控且和暗色 UI 不一致）。
 * 用法与 select 类似：<AppSelect v-model="x" :options="[{ value, label }]" class="h-8 w-full ..." />
 *
 * 注意：弹出层必须留在组件内部渲染（不能用 Teleport）。卡片编辑等对话框会把
 * body 设为 pointer-events:none 并拦截外部点击，传送到 body 的选项会点不动。
 */
export interface SelectOption {
  value: string | number
  label: string
  disabled?: boolean
}

defineOptions({ inheritAttrs: false })

/** 全局只保留一个自绘下拉打开（共享holder 见 activeSelect.ts）；触发器仍 stopPropagation，不影响父级点击。 */

const props = defineProps<{
  modelValue: string | number
  options: SelectOption[]
  placeholder?: string
  disabled?: boolean
}>()
const emit = defineEmits<{ 'update:modelValue': [string | number] }>()

const open = ref(false)
const up = ref(false)
const root = ref<HTMLElement | null>(null)
const current = computed(() => props.options.find((o) => o.value === props.modelValue))

function closeDropdown(): void {
  open.value = false
  if (activeSelectHolder.close === closeDropdown) activeSelectHolder.close = null
}

function toggle(): void {
  if (props.disabled) return
  if (open.value) {
    closeDropdown()
    return
  }
  const el = root.value
  if (!el) return
  activeSelectHolder.close?.()
  const r = el.getBoundingClientRect()
  const est = Math.min(240, props.options.length * 28 + 10)
  up.value = window.innerHeight - r.bottom < est && r.top > est
  activeSelectHolder.close = closeDropdown
  open.value = true
}

/** 编程式打开菜单（级联选择用，如选完语言后自动弹出加密方式）；已打开或无可选项时忽略。 */
function openMenu(): void {
  if (props.disabled || open.value || props.options.length === 0) return
  toggle()
}

defineExpose({ openMenu })

function choose(v: string | number): void {
  emit('update:modelValue', v)
  closeDropdown()
}

function onDocClick(e: MouseEvent): void {
  if (open.value && root.value && !root.value.contains(e.target as Node)) closeDropdown()
}

function onKey(e: KeyboardEvent): void {
  if (e.key === 'Escape') closeDropdown()
}

onMounted(() => {
  document.addEventListener('click', onDocClick)
  document.addEventListener('keydown', onKey)
})
onBeforeUnmount(() => {
  document.removeEventListener('click', onDocClick)
  document.removeEventListener('keydown', onKey)
  if (activeSelectHolder.close === closeDropdown) activeSelectHolder.close = null
})
</script>

<template>
  <div ref="root" class="relative">
    <button
      v-bind="$attrs"
      type="button"
      class="flex items-center gap-1 text-left"
      :class="disabled && 'cursor-not-allowed opacity-60'"
      @click.stop="toggle"
    >
      <span class="min-w-0 flex-1 truncate">{{ current?.label ?? placeholder ?? '' }}</span>
      <ChevronDown class="size-3 shrink-0 opacity-60 transition-transform" :class="open && 'rotate-180'" />
    </button>
    <Transition name="panel">
      <div
        v-if="open"
        class="absolute z-[80] max-h-60 min-w-full overflow-y-auto rounded-lg border border-line bg-elevated p-1 shadow-pop"
        :class="up ? 'bottom-full mb-1' : 'top-full mt-1'"
      >
        <button
          v-for="opt in options"
          :key="String(opt.value)"
          type="button"
          class="flex w-full items-center rounded px-2 py-1 text-left text-[11.5px] transition-colors"
          :class="
            opt.value === modelValue
              ? 'bg-accent/15 text-ink'
              : 'text-ink-2 hover:bg-hover hover:text-ink'
          "
          :disabled="opt.disabled"
          @click.stop="choose(opt.value)"
        >
          <span class="truncate">{{ opt.label }}</span>
        </button>
      </div>
    </Transition>
  </div>
</template>
