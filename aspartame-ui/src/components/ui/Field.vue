<script setup lang="ts">
defineProps<{
  label: string
  placeholder?: string
  type?: string
  hint?: string
  error?: string
  multiline?: boolean
}>()

const model = defineModel<string>({ default: '' })
</script>

<template>
  <label class="block">
    <span class="mb-1.5 block text-[11.5px] font-medium text-ink-2">{{ label }}</span>
    <textarea
      v-if="multiline"
      v-model="model"
      rows="2"
      spellcheck="false"
      :placeholder="placeholder"
      class="h-auto w-full resize-none rounded-md border border-line bg-app px-2.5 py-1.5 text-[13px] leading-4 break-all text-ink transition-colors outline-none placeholder:text-ink-3 focus:border-accent/50 focus:bg-surface"
      :class="error ? 'border-danger/60' : ''"
    />
    <input
      v-else
      v-model="model"
      :type="type ?? 'text'"
      :placeholder="placeholder"
      class="h-8 w-full rounded-md border border-line bg-app px-2.5 text-[13px] text-ink transition-colors outline-none placeholder:text-ink-3 focus:border-accent/50 focus:bg-surface"
      :class="error ? 'border-danger/60' : ''"
    />
    <span v-if="error" class="mt-1 block text-[11px] text-danger">{{ error }}</span>
    <span v-else-if="hint" class="mt-1 block text-[11px] text-ink-3">{{ hint }}</span>
  </label>
</template>
