<script setup lang="ts">
defineProps<{ text: string }>()
</script>

<template>
  <kbd
    class="inline-grid h-[18px] min-w-[18px] place-items-center rounded-[5px] border border-line bg-elevated px-1 font-mono text-[10px] leading-none text-ink-2 shadow-[0_1px_0_rgb(0_0_0/0.06)]"
  >
    {{ text }}
  </kbd>
</template>
