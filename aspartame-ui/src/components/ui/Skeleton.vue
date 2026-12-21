<script setup lang="ts">
withDefaults(defineProps<{ w?: string; h?: string; rounded?: string }>(), {
  w: '100%',
  h: '12px',
  rounded: 'rounded-[5px]',
})
</script>

<template>
  <div class="skeleton" :class="rounded" :style="{ width: w, height: h }" />
</template>
