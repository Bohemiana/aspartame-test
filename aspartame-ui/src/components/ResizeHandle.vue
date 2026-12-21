<script setup lang="ts">
import { onBeforeUnmount } from 'vue'

const emit = defineEmits<{ resize: [delta: number] }>()

let lastX = 0
let dragging = false

function onMove(e: PointerEvent): void {
  if (!dragging) return
  emit('resize', e.clientX - lastX)
  lastX = e.clientX
  document.body.style.cursor = 'col-resize'
}

function onUp(): void {
  dragging = false
  document.body.style.cursor = ''
  window.removeEventListener('pointermove', onMove)
  window.removeEventListener('pointerup', onUp)
}

function onDown(e: PointerEvent): void {
  dragging = true
  lastX = e.clientX
  window.addEventListener('pointermove', onMove)
  window.addEventListener('pointerup', onUp)
}

onBeforeUnmount(onUp)
</script>

<template>
  <div class="group relative z-10 -mx-px w-px shrink-0 cursor-col-resize">
    <div class="absolute inset-y-0 -right-1 -left-1" @pointerdown="onDown" />
    <div
      class="absolute inset-y-0 left-0 w-px bg-transparent transition-colors duration-150 group-hover:bg-accent/70"
      :class="{ 'bg-accent/70': dragging }"
    />
  </div>
</template>
