<script setup lang="ts">
/** 状态栏时钟：独立组件，避免每秒触发整个 StatusBar 重新渲染。 */
import { Clock } from '@lucide/vue'
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

import { locale } from '../lib/i18n'

const now = ref(new Date())
let timer = 0

function tick(): void {
  now.value = new Date()
}

/** 对齐到整秒边界再调度，秒数跳变更整齐。 */
function schedule(): void {
  window.clearTimeout(timer)
  timer = window.setTimeout(() => {
    tick()
    schedule()
  }, 1000 - (Date.now() % 1000))
}

function onVisibility(): void {
  if (document.visibilityState === 'visible') {
    tick()
    schedule()
  } else {
    window.clearTimeout(timer)
  }
}

onMounted(() => {
  schedule()
  document.addEventListener('visibilitychange', onVisibility)
})

onBeforeUnmount(() => {
  window.clearTimeout(timer)
  document.removeEventListener('visibilitychange', onVisibility)
})

const clock = computed(() =>
  now.value.toLocaleTimeString(locale.value === 'zh' ? 'zh-CN' : 'en-GB', { hour12: false }),
)
</script>

<template>
  <span class="nums flex items-center gap-1.5">
    <Clock class="size-3" />
    {{ clock }}
  </span>
</template>
