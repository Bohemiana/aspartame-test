<script setup lang="ts">
import { Maximize2, Minimize2, Minus, X } from '@lucide/vue'

import { t } from '../lib/i18n'
import IconBtn from './ui/IconBtn.vue'

defineProps<{ maximized: boolean }>()
const emit = defineEmits<{ minimize: []; maximize: []; close: [] }>()
</script>

<template>
  <div class="flex shrink-0 items-center gap-0.5">
    <IconBtn size="sm" :title="t('window.minimise')" @click="emit('minimize')">
      <Minus class="size-3.5" />
    </IconBtn>
    <IconBtn size="sm" :title="t('window.maximise')" @click="emit('maximize')">
      <Minimize2 v-if="maximized" class="size-3.5" />
      <Maximize2 v-else class="size-3.5" />
    </IconBtn>
    <IconBtn size="sm" :title="t('window.close')" @click="emit('close')">
      <X class="size-3.5" />
    </IconBtn>
  </div>
</template>
