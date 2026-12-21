<script setup lang="ts">
import { SwitchRoot, SwitchThumb } from 'reka-ui'

const model = defineModel<boolean>({ default: false })
</script>

<template>
  <SwitchRoot
    v-model="model"
    class="relative h-[18px] w-[32px] shrink-0 rounded-full border border-line bg-app transition-colors duration-150 data-[state=checked]:border-accent/40 data-[state=checked]:bg-accent"
  >
    <SwitchThumb
      class="block size-3 rounded-full bg-ink-3 shadow-sm transition-transform duration-150 ease-out will-change-transform data-[state=checked]:translate-x-[15px] data-[state=checked]:bg-accent-ink data-[state=unchecked]:translate-x-[2px]"
    />
  </SwitchRoot>
</template>
