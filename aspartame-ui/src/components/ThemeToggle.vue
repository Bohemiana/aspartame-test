<script setup lang="ts">
import { AnimatePresence, motion } from 'motion-v'

import { useHotkey } from '../composables/useHotkeys'
import { useTheme } from '../composables/useTheme'
import { t } from '../lib/i18n'
import IconBtn from './ui/IconBtn.vue'
import Tip from './ui/Tip.vue'
import { Moon, Sun } from '@lucide/vue'

const { theme, toggle } = useTheme()

// GL8：注册提示里承诺的快捷键（⌘⇧L 切主题）
useHotkey('mod+shift+l', () => toggle())
</script>

<template>
  <Tip :label="theme === 'dark' ? t('theme.toLight') : t('theme.toDark')">
    <IconBtn @click="toggle">
      <AnimatePresence mode="popLayout" :initial="false">
        <motion.span
          :key="theme"
          class="grid place-items-center"
          :initial="{ opacity: 0, rotate: -70, scale: 0.6 }"
          :animate="{ opacity: 1, rotate: 0, scale: 1 }"
          :exit="{ opacity: 0, rotate: 70, scale: 0.6 }"
          :transition="{ duration: 0.22, ease: [0.32, 0.72, 0, 1] }"
        >
          <Sun v-if="theme === 'dark'" class="size-4" />
          <Moon v-else class="size-4" />
        </motion.span>
      </AnimatePresence>
    </IconBtn>
  </Tip>
</template>
