<script setup lang="ts">
/**
 * 关于对话框（GL5；对齐 Java `view/dialog/AboutDialog.java`）：
 * 图标 / 名称 / 版本 / 简介 / 功能清单 / 版权 + Go 版补充的真实构建信息（/api/version）。
 * 入口：顶栏「关于」按钮 + 命令面板（Java 入口为 main.fxml 的「关于」按钮）。
 */
import { X } from '@lucide/vue'
import { DialogContent, DialogOverlay, DialogPortal, DialogRoot, DialogTitle, VisuallyHidden } from 'reka-ui'
import { computed, onMounted, ref } from 'vue'

import { useToast } from '../composables/useToast'
import { api } from '../lib/api'
import { t } from '../lib/i18n'
import type { VersionInfo } from '../lib/types'
import { aboutOpen } from '../store'
import Btn from './ui/Btn.vue'
import IconBtn from './ui/IconBtn.vue'

const toast = useToast()
const build = ref<VersionInfo | null>(null)

onMounted(async () => {
  build.value = await api.version()
})

const features = computed(() => t('about.features').split('\n'))

const buildLine = computed(() => {
  const b = build.value
  if (!b) return ''
  return [`v${b.version}`, b.commit && `commit ${b.commit}`, b.date, `${b.go} · ${b.os}/${b.arch}`]
    .filter(Boolean)
    .join(' · ')
})

function copyBuild(): void {
  if (!buildLine.value) return
  void navigator.clipboard.writeText(`Aspartame ${buildLine.value}`).then(() => toast.ok(t('about.copied')))
}
</script>

<template>
  <DialogRoot v-model:open="aboutOpen">
    <DialogPortal>
      <DialogOverlay class="dialog-overlay" />
      <DialogContent
        class="dialog-content top-1/2 left-1/2 flex max-h-[min(580px,calc(100vh-48px))] w-[450px] max-w-[calc(100vw-48px)] -translate-x-1/2 -translate-y-1/2 flex-col outline-none"
      >
        <div class="pop-in flex flex-col px-6 py-5">
          <VisuallyHidden><DialogTitle>{{ t('about.title') }}</DialogTitle></VisuallyHidden>
          <div class="mb-1 flex justify-end">
            <IconBtn size="sm" :title="t('common.close')" @click="aboutOpen = false"><X class="size-4" /></IconBtn>
          </div>

          <!-- 图标 + 名称 + 版本（对齐 Java：64px 图标、24px 级粗体名称、灰色版本行） -->
          <div class="flex flex-col items-center text-center">
            <img src="/favicon.svg" alt="" class="size-16" />
            <h2 class="mt-3 text-[20px] font-bold tracking-[-0.01em] text-ink">Aspartame</h2>
            <p class="mt-0.5 text-[11.5px] text-ink-3">{{ t('about.tagline') }}</p>
            <p class="mt-1 text-[13px] text-ink-2">
              {{ t('about.version') }}:
              <span class="font-mono">{{ build ? `v${build.version}` : '—' }}</span>
            </p>
          </div>

          <div class="my-3.5 h-px bg-line" />

          <p class="text-center text-[12.5px] leading-[1.7] text-ink-2">{{ t('about.desc') }}</p>

          <!-- 功能清单（对齐 Java featuresBox：浅底卡片 + 标题 + 列表） -->
          <div class="mt-3.5 rounded-lg border border-line bg-app p-3.5">
            <p class="mb-1.5 text-[12.5px] font-semibold text-ink">{{ t('about.featuresTitle') }}</p>
            <p class="text-[11.5px] leading-[1.9] whitespace-pre-line text-ink-2">{{ features.join('\n') }}</p>
          </div>

          <div class="my-3.5 h-px bg-line" />

          <!-- Go 版补充：真实构建信息（排障取证 / 对照 Java 版） -->
          <p class="text-center font-mono text-[10.5px] leading-[1.8] text-ink-3">
            {{ buildLine || t('common.loading') }}
          </p>
          <p class="mt-1 text-center text-[10.5px] text-ink-3">{{ t('about.copyright') }}</p>

          <div class="mt-4 flex items-center justify-center gap-2">
            <Btn variant="outline" size="sm" :disabled="!buildLine" @click="copyBuild">
              {{ t('about.copyBuild') }}
            </Btn>
            <Btn variant="primary" size="sm" @click="aboutOpen = false">{{ t('common.close') }}</Btn>
          </div>
        </div>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>
