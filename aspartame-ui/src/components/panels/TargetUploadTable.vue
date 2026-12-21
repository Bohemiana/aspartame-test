<script setup lang="ts">
/**
 * 目标 WebShell 上传表：Agent / Webshell 生成器共用。
 *
 * 每个目标一行，一键上传；离线卡片禁用按钮。上传逻辑由父组件负责，
 * 这样 Agent 可以在每行独立生成随机密钥，Webshell 可以复用当前预览源码。
 */
import { Upload } from '@lucide/vue'

import { t } from '../../lib/i18n'
import type { ShellCard } from '../../lib/types'
import Badge from '../ui/Badge.vue'
import Btn from '../ui/Btn.vue'

const props = defineProps<{
  cards: ShellCard[]
  uploading?: string
  highlight?: string
}>()

defineEmits<{ upload: [card: ShellCard] }>()

function busy(card: ShellCard): boolean {
  return props.uploading === card.name
}
</script>

<template>
  <div class="overflow-hidden rounded-lg border border-line bg-app">
    <div class="overflow-x-auto">
      <table class="w-full min-w-[760px] border-collapse text-[11.5px]">
        <thead class="bg-surface">
          <tr class="text-left text-[11px] text-ink-3">
            <th class="border-b border-line px-3 py-1.5 font-medium">Webshell</th>
            <th class="border-b border-line px-3 py-1.5 font-medium">{{ t('common.type') }}</th>
            <th class="border-b border-line px-3 py-1.5 font-medium">{{ t('common.url') }}</th>
            <th class="border-b border-line px-3 py-1.5 font-medium">{{ t('common.directory') }}</th>
            <th class="border-b border-line px-3 py-1.5 font-medium">{{ t('common.status') }}</th>
            <th class="border-b border-line px-3 py-1.5 text-right font-medium">{{ t('common.action') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="card in cards"
            :key="card.id"
            class="odd:bg-app/40"
            :class="card.name === highlight ? 'bg-accent/5' : ''"
          >
            <td class="max-w-[180px] truncate border-b border-line/60 px-3 py-1.5 font-medium" :title="card.name">
              {{ card.name }}
            </td>
            <td class="border-b border-line/60 px-3 py-1.5">
              <Badge>{{ card.type || '?' }}</Badge>
            </td>
            <td class="max-w-[300px] truncate border-b border-line/60 px-3 py-1.5 font-mono text-[10.5px] text-ink-2" :title="card.url">
              {{ card.url }}
            </td>
            <td class="max-w-[180px] truncate border-b border-line/60 px-3 py-1.5 font-mono text-[10.5px] text-ink-3" :title="card.webshellDir">
              {{ card.webshellDir || t('common.auto') }}
            </td>
            <td class="border-b border-line/60 px-3 py-1.5">
              <Badge :tone="card.alive ? 'ok' : 'danger'">
                {{ card.alive ? t('common.online') : t('common.offline') }}
              </Badge>
            </td>
            <td class="border-b border-line/60 px-3 py-1.5 text-right">
              <Btn
                variant="soft"
                size="sm"
                :loading="busy(card)"
                :disabled="!card.alive || !!uploading"
                @click="$emit('upload', card)"
              >
                <Upload class="size-3" />{{ t('common.oneClickUpload') }}
              </Btn>
            </td>
          </tr>
          <tr v-if="cards.length === 0">
            <td colspan="6" class="px-3 py-5 text-center text-ink-3">{{ t('agent.noCards') }}</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
