<script setup lang="ts">
import { computed } from 'vue'

import { Copy, FileText, HardDrive, Info, SearchCheck, X } from '@lucide/vue'

import { chmodBitOn, chmodPreview as buildChmodPreview, chmodToggle } from '../../../lib/fileStat'
import { t } from '../../../lib/i18n'
import type { DiskInfoItem } from '../../../lib/types'
import Btn from '../../ui/Btn.vue'
import IconBtn from '../../ui/IconBtn.vue'
import Skeleton from '../../ui/Skeleton.vue'
import Tip from '../../ui/Tip.vue'
import type { FileModal } from './modal'

defineProps<{
  modal: FileModal
  busy: boolean
  error: string
  statPath: string
  statRows: Array<{ key: string; label: string; value: string }>
  statLoading: boolean
  statRaw: string
  statHashing: boolean
  statHashWanted: boolean
  showChmod: boolean
  chmodBusy: boolean
  searchBusy: boolean
  searchHits: string[]
  searchDone: boolean
  disks: DiskInfoItem[]
  diskRaw: string
  diskLoading: boolean
  path: string
}>()

const promptValue = defineModel<string>('promptValue', { required: true })
const chmodMode = defineModel<string>('chmodMode', { required: true })
const searchKeyword = defineModel<string>('searchKeyword', { required: true })

const emit = defineEmits<{
  close: []
  runPrompt: []
  runConfirm: []
  applyChmod: []
  runSearch: []
  jumpToHit: [hit: string]
  copyStat: []
  hashStat: []
}>()

const chmodGroupTitles = computed(() => [t('files.chmodUser'), t('files.chmodGroup'), t('files.chmodPublic')])
const chmodPreview = computed(() => buildChmodPreview(chmodMode.value))
</script>

<template>
  <div v-if="modal" class="absolute inset-0 z-40 grid place-items-center bg-black/35 p-6" @click.self="emit('close')">
    <!-- 输入框弹窗 -->
    <div v-if="modal.kind === 'prompt'" class="w-[430px] rounded-lg border border-line bg-surface p-4 shadow-pop">
      <div class="mb-2.5 flex items-center gap-2">
        <span class="min-w-0 flex-1 text-[13px] font-medium text-ink">{{ modal.title }}</span>
        <IconBtn size="sm" :title="t('common.close')" @click="emit('close')"><X class="size-3.5" /></IconBtn>
      </div>
      <input
        v-model="promptValue"
        class="h-8 w-full rounded-md border border-line bg-app px-2.5 font-mono text-[12.5px] text-ink outline-none focus:border-accent/50"
        @keydown.enter="emit('runPrompt')"
        @keydown.esc="emit('close')"
      />
      <div v-if="modal.hint" class="mt-1.5 text-[11px] text-ink-3">{{ modal.hint }}</div>
      <div v-if="error" class="mt-1.5 text-[11.5px] text-danger">{{ error }}</div>
      <div class="mt-3.5 flex justify-end gap-2">
        <Btn variant="ghost" size="sm" @click="emit('close')">{{ t('files.cancel') }}</Btn>
        <Btn variant="primary" size="sm" :loading="busy" @click="emit('runPrompt')">{{ modal.confirmText }}</Btn>
      </div>
    </div>

    <!-- 确认弹窗 -->
    <div v-else-if="modal.kind === 'confirm'" class="w-[420px] rounded-lg border border-line bg-surface p-4 shadow-pop">
      <div class="mb-2 flex items-center gap-2">
        <span class="min-w-0 flex-1 text-[13px] font-medium text-ink">{{ modal.title }}</span>
        <IconBtn size="sm" :title="t('common.close')" @click="emit('close')"><X class="size-3.5" /></IconBtn>
      </div>
      <div class="text-[12.5px] text-ink-2">{{ modal.message }}</div>
      <div v-if="error" class="mt-1.5 text-[11.5px] text-danger">{{ error }}</div>
      <div class="mt-3.5 flex justify-end gap-2">
        <Btn variant="ghost" size="sm" @click="emit('close')">{{ t('files.cancel') }}</Btn>
        <Btn :variant="modal.danger ? 'danger' : 'primary'" size="sm" :loading="busy" @click="emit('runConfirm')">
          {{ modal.confirmText || t('files.delete') }}
        </Btn>
      </div>
    </div>

    <!-- 属性弹窗 -->
    <div v-else-if="modal.kind === 'stat'" class="flex max-h-[80%] w-[560px] flex-col rounded-lg border border-line bg-surface shadow-pop">
      <div class="flex h-9.5 shrink-0 items-center gap-2 border-b border-line px-4">
        <Info class="size-3.5 text-accent/80" />
        <span class="min-w-0 flex-1 truncate font-mono text-[12px]">{{ statPath }}</span>
        <Tip :label="t('files.statCopy')">
          <IconBtn size="sm" :disabled="!statRows.length" @click="emit('copyStat')"><Copy class="size-3.5" /></IconBtn>
        </Tip>
        <IconBtn size="sm" @click="emit('close')"><X class="size-3.5" /></IconBtn>
      </div>
      <div class="min-h-0 flex-1 overflow-y-auto p-4">
        <div v-if="statLoading" class="space-y-1.5">
          <Skeleton v-for="i in 8" :key="i" h="18px" />
        </div>
        <div v-else-if="error" class="text-[12px] text-danger">{{ error }}</div>
        <template v-else>
          <div class="space-y-1">
            <!-- FM14：中文标签 + 大小/权限格式化（Java FileInfoDialog 同款字段） -->
            <div v-for="r in statRows" :key="r.key" class="flex items-start gap-3 text-[12px]">
              <span class="w-28 shrink-0 text-ink-3">{{ r.label }}</span>
              <span class="min-w-0 flex-1 font-mono break-all text-ink">{{ r.value }}</span>
            </div>
            <div v-if="!statRows.length" class="text-[12px] text-ink-3">{{ t('files.statEmpty') }}</div>
          </div>
          <div
            v-if="statHashWanted"
            class="mt-3 flex flex-wrap items-center gap-2 rounded-md border border-line bg-app/60 px-2.5 py-2"
          >
            <Btn variant="outline" size="sm" :loading="statHashing" @click="emit('hashStat')">
              {{ statHashing ? t('files.statHashLoading') : t('files.statHash') }}
            </Btn>
            <span class="text-[11px] text-ink-3">{{ t('files.statHashHint') }}</span>
          </div>
          <div v-if="showChmod" class="mt-4 border-t border-line pt-3">
            <div class="mb-1.5 text-[11.5px] font-medium text-ink-2">{{ t('files.chmodTitle') }}</div>
            <!-- 八进制输入 + 应用（FM6：与下方三组勾选双向同步） -->
            <div class="flex items-center gap-2">
              <input
                v-model="chmodMode"
                maxlength="4"
                placeholder="644"
                class="h-7.5 w-20 rounded-md border border-line bg-app px-2 font-mono text-[12.5px] outline-none focus:border-accent/50"
              />
              <Btn variant="soft" size="sm" :loading="chmodBusy" :disabled="!/^0?[0-7]{3}$/.test(chmodMode)" @click="emit('applyChmod')">
                {{ t('files.apply') }}
              </Btn>
              <span class="text-[11px] text-ink-3">{{ t('files.chmodHint') }}</span>
            </div>
            <!-- 三组 rwx 勾选（对齐 Java PermissionDialog：所有者 / 用户组 / 公共） -->
            <div class="mt-2.5 space-y-1.5">
              <div
                v-for="(title, gi) in chmodGroupTitles"
                :key="title"
                class="flex items-center gap-3 rounded-md border border-line bg-app/50 px-2.5 py-1.5"
              >
                <span class="w-24 shrink-0 text-[11.5px] text-ink-2">{{ title }}</span>
                <label class="flex cursor-pointer items-center gap-1 text-[11.5px] text-ink-2">
                  <input
                    type="checkbox"
                    class="accent-accent"
                    :checked="chmodBitOn(chmodMode, gi, 4)"
                    @change="chmodMode = chmodToggle(chmodMode, gi, 4)"
                  />
                  {{ t('files.chmodR') }}
                </label>
                <label class="flex cursor-pointer items-center gap-1 text-[11.5px] text-ink-2">
                  <input
                    type="checkbox"
                    class="accent-accent"
                    :checked="chmodBitOn(chmodMode, gi, 2)"
                    @change="chmodMode = chmodToggle(chmodMode, gi, 2)"
                  />
                  {{ t('files.chmodW') }}
                </label>
                <label class="flex cursor-pointer items-center gap-1 text-[11.5px] text-ink-2">
                  <input
                    type="checkbox"
                    class="accent-accent"
                    :checked="chmodBitOn(chmodMode, gi, 1)"
                    @change="chmodMode = chmodToggle(chmodMode, gi, 1)"
                  />
                  {{ t('files.chmodX') }}
                </label>
              </div>
            </div>
            <div v-if="chmodPreview" class="mt-1.5 font-mono text-[11px] text-accent">{{ chmodPreview }}</div>
          </div>
          <details v-if="statRaw" class="mt-4">
            <summary class="cursor-pointer text-[11.5px] text-ink-3 hover:text-ink-2">{{ t('files.rawOutput') }}</summary>
            <pre class="mt-1.5 max-h-40 overflow-auto rounded-md bg-app p-2 font-mono text-[11px] text-ink-2">{{ statRaw }}</pre>
          </details>
        </template>
      </div>
    </div>

    <!-- 内容搜索弹窗 -->
    <div v-else-if="modal.kind === 'search'" class="flex max-h-[80%] w-[620px] flex-col rounded-lg border border-line bg-surface shadow-pop">
      <div class="flex h-9.5 shrink-0 items-center gap-2 border-b border-line px-4">
        <SearchCheck class="size-3.5 text-accent/80" />
        <span class="flex-1 text-[12.5px] font-medium">{{ t('files.searchTitle') }} · <span class="font-mono">{{ path }}</span></span>
        <IconBtn size="sm" @click="emit('close')"><X class="size-3.5" /></IconBtn>
      </div>
      <div class="flex shrink-0 items-center gap-2 border-b border-line p-3">
        <input
          v-model="searchKeyword"
          :placeholder="t('files.searchPlaceholder')"
          class="h-8 min-w-0 flex-1 rounded-md border border-line bg-app px-2.5 text-[12.5px] outline-none focus:border-accent/50"
          @keydown.enter="emit('runSearch')"
          @keydown.esc="emit('close')"
        />
        <Btn variant="primary" size="sm" :loading="searchBusy" :disabled="!searchKeyword.trim()" @click="emit('runSearch')">
          {{ t('files.searchBtn') }}
        </Btn>
      </div>
      <div class="min-h-0 flex-1 overflow-y-auto p-2">
        <div v-if="error" class="p-2 text-[12px] text-danger">{{ error }}</div>
        <div v-else-if="searchDone && searchHits.length === 0" class="grid place-items-center py-10 text-[12px] text-ink-3">
          {{ t('files.searchEmpty') }}
        </div>
        <button
          v-for="hit in searchHits"
          :key="hit"
          class="flex w-full items-center gap-2 rounded-md px-2 py-1 text-left font-mono text-[11.5px] text-ink-2 transition-colors hover:bg-hover hover:text-ink"
          @click="emit('jumpToHit', hit)"
        >
          <FileText class="size-3.5 shrink-0 text-info/70" />
          <span class="truncate">{{ hit }}</span>
        </button>
      </div>
    </div>

    <!-- 磁盘容量弹窗 -->
    <div v-else-if="modal.kind === 'disk'" class="flex max-h-[80%] w-[640px] flex-col rounded-lg border border-line bg-surface shadow-pop">
      <div class="flex h-9.5 shrink-0 items-center gap-2 border-b border-line px-4">
        <HardDrive class="size-3.5 text-accent/80" />
        <span class="flex-1 text-[12.5px] font-medium">{{ t('files.disk') }}</span>
        <IconBtn size="sm" @click="emit('close')"><X class="size-3.5" /></IconBtn>
      </div>
      <div class="min-h-0 flex-1 overflow-y-auto p-3">
        <div v-if="diskLoading" class="space-y-1.5">
          <Skeleton v-for="i in 5" :key="i" h="18px" />
        </div>
        <div v-else-if="error" class="text-[12px] text-danger">{{ error }}</div>
        <template v-else>
          <table class="w-full text-[12px]">
            <thead>
              <tr class="border-b border-line text-left text-[10.5px] tracking-[0.05em] text-ink-3 uppercase">
                <th class="py-1.5 pr-3 font-medium">{{ t('files.disk.device') }}</th>
                <th class="py-1.5 pr-3 font-medium">{{ t('files.disk.size') }}</th>
                <th class="py-1.5 pr-3 font-medium">{{ t('files.disk.used') }}</th>
                <th class="py-1.5 pr-3 font-medium">{{ t('files.disk.free') }}</th>
                <th class="py-1.5 pr-3 font-medium">{{ t('files.disk.percent') }}</th>
                <th class="py-1.5 font-medium">{{ t('files.disk.mount') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="d in disks" :key="d.device + (d.mount ?? '')" class="border-b border-line/50">
                <td class="py-1.5 pr-3 font-mono">{{ d.device }}</td>
                <td class="nums py-1.5 pr-3">{{ d.size || '—' }}</td>
                <td class="nums py-1.5 pr-3">{{ d.used || '—' }}</td>
                <td class="nums py-1.5 pr-3">{{ d.free || '—' }}</td>
                <td class="nums py-1.5 pr-3">{{ d.percent || '—' }}</td>
                <td class="truncate py-1.5 font-mono text-ink-2">{{ d.mount || '—' }}</td>
              </tr>
            </tbody>
          </table>
          <details v-if="diskRaw" class="mt-3">
            <summary class="cursor-pointer text-[11.5px] text-ink-3 hover:text-ink-2">{{ t('files.rawOutput') }}</summary>
            <pre class="mt-1.5 max-h-40 overflow-auto rounded-md bg-app p-2 font-mono text-[11px] text-ink-2">{{ diskRaw }}</pre>
          </details>
        </template>
      </div>
    </div>
  </div>
</template>
