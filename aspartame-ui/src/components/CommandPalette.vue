<script setup lang="ts">
import {
  Copy,
  CornerDownLeft,
  Crosshair,
  Database,
  Flame,
  FolderOpen,
  Info,
  Key,
  KeyRound,
  Moon,
  Package,
  Plus,
  RotateCw,
  Search,
  Server,
  Settings2,
  Sun,
  Terminal,
  Trash2,
  KeySquare,
  X,
} from '@lucide/vue'
import {
  DialogContent,
  DialogOverlay,
  DialogPortal,
  DialogRoot,
  DialogTitle,
  VisuallyHidden,
} from 'reka-ui'
import { computed, nextTick, ref, watch } from 'vue'

import { useConnect } from '../composables/useConnection'
import { useTheme } from '../composables/useTheme'
import { useToast } from '../composables/useToast'
import { t } from '../lib/i18n'
import type { TabKey } from '../lib/types'
import {
  aboutOpen,
  connections,
  loadConnections,
  online,
  openCardDialog,
  paletteOpen,
  selected,
  settingsOpen,
  syncOpen,
  tab,
} from '../store'
import IconBtn from './ui/IconBtn.vue'
import Kbd from './ui/Kbd.vue'

interface Cmd {
  id: string
  group: string
  label: string
  hint?: string
  keywords?: string
  icon: unknown
  run: () => void
}

const toast = useToast()
const { connect: connectTo } = useConnect()
const { theme, toggle } = useTheme()

const query = ref('')
const active = ref(0)
const inputRef = ref<HTMLInputElement | null>(null)

// 已知非 Windows 目标不提供Potato 提权入口（与页签过滤保持一致）。
const isKnownNonWindows = computed(() =>
  /linux|unix|darwin|macos|bsd|aix|solaris/i.test(selected.value?.os ?? ''),
)

const commands = computed<Cmd[]>(() => {
  const navAll: { key: TabKey; label: string; icon: unknown }[] = [
    { key: 'files', label: t('palette.nav.files'), icon: FolderOpen },
    { key: 'terminal', label: t('palette.nav.terminal'), icon: Terminal },
    { key: 'database', label: t('palette.nav.database'), icon: Database },
    { key: 'privesc', label: t('palette.nav.privesc'), icon: KeyRound },
    { key: 'potato', label: t('palette.nav.potato'), icon: Flame },
    { key: 'toolbox', label: t('palette.nav.toolbox'), icon: Package },
    { key: 'collect', label: t('tab.collect'), icon: KeySquare },
    { key: 'creds', label: t('tab.creds'), icon: Key },
    { key: 'attack', label: t('tab.attack'), icon: Crosshair },
  ]
  const nav = navAll.filter(
    (n) =>
      (n.key !== 'potato' && n.key !== 'creds' && n.key !== 'attack') ||
      !isKnownNonWindows.value,
  )
  return [
    ...nav.map((n) => ({
      id: `nav-${n.key}`,
      group: t('palette.group.pages'),
      label: n.label,
      hint: `⌘${nav.indexOf(n) + 1}`,
      keywords: `page tab ${n.key}`,
      icon: n.icon,
      run: () => {
        tab.value = n.key
      },
    })),
    ...connections.value.map((c) => ({
      id: `conn-${c.id}`,
      group: t('palette.group.connections'),
      label: c.name,
      hint: `${c.type} · ${c.latencyMs}ms`,
      keywords: `${c.url} ${c.group} ${c.type}`,
      icon: Server,
      run: () => {
        void connectTo(c, 'files')
      },
    })),
    {
      id: 'act-new',
      group: t('palette.group.actions'),
      label: t('palette.act.new'),
      hint: '⌘N',
      icon: Plus,
      run: () => openCardDialog(),
    },
    {
      id: 'act-sync',
      group: t('palette.group.actions'),
      label: t('palette.act.sync'),
      hint: t('palette.act.syncHint'),
      icon: RotateCw,
      run: () => {
        syncOpen.value = true
      },
    },
    {
      id: 'act-settings',
      group: t('palette.group.actions'),
      label: t('palette.act.settings'),
      hint: t('palette.act.settingsHint'),
      keywords: 'settings proxy zoom 设置 代理 缩放',
      icon: Settings2,
      run: () => {
        settingsOpen.value = true
      },
    },
    {
      id: 'act-about',
      group: t('palette.group.actions'),
      label: t('palette.act.about'),
      hint: t('palette.act.aboutHint'),
      keywords: 'about version build 关于 版本 构建',
      icon: Info,
      run: () => {
        aboutOpen.value = true
      },
    },
    {
      id: 'act-refresh',
      group: t('palette.group.actions'),
      label: t('palette.act.refresh'),
      hint: '⌘R',
      icon: RotateCw,
      run: () => {
        void loadConnections().then(() =>
          toast.ok(t('palette.toast.refreshed'), t('palette.toast.refreshedBody', { n: connections.value.length })),
        )
      },
    },
    {
      id: 'act-theme',
      group: t('palette.group.actions'),
      label: theme.value === 'dark' ? t('palette.act.themeToLight') : t('palette.act.themeToDark'),
      icon: theme.value === 'dark' ? Sun : Moon,
      run: () => toggle(),
    },
    {
      id: 'act-copy',
      group: t('palette.group.actions'),
      label: t('palette.act.copyUrl'),
      icon: Copy,
      run: () => {
        const c = selected.value
        if (!c) return toast.info(t('palette.toast.noSelection'))
        void navigator.clipboard.writeText(c.url).then(() => toast.ok(t('sidebar.toast.urlCopied'), c.url))
      },
    },
    {
      id: 'act-clear',
      group: t('palette.group.actions'),
      label: t('palette.act.clearTerm'),
      icon: Trash2,
      run: () => {
        window.dispatchEvent(new CustomEvent('term:clear'))
      },
    },
  ]
})

const results = computed(() => {
  const q = query.value.trim().toLowerCase()
  if (!q) return commands.value
  return commands.value
    .map((c) => {
      const hay = `${c.label} ${c.keywords ?? ''} ${c.hint ?? ''}`.toLowerCase()
      const idx = hay.indexOf(q)
      const score = idx < 0 ? 9999 : idx
      return { c, score }
    })
    .filter((x) => x.score < 9999)
    .sort((a, b) => a.score - b.score)
    .map((x) => x.c)
})

const groupedResults = computed(() => {
  const out: { name: string; items: Cmd[] }[] = []
  for (const c of results.value) {
    const g = out.find((x) => x.name === c.group)
    if (g) g.items.push(c)
    else out.push({ name: c.group, items: [c] })
  }
  return out
})

const flat = computed(() => groupedResults.value.flatMap((g) => g.items))

watch(query, () => (active.value = 0))

watch(paletteOpen, (open) => {
  if (open) {
    query.value = ''
    active.value = 0
    void nextTick(() => inputRef.value?.focus())
  }
})

function move(delta: number): void {
  const n = flat.value.length
  if (n === 0) return
  active.value = (active.value + delta + n) % n
}

function runActive(): void {
  const item = flat.value[active.value]
  if (!item) return
  paletteOpen.value = false
  item.run()
}

function onKeydown(e: KeyboardEvent): void {
  if (e.key === 'ArrowDown') {
    e.preventDefault()
    move(1)
  } else if (e.key === 'ArrowUp') {
    e.preventDefault()
    move(-1)
  } else if (e.key === 'Enter') {
    e.preventDefault()
    runActive()
  }
}

/** 把命中的片段高亮出来（返回 [前, 命中, 后]） */
function segments(label: string): [string, string, string] {
  const q = query.value.trim()
  if (!q) return [label, '', '']
  const i = label.toLowerCase().indexOf(q.toLowerCase())
  if (i < 0) return [label, '', '']
  return [label.slice(0, i), label.slice(i, i + q.length), label.slice(i + q.length)]
}

function globalIndexOf(item: Cmd): number {
  return flat.value.findIndex((x) => x.id === item.id)
}
</script>

<template>
  <DialogRoot v-model:open="paletteOpen">
    <DialogPortal>
      <DialogOverlay class="dialog-overlay" />
      <DialogContent
        class="command-palette fixed top-[16%] left-1/2 z-[71] flex w-[580px] max-w-[calc(100vw-48px)] -translate-x-1/2 flex-col outline-none"
        @keydown="onKeydown"
      >
        <div class="flex min-h-0 flex-1 flex-col overflow-hidden rounded-xl border border-line bg-elevated shadow-pop pop-in">
          <VisuallyHidden><DialogTitle>{{ t('palette.title') }}</DialogTitle></VisuallyHidden>

          <!-- 搜索行 -->
          <div class="flex items-center gap-2.5 border-b border-line px-3.5">
            <Search class="size-4 shrink-0 text-ink-3" />
            <input
              ref="inputRef"
              v-model="query"
              :placeholder="t('palette.placeholder')"
              class="h-11 flex-1 bg-transparent text-[13.5px] text-ink outline-none placeholder:text-ink-3"
            />
            <Kbd text="ESC" />
            <IconBtn size="sm" :title="t('palette.close')" @click="paletteOpen = false"><X class="size-4" /></IconBtn>
          </div>

          <!-- 结果 -->
          <div class="min-h-0 max-h-[368px] flex-1 overflow-y-auto p-1.5">
            <template v-for="g in groupedResults" :key="g.name">
              <div class="menu-label">{{ g.name }}</div>
              <button
                v-for="item in g.items"
                :key="item.id"
                class="menu-item w-full text-left"
                :data-highlighted="globalIndexOf(item) === active ? '' : undefined"
                @mousemove="active = globalIndexOf(item)"
                @click="
                  () => {
                    paletteOpen = false
                    item.run()
                  }
                "
              >
                <component :is="item.icon" class="size-3.5 shrink-0 opacity-80" />
                <span class="min-w-0 flex-1 truncate">
                  <template v-for="(seg, i) in [segments(item.label)]" :key="i">
                    <span>{{ seg[0] }}</span>
                    <span v-if="seg[1]" class="font-medium text-accent">{{ seg[1] }}</span>
                    <span>{{ seg[2] }}</span>
                  </template>
                </span>
                <span v-if="item.hint" class="shrink-0 font-mono text-[10.5px] text-ink-3">
                  {{ item.hint }}
                </span>
              </button>
            </template>

            <div v-if="flat.length === 0" class="flex flex-col items-center gap-1 py-10">
              <Search class="size-4 text-ink-3" />
              <div class="text-[12px] text-ink-2">{{ t('palette.empty', { q: query }) }}</div>
              <div class="text-[11px] text-ink-3">{{ t('palette.emptyHint') }}</div>
            </div>
          </div>

          <!-- 底部提示 -->
          <div class="flex items-center gap-3 border-t border-line px-3.5 py-2 text-[11px] text-ink-3">
            <span class="flex items-center gap-1"><Kbd text="↑↓" /> {{ t('palette.select') }}</span>
            <span class="flex items-center gap-1"><CornerDownLeft class="size-3" /> {{ t('palette.open') }}</span>
            <span class="flex items-center gap-1"><Kbd text="ESC" /> {{ t('palette.close') }}</span>
            <span class="flex-1" />
            <span class="nums">
              {{ t('palette.items', { n: flat.length }) }}
              <template v-if="!online"> {{ t('palette.offline') }}</template>
            </span>
          </div>
        </div>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>
