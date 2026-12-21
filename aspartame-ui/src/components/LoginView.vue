<script setup lang="ts">
import { LoaderCircle, LockKeyhole } from '@lucide/vue'
import { onBeforeUnmount, onMounted, ref } from 'vue'

import { api } from '../lib/api'
import { authAuthed, authRequired } from '../store'

/**
 * 登录页（master-plan §8.11）：仅服务版「绑非回环 / --force-login」时出现。
 * 密码来源：服务器终端首次启动打印的随机密码，或 ASPARTAME_PASSWORD；
 * 改密码在登录后的右上角「登录与安全」里做。
 */

const password = ref('')
const busy = ref(false)
const error = ref('')

/** 登录页同样屏蔽浏览器 / WebView 默认右键菜单（另存为 / 打印等），输入框保留原生复制粘贴。 */
function onContextMenu(ev: MouseEvent): void {
  const el = ev.target as HTMLElement | null
  if (el?.closest('input, textarea, [contenteditable="true"], [contenteditable=""]')) return
  ev.preventDefault()
}

onMounted(() => window.addEventListener('contextmenu', onContextMenu))
onBeforeUnmount(() => window.removeEventListener('contextmenu', onContextMenu))

async function submit(): Promise<void> {
  if (busy.value || !password.value) return
  busy.value = true
  error.value = ''
  try {
    await api.authLogin(password.value)
    password.value = ''
    authRequired.value = true
    authAuthed.value = true
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="grid h-screen place-items-center bg-app px-6">
    <div class="pop-in w-[380px] max-w-full rounded-xl border border-line bg-surface p-6 shadow-[0_12px_40px_rgb(0_0_0/0.25)]">
      <div class="mb-5 flex items-center gap-2.5">
        <div
          class="grid size-9 place-items-center rounded-[10px] bg-accent text-[15px] font-bold text-accent-ink shadow-[0_1px_2px_rgb(0_0_0/0.2)]"
        >
          A
        </div>
        <div>
          <div class="text-[15px] font-semibold tracking-[-0.01em]">Aspartame</div>
          <div class="text-[11.5px] text-ink-3">服务版 · 需要登录（密码保护）</div>
        </div>
      </div>

      <form class="space-y-3" @submit.prevent="submit">
        <label class="block">
          <span class="mb-1.5 flex items-center gap-1.5 text-[11.5px] font-medium text-ink-2">
            <LockKeyhole class="size-3.5" />登录密码
          </span>
          <input
            v-model="password"
            type="password"
            autofocus
            autocomplete="current-password"
            class="h-9 w-full rounded-md border border-line bg-app px-2.5 text-[13px] text-ink transition-colors outline-none placeholder:text-ink-3 focus:border-accent/50 focus:bg-surface"
            placeholder="服务器终端首次启动时打印的密码"
          />
        </label>
        <button
          type="submit"
          class="inline-flex h-9 w-full items-center justify-center gap-2 rounded-md bg-accent text-[13px] font-medium text-accent-ink shadow-[0_1px_2px_rgb(0_0_0/0.18)] transition-[background-color,transform] duration-100 hover:bg-accent-hover active:scale-[0.98] disabled:pointer-events-none disabled:opacity-45"
          :disabled="busy || !password"
        >
          <LoaderCircle v-if="busy" class="size-3.5 anim-spin" />
          {{ busy ? '登录中…' : '登录' }}
        </button>
      </form>

      <p
        v-if="error"
        class="mt-3 rounded-md border border-danger/30 bg-danger/10 px-2.5 py-1.5 text-[11.5px] text-danger"
      >
        {{ error }}
      </p>

      <p class="mt-4 text-[11px] leading-relaxed text-ink-3">
        密码忘了？在服务器上执行
        <code class="rounded bg-hover px-1 py-px font-mono">aspartame serve --reset-password</code>
        重新初始化（可先设环境变量 <code class="rounded bg-hover px-1 py-px font-mono">ASPARTAME_PASSWORD</code> 指定新密码）。
      </p>
    </div>
  </div>
</template>
