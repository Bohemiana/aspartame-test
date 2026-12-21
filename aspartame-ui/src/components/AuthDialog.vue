<script setup lang="ts">
import { DialogContent, DialogOverlay, DialogPortal, DialogRoot, DialogTitle, VisuallyHidden } from 'reka-ui'
import { LogOut, ShieldCheck, X } from '@lucide/vue'
import { ref, watch } from 'vue'

import { useToast } from '../composables/useToast'
import { api } from '../lib/api'
import { t } from '../lib/i18n'
import { authAuthed, authOpen } from '../store'
import Btn from './ui/Btn.vue'
import Field from './ui/Field.vue'
import IconBtn from './ui/IconBtn.vue'

/**
 * 「登录与安全」对话框（master-plan §8.11）：修改密码 + 会话有效期 + 退出登录。
 * 仅在强制登录模式（authRequired）下由顶部栏的盾牌按钮打开。
 */

const toast = useToast()

const oldPassword = ref('')
const newPassword = ref('')
const confirmPassword = ref('')
const ttlHours = ref('12')
const busy = ref(false)

watch(authOpen, async (open) => {
  if (!open) return
  oldPassword.value = ''
  newPassword.value = ''
  confirmPassword.value = ''
  try {
    const s = await api.authStatus()
    ttlHours.value = String(s.ttlHours || 12)
  } catch {
    /* 状态取不到就保留默认值 */
  }
})

async function save(): Promise<void> {
  if (busy.value) return
  if (newPassword.value !== confirmPassword.value) {
    toast.err('两次输入的新密码不一致')
    return
  }
  const hours = Number(ttlHours.value)
  if (!Number.isInteger(hours) || hours < 1 || hours > 720) {
    toast.err('会话有效期需在 1–720 小时之间')
    return
  }
  busy.value = true
  try {
    const r = await api.authChangePassword(oldPassword.value, newPassword.value, hours)
    toast.ok('密码已更新', `${r.message}（会话有效期 ${r.ttlHours} 小时）`)
    authOpen.value = false
  } catch (e) {
    toast.err('修改失败', e instanceof Error ? e.message : String(e))
  } finally {
    busy.value = false
  }
}

async function logout(): Promise<void> {
  try {
    await api.authLogout()
  } catch {
    /* 会话已失效等场景：直接回登录页即可 */
  }
  authOpen.value = false
  authAuthed.value = false
}
</script>

<template>
  <DialogRoot v-model:open="authOpen">
    <DialogPortal>
      <DialogOverlay class="dialog-overlay" />
      <DialogContent
        class="dialog-content top-1/2 left-1/2 w-[440px] max-w-[calc(100vw-48px)] -translate-x-1/2 -translate-y-1/2 outline-none"
      >
        <div class="pop-in p-5">
          <VisuallyHidden><DialogTitle>登录与安全</DialogTitle></VisuallyHidden>
          <div class="mb-4 flex items-center gap-2">
            <ShieldCheck class="size-4 text-ink-3" />
            <h2 class="text-[14.5px] font-semibold">登录与安全</h2>
            <span class="text-[11.5px] text-ink-3">服务版密码登录已启用</span>
            <span class="flex-1" />
            <IconBtn size="sm" :title="t('common.close')" @click="authOpen = false"><X class="size-4" /></IconBtn>
          </div>

          <div class="space-y-3.5">
            <Field v-model="oldPassword" label="原密码" type="password" placeholder="当前登录密码" />
            <div class="grid grid-cols-2 gap-3.5">
              <Field v-model="newPassword" label="新密码" type="password" placeholder="至少 8 位" />
              <Field v-model="confirmPassword" label="确认新密码" type="password" placeholder="再输一次" />
            </div>
            <Field
              v-model="ttlHours"
              label="会话有效期（小时）"
              type="number"
              hint="1–720；修改后其他设备上的登录会立即失效"
            />
          </div>

          <div class="mt-5 flex items-center gap-2">
            <Btn variant="primary" :loading="busy" @click="save">保存新密码</Btn>
            <span class="flex-1" />
            <Btn variant="danger" @click="logout">
              <LogOut class="size-3.5" />退出登录
            </Btn>
            <Btn variant="ghost" @click="authOpen = false">关闭</Btn>
          </div>
        </div>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>
