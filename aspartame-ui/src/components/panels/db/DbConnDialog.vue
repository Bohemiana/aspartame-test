<script setup lang="ts">
/** 数据库连接编辑对话框（Stage 6）：5 驱动表单 + 测试连接 + 保存到本地库。 */
import { DialogContent, DialogOverlay, DialogPortal, DialogRoot, DialogTitle, VisuallyHidden } from 'reka-ui'
import { Database } from '@lucide/vue'
import { computed, reactive, ref, watch } from 'vue'

import { useDialogWindow } from '../../../composables/useMiniWindow'
import { useToast } from '../../../composables/useToast'
import { t } from '../../../lib/i18n'
import { api } from '../../../lib/api'
import type { DbConfig, DbConnection, DbTestResult } from '../../../lib/types'
import { selectedCard } from '../../../store'
import AppSelect from '../../ui/AppSelect.vue'
import Btn from '../../ui/Btn.vue'
import Field from '../../ui/Field.vue'
import WindowControls from '../../WindowControls.vue'

const open = defineModel<boolean>('open', { required: true })
const props = defineProps<{ editing: DbConnection | null }>()
const emit = defineEmits<{ (e: 'saved', conn: DbConnection): void }>()

const toast = useToast()

const DB_TYPES = [
  { value: 'mysql', label: 'MySQL', port: 3306 },
  { value: 'postgresql', label: 'PostgreSQL', port: 5432 },
  { value: 'sqlserver', label: 'SQL Server', port: 1433 },
  { value: 'oracle', label: 'Oracle', port: 1521 },
  { value: 'sqlite', label: 'SQLite', port: 0 },
]

function blank(): DbConnection {
  // DB18：默认名/主机对齐 Java ConnectionEditDialog（Localhost MySQL / localhost）
  return {
    id: 0,
    card: '',
    name: 'Localhost MySQL',
    type: 'mysql',
    host: 'localhost',
    port: 3306,
    database: '',
    username: 'root',
    password: '',
  }
}

const form = reactive<DbConnection>(blank())
const testing = ref(false)
const saving = ref(false)
const testRes = ref<DbTestResult | null>(null)
const error = ref('')
// DB18：密码显示切换（对齐 Java 的「显示」复选框）
const showPassword = ref(false)

const title = computed(() => (props.editing ? '编辑数据库连接' : '新建数据库连接'))

const win = useDialogWindow({
  id: 'db-conn-dialog',
  title: () => title.value,
  icon: Database,
  open,
  close: () => {
    open.value = false
  },
})
const { maximized, minimize: minimizeWindow, toggleMaximize, isRestoreOpen } = win

const isSqlite = computed(() => form.type === 'sqlite')
const isOracle = computed(() => form.type === 'oracle')
const isOracleSid = computed(() => isOracle.value && form.sid === true)
// DB24：Oracle 连接形态（服务名 / SID）
const oracleMode = computed({
  get: () => (isOracleSid.value ? 'sid' : 'service'),
  set: (v: string) => {
    form.sid = v === 'sid'
  },
})

watch(open, (v) => {
  if (!v) return
  // 从底部恢复条还原时保留正在编辑的表单。
  if (isRestoreOpen()) return
  testRes.value = null
  error.value = ''
  showPassword.value = false
  Object.assign(form, props.editing ? { ...props.editing } : blank())
})

watch(
  () => form.type,
  (t) => {
    const def = DB_TYPES.find((x) => x.value === t)
    if (def && def.port > 0) form.port = def.port
  },
)

function config(): DbConfig {
  return {
    type: form.type,
    host: form.host,
    port: form.port,
    database: form.database,
    username: form.username,
    password: form.password,
    sid: form.sid === true,
    // 必须与 DatabasePanel.cfgOf 保持一致（同一个 card）：测试和打开连接
    // 走同一条路，否则会出现“测试成功、打开失败”。
    card: selectedCard.value?.name ?? '',
  }
}

async function doTest(): Promise<void> {
  if (!selectedCard.value) {
    error.value = t('db.needCardHint')
    return
  }
  error.value = ''
  testing.value = true
  testRes.value = null
  try {
    testRes.value = await api.dbTest(config())
  } finally {
    testing.value = false
  }
}

async function save(): Promise<void> {
  error.value = ''
  if (!selectedCard.value) {
    error.value = t('db.needCardHint')
    return
  }
  if (!form.name.trim()) {
    error.value = '请填写连接名称'
    return
  }
  if (isSqlite.value && !form.database.trim()) {
    error.value = 'SQLite 请填写文件路径'
    return
  }
  if (!isSqlite.value && !form.host.trim()) {
    error.value = '请填写主机地址'
    return
  }
  // DB18：端口 1-65535 校验（对齐 Java「端口需在 1-65535 之间」）
  if (!isSqlite.value && (!Number.isFinite(form.port) || form.port < 1 || form.port > 65535)) {
    error.value = '端口需在 1-65535 之间'
    return
  }
  saving.value = true
  try {
    const saved: DbConnection = { ...form, card: selectedCard.value.name }
    const res = await api.dbConnectionSave(saved)
    if (!res.success) {
      error.value = res.message || '保存失败'
      return
    }
    toast.ok(props.editing ? '连接已更新' : '连接已保存', form.name)
    open.value = false
    emit('saved', saved)
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <DialogRoot v-model:open="open">
    <DialogPortal>
      <DialogOverlay class="dialog-overlay" />
      <DialogContent
        class="dialog-content top-1/2 left-1/2 flex max-h-[min(620px,calc(100vh-48px))] w-[520px] max-w-[calc(100vw-48px)] -translate-x-1/2 -translate-y-1/2 flex-col outline-none"
        :class="maximized && 'win-maximized'"
      >
        <div class="pop-in flex min-h-0 flex-1 flex-col">
          <div class="border-b border-line px-5 pt-4 pb-3">
            <VisuallyHidden><DialogTitle>{{ title }}</DialogTitle></VisuallyHidden>
            <div class="flex items-center gap-2">
              <h2 class="text-[14.5px] font-semibold">{{ title }}</h2>
              <span class="text-[11.5px] text-ink-3">{{ t('db.isolatedHint') }}</span>
              <span class="flex-1" />
              <WindowControls
                :maximized="maximized"
                @minimize="minimizeWindow"
                @maximize="toggleMaximize"
                @close="open = false"
              />
            </div>
          </div>

          <div class="min-h-0 flex-1 overflow-y-auto px-5 py-4">
            <div class="space-y-3.5">
              <div class="grid grid-cols-2 gap-3.5">
                <Field v-model="form.name" label="名称" placeholder="例如：生产主库" />
                <label class="block">
                  <span class="mb-1.5 block text-[11.5px] font-medium text-ink-2">类型</span>
                  <AppSelect
                    v-model="form.type"
                    :options="DB_TYPES.map((t) => ({ value: t.value, label: t.label }))"
                    class="h-8 w-full rounded-md border border-line bg-app px-2 text-[13px] text-ink outline-none focus:border-accent/50"
                  />
                </label>
              </div>

              <div v-if="!isSqlite" class="grid grid-cols-[1fr_110px] gap-3.5">
                <Field v-model="form.host" label="主机" placeholder="127.0.0.1" />
                <label class="block">
                  <span class="mb-1.5 block text-[11.5px] font-medium text-ink-2">端口</span>
                  <input
                    v-model.number="form.port"
                    type="number"
                    class="h-8 w-full rounded-md border border-line bg-app px-2.5 text-[13px] text-ink outline-none focus:border-accent/50 focus:bg-surface"
                  />
                </label>
              </div>

              <Field
                v-model="form.database"
                :label="isSqlite ? 'SQLite 文件路径' : isOracleSid ? 'SID' : '数据库'"
                :placeholder="isSqlite ? '/data/app.db（可 :memory:）' : 'database name'"
                :hint="isSqlite ? '留空字段 host/port/账号密码不生效' : ''"
              />

              <!-- DB24：Oracle 支持 SID / 服务名两种连接形态（对齐 Java thin @host:port:SID） -->
              <label v-if="isOracle" class="block">
                <span class="mb-1.5 block text-[11.5px] font-medium text-ink-2">Oracle 连接形态</span>
                <AppSelect
                  v-model="oracleMode"
                  :options="[{ value: 'service', label: '服务名（Service Name）' }, { value: 'sid', label: 'SID' }]"
                  class="h-8 w-full rounded-md border border-line bg-app px-2 text-[13px] text-ink outline-none focus:border-accent/50"
                />
              </label>

              <div v-if="!isSqlite" class="grid grid-cols-2 gap-3.5">
                <Field v-model="form.username" label="用户名" placeholder="root" />
                <label class="block">
                  <span class="mb-1.5 block text-[11.5px] font-medium text-ink-2">密码</span>
                  <div class="flex items-center gap-2">
                    <input
                      v-model="form.password"
                      :type="showPassword ? 'text' : 'password'"
                      placeholder="••••••"
                      class="h-8 w-full rounded-md border border-line bg-app px-2.5 text-[13px] text-ink outline-none focus:border-accent/50 focus:bg-surface"
                    />
                    <label class="flex shrink-0 items-center gap-1 text-[11px] text-ink-2">
                      <input v-model="showPassword" type="checkbox" class="accent-(--accent)" />
                      显示
                    </label>
                  </div>
                </label>
              </div>

              <div class="flex items-center gap-1.5 text-[11px] text-ink-3">
                <span class="size-1.5 shrink-0 rounded-full" :class="selectedCard ? 'bg-ok' : 'bg-warn'" />
                <span v-if="selectedCard" class="truncate">{{ t('db.shellScope', { name: selectedCard.name }) }}</span>
                <span v-else class="text-warn">{{ t('db.needCardHint') }}</span>
              </div>

              <div
                v-if="testRes"
                class="rounded-md border px-3 py-2 text-[11.5px] break-all"
                :class="
                  testRes.success
                    ? 'border-ok/40 bg-ok/8 text-ok'
                    : 'border-danger/40 bg-danger/8 text-danger'
                "
              >
                {{ testRes.message }}
                <span v-if="testRes.driver" class="text-ink-3"> · {{ testRes.driver }}</span>
              </div>
              <p v-if="error" class="text-[11.5px] text-danger">{{ error }}</p>
            </div>
          </div>

          <div class="flex items-center gap-2 border-t border-line px-5 py-3">
            <Btn variant="outline" size="sm" :loading="testing" @click="doTest">测试连接</Btn>
            <span class="flex-1" />
            <Btn variant="ghost" size="sm" @click="open = false">取消</Btn>
            <Btn variant="primary" size="sm" :loading="saving" @click="save">保存</Btn>
          </div>
        </div>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>
