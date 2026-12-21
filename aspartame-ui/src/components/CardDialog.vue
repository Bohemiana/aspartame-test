<script setup lang="ts">
import { DialogContent, DialogOverlay, DialogPortal, DialogRoot, DialogTitle, VisuallyHidden } from 'reka-ui'
import { FileCode2 } from '@lucide/vue'
import { computed, reactive, ref, watch } from 'vue'

import { useConnect } from '../composables/useConnection'
import { confirmAction } from '../composables/useConfirm'
import { useDialogWindow } from '../composables/useMiniWindow'
import { useToast } from '../composables/useToast'
import { api } from '../lib/api'
import { t } from '../lib/i18n'
import type { EncryptorList, ProxyTemplate, RSAKeyBrief, ShellCard, TestResult } from '../lib/types'
import { cardDialogEditing, cardDialogOpen, connections, loadConnections, refreshCreatedCard } from '../store'
import AppSelect from './ui/AppSelect.vue'
import Btn from './ui/Btn.vue'
import Field from './ui/Field.vue'
import Toggle from './ui/Toggle.vue'
import WindowControls from './WindowControls.vue'

/**
 * 卡片编辑对话框（Stage 3）：全字段 + 联动。
 *  - 加密器列表来自 /api/encryptors（按类型切换，含 ECDH/MAGIC 隧道协议）；
 *  - encryptor=RSA → RSA 密钥下拉（可现场生成/删除）；encryptor∈{ECDH,MAGIC} → HMAC 密钥输入；
 *  - 代理：开关 + 模板下拉（选模板回填字段）+ 手动字段；
 *  - 「测试连接」先保存再出网探测（POST /api/test 按 name 查库）。
 */

const toast = useToast()
const { connect: connectTo } = useConnect()

const TYPES = ['PHP', 'JSP', 'ASPX', 'ASHX', 'ASMX', 'ASP']
const CHARSETS = ['UTF-8', 'GBK', 'GB2312', 'Big5', 'ISO-8859-1', 'Windows-1252']

const form = reactive({
  name: '',
  url: 'http://',
  password: '',
  type: 'PHP',
  remark: '',
  charset: 'UTF-8',
  encryptor: 'None',
  group: '',
  customHeader: '',
  webshellDir: '',
  useProxy: false,
  proxyTemplateName: '',
  proxyHost: '',
  proxyPort: '',
  proxyUsername: '',
  proxyPassword: '',
  rsaKeyId: '',
  hmacKeyBase64: '',
  magicPrimeHex: '',
  magicRootHex: '',
  magicRootPath: '',
})

const encryptors = ref<EncryptorList['languages']>({})
const rsaKeys = ref<RSAKeyBrief[]>([])
const templates = ref<ProxyTemplate[]>([])
const busy = ref(false)
const testing = ref(false)
const error = ref('')
const testResult = ref<TestResult | null>(null)
/** 测试连接探测到的真实 OS；保存时写回卡片，避免新卡 os 为空导致后续误用 Linux 命令。 */
const detectedOS = ref('')
watch([() => form.url, () => form.type, () => form.password, () => form.encryptor], () => {
  detectedOS.value = ''
})
const newKeyName = ref('')

const editing = computed(() => cardDialogEditing.value !== null)
const title = computed(() => t(editing.value ? 'card.editTitle' : 'card.addTitle'))
const cardTab = ref<'basic' | 'advanced'>('basic')

const win = useDialogWindow({
  id: 'card-dialog',
  title: () => title.value,
  icon: FileCode2,
  open: cardDialogOpen,
  close: () => {
    cardDialogOpen.value = false
  },
})
const { maximized, minimize: minimizeWindow, toggleMaximize, isRestoreOpen } = win

watch(cardDialogOpen, (open) => {
  if (open && !isRestoreOpen()) cardTab.value = 'basic'
})

/**
 * 当前类型可用的加密器：直接来自生成矩阵（/api/encryptors 已按能生成的组合下发），
 * 只有能生成出来的协议才会出现在连接选项里。编辑历史卡片时保留不在矩阵里的旧值。
 */
const encryptorOptions = computed(() => {
  const list = encryptors.value[form.type.toUpperCase()] ?? []
  const out = [...list]
  if (editing.value && form.encryptor && !out.includes(form.encryptor)) out.push(form.encryptor)
  return out
})
const typeOptions = computed(() => TYPES.map((v) => ({ value: v, label: v })))
const charsetOptions = computed(() => {
  const list = [...CHARSETS]
  if (form.charset && !list.includes(form.charset)) list.push(form.charset)
  return list.map((v) => ({ value: v, label: v }))
})
const encryptorSelectOptions = computed(() => encryptorOptions.value.map((v) => ({ value: v, label: v })))
const proxyTemplateOptions = computed(() => [
  { value: '', label: t('card.manualFill') },
  ...templates.value.map((pt) => ({ value: pt.name, label: pt.name })),
])
const rsaKeyOptions = computed(() => [
  { value: '', label: t('card.notSelected') },
  ...rsaKeys.value.map((k) => ({ value: k.name, label: `${k.name} · ${k.createTime}` })),
])

// 大小写/历史值都要能出现密钥框：加密器写成 ecdh/ECDH 都得显示，否则用户没地方补 key
const isMagicLike = computed(() => {
  const enc = form.encryptor.trim().toUpperCase()
  return enc === 'MAGIC' || enc === 'MAGIC_XOR'
})
const needHMAC = computed(() => {
  const enc = form.encryptor.trim().toUpperCase()
  return enc === 'ECDH' || isMagicLike.value
})
// DH 素数 p 只对 PHP/JSP(JSPX) 的 MAGIC/MAGIC_XOR 需要；ASP 已改 X25519、
// C# 三兄弟已改 CNG P-256（生成结果恒无 primeHex），其余语言不显示该字段。
const needMagicPrime = computed(
  () => isMagicLike.value && ['PHP', 'JSP', 'JSPX'].includes(form.type.toUpperCase()),
)
const needRSA = computed(() => form.encryptor.toUpperCase() === 'RSA')

/**
 * SH8：密码行显隐规则（对齐 Java ShellEditDialog.updatePasswordVisibility）：
 * FORM_POST（PHP/JSP + 空/None、PHP 的 eval）或 XOR 加密器需要密码；
 * XOR 时标签改「XOR密码」+ 专属提示，隐藏时不清空已填内容。
 */
const isXOR = computed(() => form.encryptor.toUpperCase() === 'XOR')
// PHP 的 eval = 传统密码 eval（@eval($_POST[password])），需要填 $_POST 字段名。
const isPHPFormEval = computed(
  () => form.type.toUpperCase() === 'PHP' && form.encryptor.trim().toLowerCase() === 'eval',
)
const passwordVisible = computed(() => {
  const lang = form.type.toUpperCase()
  if (isXOR.value || isPHPFormEval.value) return true
  if (lang === 'ASMX' || lang === 'ASPX' || lang === 'ASHX' || lang === 'ASP') return false
  const enc = form.encryptor.trim()
  return enc === '' || enc.toLowerCase() === 'none'
})
const passwordLabel = computed(() => (isXOR.value ? t('card.xorPassword') : t('card.passwordLabel')))
const passwordPlaceholder = computed(() => {
  if (isXOR.value) return t('card.xorPasswordPh')
  if (isPHPFormEval.value) return t('web.connPwdPh')
  return t('card.passwordPh')
})

/** 按文件名后缀自动识别 Webshell 类型（用户手动改类型仍以手动为准）。 */
const TYPE_BY_EXT: Record<string, string> = {
  php: 'PHP',
  php3: 'PHP',
  php4: 'PHP',
  php5: 'PHP',
  phtml: 'PHP',
  phar: 'PHP',
  jsp: 'JSP',
  jspf: 'JSP',
  jspx: 'JSP',
  asp: 'ASP',
  aspx: 'ASPX',
  ashx: 'ASHX',
  asmx: 'ASMX',
}

function inferTypeFromUrl(raw: string): string | null {
  let path = raw.trim()
  if (!path) return null
  try {
    path = new URL(path).pathname
  } catch {
    // 还没输入完整 URL（例如 target/shell.php）时按纯路径处理
    path = path.split(/[?#]/, 1)[0] ?? path
  }
  const file = path.split('/').pop() ?? ''
  const name = file.split(';')[0] ?? file
  const dot = name.lastIndexOf('.')
  if (dot < 0) return null
  return TYPE_BY_EXT[name.slice(dot + 1).toLowerCase()] ?? null
}

/** 用户输入/粘贴连接地址时联动类型；识别不到后缀时保留当前选择。 */
function onUrlInput(value: string): void {
  const detected = inferTypeFromUrl(value)
  if (detected) form.type = detected
}

/** 切换类型后，若当前加密器在新类型下不可用则回落到该类型第一个可生成协议。 */
watch(
  () => form.type,
  () => {
    const list = encryptors.value[form.type.toUpperCase()]
    if (!list?.length) return
    if (!list.includes(form.encryptor)) form.encryptor = list[0] ?? ''
  },
)

/** HMAC 字段标签随加密器切换（SH9，对齐 Java ShellEditDialog：ECDH→「ECDH HMAC key」、MAGIC→「MAGIC key」）。 */
const hmacLabel = computed(() => {
  const enc = form.encryptor.trim().toUpperCase()
  if (enc === 'MAGIC_XOR') return 'MAGIC_XOR key'
  if (enc === 'MAGIC') return 'MAGIC key'
  return 'ECDH HMAC key'
})

/** 从生成器一键带入 HMAC/MAGIC 密钥（SH3；生成器结果见 WebshellPanel）。 */

/** 默认请求头（SH2，对齐 Java ShellEditDialog 179-184：新增或编辑时自定义头为空则预填这三行）。 */
const DEFAULT_HEADERS =
  'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36\n' +
  'Accept: */*\n' +
  'Content-Type: application/x-www-form-urlencoded'

watch(cardDialogOpen, async (open) => {
  if (!open) return
  if (isRestoreOpen()) return
  error.value = ''
  testResult.value = null
  detectedOS.value = ''
  newKeyName.value = ''
  const c = cardDialogEditing.value
  form.name = c?.name ?? ''
  form.url = c?.url ?? 'http://'
  form.password = c?.password ?? ''
  form.type = c?.type ?? 'PHP'
  form.remark = c?.remark ?? ''
  form.charset = c?.charset || 'UTF-8'
  form.encryptor = c?.encryptor || ''
  form.group = c?.group ?? ''
  form.customHeader = (c?.customHeader ?? '').trim() ? (c?.customHeader ?? '') : DEFAULT_HEADERS
  form.webshellDir = c?.webshellDir ?? ''
  form.useProxy = c?.useProxy ?? false
  form.proxyTemplateName = c?.proxyTemplateName ?? ''
  form.proxyHost = c?.proxyHost ?? ''
  form.proxyPort = c?.proxyPort ?? ''
  form.proxyUsername = c?.proxyUsername ?? ''
  form.proxyPassword = c?.proxyPassword ?? ''
  form.rsaKeyId = c?.rsaKeyId ?? ''
  form.hmacKeyBase64 = c?.hmacKeyBase64 ?? ''
  form.magicPrimeHex = c?.magicPrimeHex ?? ''
  form.magicRootHex = c?.magicRootHex ?? ''
  form.magicRootPath = c?.magicRootPath ?? ''

  const [enc, tpl] = await Promise.all([api.encryptors(), api.proxyTemplates()])
  encryptors.value = enc.languages
  templates.value = tpl.templates
  // 新卡片默认选中当前类型的第一个可生成协议；编辑历史卡片保留原值（含旧协议）。
  const list = encryptors.value[form.type.toUpperCase()] ?? []
  if (editing.value && form.encryptor) {
    // 生成器建卡可能存成 EVAL/INPUT_EVAL，编辑时对齐到列表里的展示名，避免下拉框出现重复项。
    const match = list.find((v) => v.toLowerCase() === form.encryptor.toLowerCase())
    if (match) form.encryptor = match
  }
  if (!form.encryptor || (!editing.value && !list.includes(form.encryptor))) {
    form.encryptor = list[0] ?? ''
  }
  await reloadRSAKeys()
})

async function reloadRSAKeys(): Promise<void> {
  const r = await api.rsaKeys()
  rsaKeys.value = r.keys
}

function applyTemplate(name: string): void {
  form.proxyTemplateName = name
  const t = templates.value.find((x) => x.name === name)
  if (!t) return
  form.proxyHost = t.host
  form.proxyPort = t.port
  form.proxyUsername = t.username
  form.proxyPassword = t.password
}

async function generateKey(): Promise<void> {
  const name = newKeyName.value.trim()
  if (!name) {
    toast.err('请先填写密钥名称')
    return
  }
  busy.value = true
  try {
    const r = await api.createRSAKey(name)
    if (!r.success) {
      toast.err('生成失败', r.message)
      return
    }
    form.rsaKeyId = name
    await reloadRSAKeys()
    toast.ok('RSA 密钥已生成', name)
  } catch (e) {
    toast.err('生成失败', String(e))
  } finally {
    busy.value = false
  }
}

async function deleteKey(): Promise<void> {
  if (!form.rsaKeyId) return
  if (!(await confirmAction(`删除 RSA 密钥「${form.rsaKeyId}」？使用它的卡片将无法再加密。`, { okText: t('common.delete') }))) return
  try {
    const r = await api.deleteRSAKey(form.rsaKeyId)
    if (!r.success) {
      toast.err('删除失败', r.message)
      return
    }
    form.rsaKeyId = ''
    await reloadRSAKeys()
    toast.ok('已删除密钥')
  } catch (e) {
    toast.err('删除失败', String(e))
  }
}

/** 组装保存载荷：以原始卡片为底（保留 os/agent 等未在表单中的字段），仅覆盖表单域。 */
function buildPayload(): Partial<ShellCard> {
  const base: Partial<ShellCard> = cardDialogEditing.value ? { ...cardDialogEditing.value } : {}
  return {
    ...base,
    name: form.name.trim(),
    url: form.url.trim(),
    password: form.password,
    type: form.type,
    remark: form.remark,
    charset: form.charset || 'UTF-8',
    encryptor: form.encryptor,
    group: form.group,
    os: detectedOS.value || base.os,
    customHeader: form.customHeader,
    webshellDir: form.webshellDir,
    webshellDirManual: base.webshellDirManual ?? false,
    useProxy: form.useProxy,
    proxyTemplateName: form.proxyTemplateName,
    proxyHost: form.proxyHost,
    proxyPort: form.proxyPort,
    proxyUsername: form.proxyUsername,
    proxyPassword: form.proxyPassword,
    rsaKeyId: form.rsaKeyId,
    hmacKeyBase64: form.hmacKeyBase64,
    magicPrimeHex: needMagicPrime.value ? form.magicPrimeHex : '',
    magicRootHex: form.magicRootHex,
    magicRootPath: form.magicRootPath,
  }
}

/** SH11：「进入 Aspartame」——不保存直接连接该卡片并进入文件管理（对齐 Java）。 */
async function openCard(): Promise<void> {
  const name = cardDialogEditing.value?.name?.trim()
  if (!name) return
  const conn = connections.value.find((c) => c.name === name)
  if (!conn) return
  cardDialogOpen.value = false
  await connectTo(conn, 'files')
}

/** 保存。返回是否成功。 */
async function save(): Promise<boolean> {
  error.value = ''
  if (!form.name.trim()) {
    error.value = '请填写卡片名称'
    return false
  }
  if (!/^https?:\/\/.+/.test(form.url.trim())) {
    error.value = 'URL 需要以 http:// 或 https:// 开头'
    return false
  }
  busy.value = true
  try {
    const payload = buildPayload()
    const creating = !editing.value
    const name = form.name.trim()
    const r = creating
      ? await api.createShell(payload)
      : await api.updateShell(payload, cardDialogEditing.value!.name)
    if (!r.success) {
      error.value = r.message
      return false
    }
    if (creating) await refreshCreatedCard(name)
    else await loadConnections()
    toast.ok(creating ? '卡片已创建' : '卡片已更新', name)
    return true
  } catch (e) {
    error.value = String(e)
    return false
  } finally {
    busy.value = false
  }
}

async function saveAndClose(): Promise<void> {
  if (await save()) cardDialogOpen.value = false
}

/** SH1：用表单当前值直接探活（POST 内存 payload），不先写库——取消对话框也不留残卡。 */
async function test(): Promise<void> {
  testing.value = true
  testResult.value = null
  error.value = ''
  try {
    if (!/^https?:\/\/.+/.test(form.url.trim())) {
      error.value = 'URL 需要以 http:// 或 https:// 开头'
      return
    }
    const r = await api.testShellPayload(buildPayload())
    testResult.value = r
    detectedOS.value = r.success ? (r.os ?? '') : ''
    if (r.success) {
      toast.ok('连接正常', [r.os, r.serverInfo].filter(Boolean).join(' · ') || form.name.trim())
    } else {
      toast.err('连接失败', r.message)
    }
  } catch (e) {
    testResult.value = { success: false, message: String(e) }
    toast.err('测试连接失败', String(e))
  } finally {
    testing.value = false
  }
}

async function remove(): Promise<void> {
  if (!cardDialogEditing.value) return
  if (!(await confirmAction(`删除卡片「${cardDialogEditing.value.name}」？`, { okText: t('common.delete') }))) return
  busy.value = true
  try {
    const r = await api.deleteShell(cardDialogEditing.value.name)
    if (!r.success) {
      toast.err('删除失败', r.message)
      return
    }
    toast.ok('已删除', cardDialogEditing.value.name)
    cardDialogOpen.value = false
    await loadConnections()
  } catch (e) {
    toast.err('删除失败', String(e))
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <DialogRoot v-model:open="cardDialogOpen">
    <DialogPortal>
      <DialogOverlay class="dialog-overlay" />
      <DialogContent
        class="dialog-content top-1/2 left-1/2 flex max-h-[min(720px,calc(100vh-48px))] w-[620px] max-w-[calc(100vw-48px)] -translate-x-1/2 -translate-y-1/2 flex-col outline-none"
        :class="maximized && 'win-maximized'"
      >
        <div class="pop-in flex min-h-0 flex-1 flex-col">
          <div class="border-b border-line px-4 pt-3 pb-2.5">
            <VisuallyHidden><DialogTitle>{{ title }}</DialogTitle></VisuallyHidden>
            <div class="flex items-center gap-2">
              <h2 class="text-[14.5px] font-semibold">{{ title }}</h2>
              <span class="flex-1" />
              <button
                type="button"
                class="rounded-md px-2 py-1 text-[11.5px] transition-colors"
                :class="cardTab === 'basic' ? 'bg-active text-ink' : 'text-ink-3 hover:text-ink-2'"
                @click="cardTab = 'basic'"
              >{{ t('card.basicInfo') }}</button>
              <button
                type="button"
                class="rounded-md px-2 py-1 text-[11.5px] transition-colors"
                :class="cardTab === 'advanced' ? 'bg-active text-ink' : 'text-ink-3 hover:text-ink-2'"
                @click="cardTab = 'advanced'"
              >{{ t('card.advanced') }}</button>
              <WindowControls
                :maximized="maximized"
                @minimize="minimizeWindow"
                @maximize="toggleMaximize"
                @close="cardDialogOpen = false"
              />
            </div>
          </div>

          <div class="min-h-0 flex-1 overflow-y-auto px-4 py-3">
            <div class="space-y-2.5 rounded-lg border border-line bg-app/60 p-3">
              <template v-if="cardTab === 'basic'">
              <!-- 基本 -->
              <div class="grid grid-cols-2 gap-2.5">
                <Field v-model="form.name" :label="t('card.nameLabel')" :placeholder="t('card.namePlaceholder')" />
                <label class="block">
                  <span class="mb-1.5 block text-[11.5px] font-medium text-ink-2">{{ t('card.typeLabel') }}</span>
                  <AppSelect
                    v-model="form.type"
                    :options="typeOptions"
                    class="h-8 w-full rounded-md border border-line bg-app px-2 text-[13px] text-ink outline-none focus:border-accent/50"
                  />
                </label>
              </div>

              <Field
                v-model="form.url"
                :label="t('card.urlLabel')"
                placeholder="https://example.com/upload.php"
                @update:model-value="onUrlInput"
              />

              <!-- 加密（同一个框内，用分隔线而非独立卡片） -->
              <div class="border-t border-line pt-2.5">
                <div class="mb-2 text-[11px] font-semibold tracking-[0.04em] text-ink-3 uppercase">{{ t('card.encryptSection') }}</div>
                <div class="grid grid-cols-3 gap-2.5">
                  <label class="col-span-2 block">
                    <span class="mb-1.5 block text-[11.5px] font-medium text-ink-2">{{ t('card.encryptorLabel') }}</span>
                    <AppSelect
                      v-model="form.encryptor"
                      :options="encryptorSelectOptions"
                      class="h-8 w-full rounded-md border border-line bg-app px-2 text-[13px] text-ink outline-none focus:border-accent/50"
                    />
                  </label>
                  <label class="block">
                    <span class="mb-1.5 block text-[11.5px] font-medium text-ink-2">{{ t('card.charsetLabel') }}</span>
                    <AppSelect
                      v-model="form.charset"
                      :options="charsetOptions"
                      class="h-8 w-full rounded-md border border-line bg-app px-2.5 text-[13px] text-ink outline-none focus:border-accent/50"
                    />
                  </label>
                </div>

                <!-- HMAC（ECDH / MAGIC 隧道）：SH3 必填文案 + 生成器一键带入；SH9 标签随加密器切换 -->
                <div v-if="needHMAC" class="mt-2.5">
                  <Field
                    v-model="form.hmacKeyBase64"
                    :label="hmacLabel"
                    placeholder="base64(32 bytes)"
                  />
                </div>

                <!-- 只有 PHP/JSP(JSPX) 的 MAGIC/MAGIC_XOR 需要一次性 DH 素数；ASP（X25519）与 C# 三兄弟（P-256）无此字段 -->
                <div v-if="needMagicPrime" class="mt-2.5 space-y-2">
                  <Field
                    v-model="form.magicPrimeHex"
                    :label="`${form.encryptor.trim().toUpperCase()} p (hex)`"
                    placeholder="生成器产出的 DH 素数 (hex)"
                    multiline
                  />
                </div>

                <!-- 代理（基础信息页） -->
                <div class="border-t border-line pt-2.5">
                  <div class="flex items-center justify-between">
                    <div class="text-[12.5px]">{{ t('card.useProxyLabel') }}</div>
                    <Toggle v-model="form.useProxy" />
                  </div>
                  <div v-if="form.useProxy" class="mt-2.5 space-y-2.5">
                    <label class="block">
                      <span class="mb-1.5 block text-[11.5px] font-medium text-ink-2">{{ t('card.proxyTemplate') }}</span>
                      <AppSelect
                        :model-value="form.proxyTemplateName"
                        :options="proxyTemplateOptions"
                        class="h-8 w-full rounded-md border border-line bg-app px-2 text-[13px] text-ink outline-none focus:border-accent/50"
                        @update:model-value="(v) => applyTemplate(String(v))"
                      />
                    </label>
                    <div class="grid grid-cols-2 gap-2.5">
                      <Field v-model="form.proxyHost" :label="t('card.hostLabel')" placeholder="127.0.0.1" />
                      <Field v-model="form.proxyPort" :label="t('card.portLabel')" placeholder="8080" />
                      <Field v-model="form.proxyUsername" :label="t('card.usernameLabel')" />
                      <Field v-model="form.proxyPassword" :label="t('card.passwordLabel')" type="password" />
                    </div>
                  </div>
                </div>

                <!-- RSA 密钥管理 -->
                <div v-if="needRSA" class="mt-2.5 space-y-2">
                  <div class="grid grid-cols-[1fr_auto_auto] items-end gap-2">
                    <label class="block">
                      <span class="mb-1.5 block text-[11.5px] font-medium text-ink-2">{{ t('card.rsaKeyLabel') }}</span>
                      <AppSelect
                        v-model="form.rsaKeyId"
                        :options="rsaKeyOptions"
                        class="h-8 w-full rounded-md border border-line bg-app px-2 text-[13px] text-ink outline-none focus:border-accent/50"
                      />
                    </label>
                    <Btn variant="outline" size="sm" :disabled="!form.rsaKeyId" @click="deleteKey">{{ t('common.delete') }}</Btn>
                  </div>
                  <div class="grid grid-cols-[1fr_auto] items-end gap-2">
                    <input
                      v-model="newKeyName"
                      :placeholder="t('card.newKeyName')"
                      class="h-8 w-full rounded-md border border-line bg-app px-2.5 text-[13px] text-ink outline-none placeholder:text-ink-3 focus:border-accent/50"
                    />
                    <Btn variant="soft" size="sm" :loading="busy" @click="generateKey">{{ t('card.gen2048') }}</Btn>
                  </div>
                </div>
              </div>

              <div class="grid grid-cols-2 gap-2.5">
                <!-- SH8：密码在加密协议下方；按类型/加密器显隐（隐藏不清空已填值） -->
                <Field
                  v-if="passwordVisible"
                  v-model="form.password"
                  :label="passwordLabel"
                  type="password"
                  :placeholder="passwordPlaceholder"
                />
                <label class="block">
                  <span class="mb-1.5 block text-[11.5px] font-medium text-ink-2">{{ t('card.groupLabel') }}</span>
                  <input
                    v-model="form.group"
                    :placeholder="t('card.noGroup')"
                    class="h-8 w-full rounded-md border border-line bg-app px-2.5 text-[13px] text-ink outline-none placeholder:text-ink-3 focus:border-accent/50"
                  />
                </label>
              </div>

              </template>
              <!-- 自定义请求头（高级设置页） -->
              <div v-show="cardTab === 'advanced'" class="border-t border-line pt-2.5">
                <label class="block">
                  <span class="mb-1.5 block text-[11.5px] font-medium text-ink-2">{{ t('card.customHeader') }}</span>
                  <textarea
                    v-model="form.customHeader"
                    rows="4"
                    class="w-full rounded-md border border-line bg-app px-2.5 py-1.5 font-mono text-[12px] text-ink outline-none placeholder:text-ink-3 focus:border-accent/50"
                    placeholder="X-Forwarded-For: 127.0.0.1"
                  />
                </label>
              </div>

              <!-- 测试结果 -->
              <div
                v-if="testResult"
                class="rounded-lg border px-3.5 py-2.5 text-[12px]"
                :class="testResult.success ? 'border-ok/30 bg-ok/10 text-ink' : 'border-danger/30 bg-danger/10 text-ink'"
              >
                <div class="font-medium">{{ testResult.message }}</div>
                <div v-if="testResult.success && (testResult.os || testResult.serverInfo)" class="mt-0.5 text-[11.5px] text-ink-3">
                  {{ testResult.os }} <template v-if="testResult.serverInfo">· {{ testResult.serverInfo }}</template>
                </div>
              </div>

              <p v-if="error" class="text-[11.5px] text-danger">{{ error }}</p>
            </div>
          </div>

          <div class="flex items-center gap-2 border-t border-line px-4 py-3">
            <Btn variant="outline" :loading="testing" @click="test">{{ t('card.testConn') }}</Btn>
            <span class="flex-1" />
            <!-- SH11：「进入 Aspartame」——不保存直接进入该卡片（对齐 Java ShellEditDialog 的「进入 Aspartame」） -->
            <Btn v-if="editing" variant="soft" :disabled="busy" @click="openCard">
              {{ t('card.openInApp') }}
            </Btn>
            <Btn v-if="editing" variant="danger" :disabled="busy" @click="remove">{{ t('common.delete') }}</Btn>
            <Btn variant="ghost" @click="cardDialogOpen = false">{{ t('common.cancel') }}</Btn>
            <Btn variant="primary" :loading="busy" @click="saveAndClose">
              {{ editing ? t('card.saveEdit') : t('card.createCard') }}
            </Btn>
          </div>
        </div>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>
