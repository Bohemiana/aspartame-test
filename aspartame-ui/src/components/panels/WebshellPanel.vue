<script setup lang="ts">
/**
 * Webshell 生成器页（Stage 8）：按语言 / 加密方式生成可部署的 shell 源码，
 * 支持复制、下载（本地）、一键上传到已连接卡片、直接连接（建卡片 + 立即测试）。
 * 与 Java GUI WebshellGeneratorDialog / web WebshellGeneratorController 对齐。
 */
import { Copy, Download, FileCode2, KeyRound, Link2, Terminal } from '@lucide/vue'
import { computed, nextTick, onMounted, ref, watch } from 'vue'

import { useToast } from '../../composables/useToast'
import { api } from '../../lib/api'
import { t } from '../../lib/i18n'
import { saveTextLocally } from '../../lib/saveLocal'
import type { WebshellCombination, WebshellGenerateResult } from '../../lib/types'
import { lastGenHmacKey, lastGenMagicPrime, lastGenMagicRoot, lastGenMagicRootPath, refreshCreatedCard } from '../../store'
import Badge from '../ui/Badge.vue'
import AppSelect from '../ui/AppSelect.vue'
import Btn from '../ui/Btn.vue'

const toast = useToast()

const combos = ref<WebshellCombination[]>([])
const lang = ref('PHP')
const encrypt = ref('EVAL')
const x25519Impl = ref('sodium')
const jvmImpl = ref('java8')
const xorPassword = ref('Aspartame')
const evalPassword = ref('aspartame')
const bypass = ref(false)
const genLoading = ref(false)
const gen = ref<WebshellGenerateResult | null>(null)

const langs = computed(() => [...new Set(combos.value.map((c) => c.lang))])
const encrypts = computed(() => (combos.value.length ? [...new Set(combos.value.filter((c) => c.lang === lang.value).map((c) => c.encrypt))] : []))
const encLabel = (e: string): string => combos.value.find((c) => c.encrypt === e)?.encryptDisplay ?? e
// 所有语言的 XOR 壳都嵌入用户提供的密钥（默认 Aspartame）。
const xorUsesPassword = computed(() =>
  ['PHP', 'JSP', 'JSPX', 'ASP', 'ASPX', 'ASHX', 'ASMX'].includes(lang.value),
)

const isBypassAvailable = computed(() => lang.value === 'JSP' && encrypt.value === 'ECDH')
const showX25519Impl = computed(
  () => lang.value === 'PHP' && (encrypt.value === 'ECDH' || encrypt.value === 'ECDH_XOR'),
)
const showJvmImpl = computed(
  () =>
    (lang.value === 'JSP' || lang.value === 'JSPX') &&
    (encrypt.value === 'ECDH' || encrypt.value === 'MAGIC' || encrypt.value === 'MAGIC_XOR'),
)
// PHP 的 eval 是传统密码 eval（@eval($_POST[password])），其它语言/协议不需要这个字段。
const isPHPEval = computed(() => lang.value === 'PHP' && encrypt.value === 'EVAL')

async function loadOptions(): Promise<void> {
  try {
    const r = await api.webshellOptions()
    if (r.success && r.combinations.length) {
      combos.value = r.combinations
      if (!langs.value.includes(lang.value)) lang.value = langs.value[0] ?? 'PHP'
      if (!encrypts.value.includes(encrypt.value)) encrypt.value = 'EVAL'
    }
  } catch {
    /* 保持默认可选项 */
  }
}

onMounted(() => {
  void loadOptions()
})

watch(lang, () => {
  if (!encrypts.value.includes(encrypt.value)) encrypt.value = 'EVAL'
})

const encryptSelect = ref<InstanceType<typeof AppSelect> | null>(null)

/** 选完语言紧接着弹出加密方式菜单（级联选择，而不是两个菜单同时展开）。 */
function onLangPicked(v: string | number): void {
  lang.value = String(v)
  void nextTick(() => encryptSelect.value?.openMenu())
}

function reqBody(): Record<string, unknown> {
  const b: Record<string, unknown> = { lang: lang.value, encrypt: encrypt.value }
  if (encrypt.value === 'XOR' && xorUsesPassword.value) b.xorPassword = xorPassword.value
  if (isPHPEval.value) b.password = evalPassword.value.trim() || 'aspartame'
  if (isBypassAvailable.value && bypass.value) b.bypass = true
  if (showX25519Impl.value) b.x25519Impl = x25519Impl.value
  if (showJvmImpl.value) b.jvmImpl = jvmImpl.value
  return b
}

async function generate(): Promise<void> {
  if (genLoading.value) return
  genLoading.value = true
  try {
    const r = await api.webshellGenerate(reqBody())
    gen.value = r
    lastGenHmacKey.value = r.hmacKeyBase64 ?? '' // SH3：供卡片对话框「从生成器带入」
    lastGenMagicPrime.value = r.magicPrimeHex ?? ''
    lastGenMagicRoot.value = r.magicRootHex ?? ''
    lastGenMagicRootPath.value = r.magicRootPath ?? ''
    if (!r.success) toast.info(t('web.toast.genFailed'), r.message ?? '')
  } finally {
    genLoading.value = false
  }
}

function copyCode(): void {
  if (!gen.value?.code) return
  void navigator.clipboard.writeText(gen.value.code).then(() => toast.ok(t('web.toast.codeCopied')))
}

function copyKey(): void {
  if (!gen.value?.hmacKeyBase64) return
  // RB16：复制 toast 带协议名（对齐 Java「已复制 ECDH/MAGIC 密钥…」）
  void navigator.clipboard
    .writeText(gen.value.hmacKeyBase64)
    .then(() => toast.ok(t('web.toast.keyCopied', { proto: isMagicLike.value ? encrypt.value : 'ECDH' })))
}

function copyText(text?: string): void {
  if (!text) return
  void navigator.clipboard.writeText(text).then(() => toast.ok(t('web.toast.codeCopied')))
}

function download(): void {
  if (!gen.value?.code) return
  void saveTextLocally(gen.value.filename ?? 'shell.txt', gen.value.code)
}

// ---- EVAL 快速部署命令（Linux echo / Windows echo+certutil） ----
const deployLinux = computed(() => gen.value?.deployLinux ?? '')
const deployWindows = computed(() => gen.value?.deployWindows ?? '')

function copyDeploy(text: string): void {
  if (!text) return
  void navigator.clipboard.writeText(text).then(() => toast.ok(t('web.deployCopied')))
}

// ---- 直接连接 ----
const connName = ref('')
const connURL = ref('')
const connLoading = ref(false)
const connResult = ref('')

const AUTO_CONN_NAME = /^[a-z0-9_]+-[a-z0-9_]+-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}$/i

/** 连接名：语言-类型-YY-MM-DD-HH-MM（本地时间）。 */
function defaultConnName(): string {
  const d = new Date()
  const p = (n: number) => String(n).padStart(2, '0')
  return [
    lang.value.toLowerCase(),
    encrypt.value.toLowerCase(),
    p(d.getFullYear() % 100),
    p(d.getMonth() + 1),
    p(d.getDate()),
    p(d.getHours()),
    p(d.getMinutes()),
  ].join('-')
}

function refreshAutoConnName(): void {
  const name = connName.value.trim()
  if (!name || AUTO_CONN_NAME.test(name)) connName.value = defaultConnName()
}

// 密钥/密码在这里显式可填：页面刷新、或 shell 是在别处生成/部署的时，
// 只靠「上一次生成结果」自动带入会让卡片带着空密钥建出来（ECDH 直接连不上）。
const connHmac = ref('')
const connMagicPrime = ref('')
const connXor = ref('')

const isMagicLike = computed(() => encrypt.value === 'MAGIC' || encrypt.value === 'MAGIC_XOR')
const needConnHmac = computed(() => encrypt.value === 'ECDH' || isMagicLike.value)
const needConnXor = computed(() => encrypt.value === 'XOR' && xorUsesPassword.value)
// DH 素数 p 只对 PHP/JSP(JSPX) 的 MAGIC/MAGIC_XOR 需要（有限域 DH，生成结果带 primeHex）；
// ASP 已改 X25519、C# 三兄弟已改 CNG P-256，生成结果恒无 primeHex，连接区不显示该字段。
const needMagicPrime = computed(
  () => isMagicLike.value && ['PHP', 'JSP', 'JSPX'].includes(lang.value),
)
watch(needMagicPrime, (need) => {
  if (!need) connMagicPrime.value = ''
})

watch(gen, (g) => {
  if (!g) return
  if (g.hmacKeyBase64) connHmac.value = g.hmacKeyBase64
  if (g.magicPrimeHex) connMagicPrime.value = g.magicPrimeHex
})
watch(xorPassword, (v) => {
  if (!connXor.value.trim()) connXor.value = v
})

const connInput =
  'h-6.5 min-w-0 flex-1 rounded-md border border-line bg-surface px-2 font-mono text-[11.5px] outline-none placeholder:text-ink-3 focus:border-accent/40'

async function connect(): Promise<void> {
  if (connLoading.value) return
  // 自动名在真正建卡片时刷新时间；手动命名保持不变。
  refreshAutoConnName()
  const name = connName.value.trim()
  const url = connURL.value.trim()
  if (!name || !url) {
    toast.info(t('web.toast.nameUrlRequired'), t('web.toast.nameUrlBody'))
    return
  }
  if (needConnHmac.value && !connHmac.value.trim()) {
    toast.info(t('web.connNeedKeyTitle'), t('web.connNeedKeyBody'))
    return
  }
  connLoading.value = true
  try {
    const body: Record<string, unknown> = {
      ...reqBody(),
      name,
      url,
      hmacKeyBase64: connHmac.value.trim(),
      magicPrimeHex: needMagicPrime.value ? connMagicPrime.value.trim() : '',
      // ASP 两分支均已改 X25519：链根/副文件字段已废弃，恒不带入新卡片
      magicRootHex: '',
      magicRootPath: '',
    }
    if (needConnXor.value) body.xorPassword = connXor.value.trim()
    const r = await api.webshellConnect(body)
    connResult.value = r.message ?? (r.success ? t('web.connOk') : t('web.connFail'))
    // created=true 表示卡片已经落库；即使随后的连通性探测失败，也要立刻显示新卡片。
    if (r.success || r.created) await refreshCreatedCard(name)
    if (r.success) {
      toast.ok(t('web.connOk'), connResult.value)
    } else {
      toast.info(r.created ? t('web.cardCreated') : t('web.connFail'), connResult.value)
    }
  } finally {
    connLoading.value = false
  }
}

// 预填默认连接名：语言-类型-时间；用户手动改过就不覆盖。
watch([gen, lang, encrypt], refreshAutoConnName)
onMounted(refreshAutoConnName)

// RB16：密钥标签随协议切换（对齐 Java WebshellGeneratorDialog：ECDH→「ECDH HMAC key」、MAGIC→「MAGIC key」）
const hmacLabel = computed(() => (isMagicLike.value ? `${encrypt.value} key` : 'ECDH HMAC key'))
</script>

<template>
  <div class="flex h-full min-h-0 flex-col">
    <div class="flex h-10 shrink-0 items-center gap-2 border-b border-line px-3">
      <FileCode2 class="size-3.5 text-ink-3" />
      <span class="text-[12px] font-medium">{{ t('web.title') }}</span>
      <span class="text-[11px] text-ink-3">{{ t('web.subtitle') }}</span>
    </div>

    <div class="min-h-0 flex-1 overflow-y-auto p-3">
      <!-- RB15：支持矩阵说明（对齐 Java WebshellGeneratorDialog 的说明文案） -->
      <p class="mb-2 whitespace-pre-line text-[11px] leading-[1.6] text-ink-3">{{ t('web.matrix') }}</p>

      <!-- 参数区 -->
      <div class="flex flex-wrap items-center gap-2">
        <AppSelect
          :model-value="lang"
          @update:model-value="onLangPicked"
          :options="langs.map((l) => ({ value: l, label: l }))"
          class="h-6.5 rounded-md border border-line bg-app px-2 text-[11.5px] outline-none focus:border-accent/40"
        />
        <AppSelect
          ref="encryptSelect"
          v-model="encrypt"
          :options="encrypts.map((e) => ({ value: e, label: encLabel(e) }))"
          class="h-6.5 rounded-md border border-line bg-app px-2 text-[11.5px] outline-none focus:border-accent/40"
        />
        <AppSelect
          v-if="showJvmImpl"
          v-model="jvmImpl"
          :options="[
            { value: 'java8', label: 'Java 8+ (标准库)' },
            { value: 'legacy', label: 'Java <8 (手写核心)' },
          ]"
          class="h-6.5 rounded-md border border-line bg-app px-2 text-[11.5px] outline-none focus:border-accent/40"
        />
        <AppSelect
          v-if="showX25519Impl"
          v-model="x25519Impl"
          :options="[
            { value: 'sodium', label: 'PHP ≥ 7.2 (sodium)' },
            { value: 'ladder', label: 'PHP < 7.2 (纯PHP梯子)' },
          ]"
          class="h-6.5 rounded-md border border-line bg-app px-2 text-[11.5px] outline-none focus:border-accent/40"
        />
        <input
          v-if="encrypt === 'XOR' && xorUsesPassword"
          v-model="xorPassword"
          :placeholder="t('web.xorPlaceholder')"
          class="h-6.5 w-48 rounded-md border border-line bg-app px-2 font-mono text-[11.5px] outline-none placeholder:text-ink-3 focus:border-accent/40"
        />
        <input
          v-if="isPHPEval"
          v-model="evalPassword"
          :placeholder="t('web.evalPasswordPh')"
          class="h-6.5 w-48 rounded-md border border-line bg-app px-2 font-mono text-[11.5px] outline-none placeholder:text-ink-3 focus:border-accent/40"
        />
        <label v-if="isBypassAvailable" class="flex items-center gap-1.5 text-[11.5px] text-ink-2">
          <input v-model="bypass" type="checkbox" class="accent-(--accent)" />
          {{ t('web.bypass') }}
        </label>
        <Btn variant="primary" size="sm" :loading="genLoading" @click="generate">
          <FileCode2 class="size-3" />{{ t('web.generate') }}
        </Btn>
        <span class="text-[10.5px] text-ink-3">{{ t('web.keyNote') }}</span>
      </div>

      <!-- 结果区 -->
      <div v-if="gen" class="mt-3 space-y-2">
        <div
          v-if="!gen.success"
          class="rounded-lg border border-danger/40 bg-danger/8 px-3 py-2 text-[11.5px] text-danger"
        >
          {{ gen.message }}
        </div>
        <template v-else>
          <div class="flex flex-wrap items-center gap-2">
            <Badge>{{ gen.langDisplay }}</Badge>
            <Badge>{{ gen.encryptDisplay }}</Badge>
            <span class="font-mono text-[11px] text-ink-3">{{ gen.filename }}</span>
            <span class="flex-1" />
            <Btn variant="ghost" size="sm" @click="copyCode"><Copy class="size-3" />{{ t('web.copyCode') }}</Btn>
            <Btn variant="ghost" size="sm" @click="download"><Download class="size-3" />{{ t('web.download') }}</Btn>
          </div>

          <div
            v-if="gen.hmacKeyBase64"
            class="flex items-center gap-2 rounded-lg border border-warn/40 bg-warn/8 px-3 py-2"
          >
            <KeyRound class="size-3.5 shrink-0 text-warn" />
            <span class="text-[11px] text-ink-2">{{ hmacLabel }}</span>
            <code class="min-w-0 flex-1 truncate font-mono text-[11px] text-ink">{{ gen.hmacKeyBase64 }}</code>
            <Btn variant="ghost" size="sm" @click="copyKey"><Copy class="size-3" />{{ t('common.copy') }}</Btn>
          </div>

          <div
            v-if="gen.magicPrimeHex"
            class="flex items-start gap-2 rounded-lg border border-line bg-app px-3 py-2"
          >
            <span class="pt-0.5 text-[11px] text-ink-2">MAGIC p (hex)</span>
            <code class="min-w-0 flex-1 font-mono text-[11px] break-all text-ink">{{ gen.magicPrimeHex }}</code>
            <Btn variant="ghost" size="sm" @click="copyText(gen.magicPrimeHex)"><Copy class="size-3" /></Btn>
          </div>

          <div
            v-if="gen.magicRootHex"
            class="flex items-center gap-2 rounded-lg border border-warn/40 bg-warn/8 px-3 py-2"
          >
            <KeyRound class="size-3.5 shrink-0 text-warn" />
            <span class="text-[11px] text-ink-2">ASP 链根 / 副文件</span>
            <code class="min-w-0 flex-1 truncate font-mono text-[11px] text-ink">{{ gen.magicRootHex }}</code>
            <span class="font-mono text-[10.5px] text-ink-3">{{ gen.magicRootPath }}</span>
            <Btn variant="ghost" size="sm" @click="copyText(gen.magicRootHex)"><Copy class="size-3" /></Btn>
          </div>

          <textarea
            :value="gen.code"
            readonly
            spellcheck="false"
            class="h-72 w-full resize-y rounded-lg border border-line bg-term p-3 font-mono text-[11.5px] leading-[1.6] text-term-ink outline-none"
          />

          <!-- EVAL 快速部署：只保留最简 eval，命令按目标 OS 分开 -->
          <div v-if="deployLinux || deployWindows" class="rounded-lg border border-line bg-app p-3">
            <div class="flex flex-wrap items-center gap-2">
              <Terminal class="size-3.5 text-ink-3" />
              <span class="text-[11.5px] font-medium">{{ t('web.deployTitle') }}</span>
              <span class="text-[10.5px] text-ink-3">{{ t('web.deployHint') }}</span>
            </div>
            <p class="mt-1 text-[10.5px] leading-relaxed text-ink-3">{{ t('web.deployNote') }}</p>

            <div v-if="deployLinux" class="mt-2">
              <div class="mb-1 flex items-center gap-2">
                <Badge tone="ok">Linux</Badge>
                <span class="text-[10.5px] text-ink-3">{{ gen?.deployPathLinux }}</span>
                <span class="flex-1" />
                <Btn variant="ghost" size="sm" @click="copyDeploy(deployLinux)">
                  <Copy class="size-3" />{{ t('common.copy') }}
                </Btn>
              </div>
              <pre class="max-h-40 overflow-auto rounded-md border border-line bg-term p-2.5 font-mono text-[10.5px] leading-[1.6] whitespace-pre-wrap text-term-ink">{{ deployLinux }}</pre>
            </div>

            <div v-if="deployWindows" class="mt-2">
              <div class="mb-1 flex items-center gap-2">
                <Badge tone="info">Windows</Badge>
                <span class="text-[10.5px] text-ink-3">{{ gen?.deployPathWindows }}</span>
                <span class="flex-1" />
                <Btn variant="ghost" size="sm" @click="copyDeploy(deployWindows)">
                  <Copy class="size-3" />{{ t('common.copy') }}
                </Btn>
              </div>
              <pre class="max-h-40 overflow-auto rounded-md border border-line bg-term p-2.5 font-mono text-[10.5px] leading-[1.6] whitespace-pre-wrap text-term-ink">{{ deployWindows }}</pre>
            </div>
          </div>

          <!-- 直接连接 -->
          <div class="rounded-lg border border-line bg-app p-3">
            <div class="flex items-center gap-2">
              <Link2 class="size-3.5 text-ink-3" />
              <span class="text-[11.5px] font-medium">{{ t('web.connTitle') }}</span>
              <span class="text-[10.5px] text-ink-3">{{ t('web.connNote') }}</span>
            </div>
            <div class="mt-2 flex flex-wrap items-center gap-2">
              <input
                v-model="connName"
                :placeholder="t('web.cardNamePlaceholder')"
                class="h-6.5 w-48 rounded-md border border-line bg-surface px-2 text-[11.5px] outline-none placeholder:text-ink-3 focus:border-accent/40"
              />
              <input
                v-model="connURL"
                placeholder="http://target/shell.php"
                class="h-6.5 min-w-0 flex-1 rounded-md border border-line bg-surface px-2 font-mono text-[11.5px] outline-none placeholder:text-ink-3 focus:border-accent/40"
              />
              <Btn variant="soft" size="sm" :loading="connLoading" @click="connect">
                <Link2 class="size-3" />{{ t('web.buildConn') }}
              </Btn>
            </div>
            <!-- 密钥/密码显式可填：生成结果会自动带入，但换浏览器、复用别处部署的 shell 时要能手填 -->
            <div v-if="needConnHmac || needConnXor" class="mt-2 grid gap-2">
              <input
                v-if="needConnHmac"
                v-model="connHmac"
                :placeholder="t('web.connHmacPh')"
                :class="connInput"
              />
              <textarea
                v-if="needMagicPrime"
                v-model="connMagicPrime"
                rows="2"
                spellcheck="false"
                :placeholder="`${encrypt} p (hex)`"
                class="min-w-0 flex-1 resize-none rounded-md border border-line bg-surface px-2 py-1 font-mono text-[11.5px] leading-4 break-all outline-none placeholder:text-ink-3 focus:border-accent/40"
              />
              <input v-if="needConnXor" v-model="connXor" :placeholder="t('web.connXorPh')" :class="connInput" />
            </div>
            <p v-if="connResult" class="mt-1.5 text-[11px] text-ink-2">{{ connResult }}</p>
          </div>
        </template>
      </div>

      <div v-else class="mt-8 flex flex-col items-center gap-1.5 text-[12px] text-ink-3">
        <FileCode2 class="size-6 opacity-60" />
        <p>{{ t('web.emptyTitle') }}</p>
        <p class="text-[10.5px]">{{ t('web.emptyHint') }}</p>
      </div>
    </div>
  </div>
</template>
