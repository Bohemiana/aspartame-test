<script lang="ts">
/**
 * 「建立连接」保留上一次已生成并上传的壳，不重新生成、不重新上传。
 * 上传一次会换一套随机密钥 / 协议材料；如果只是路径或目标没对上，
 * 用上次那份已经落盘的文件重新探测即可，避免密码/密钥被新生成覆盖。
 */
export interface LastUpload {
  name: string
  payload: Partial<import('../../lib/types').ShellCard>
  remotePath: string
  remoteDir: string
  url: string
}

/** AppShell 会按 tab 重建面板；按源卡片保留上次上传，返回页签仍可「建立连接」。 */
const lastUploadCache = new Map<string, { lastUpload: LastUpload; connectUrl: string }>()
</script>

<script setup lang="ts">
/**
 * 卡片内「WebShell 上传」页（简化版）：
 *  - 只选加密器，远端目录/上传参数全部隐藏（服务端自动处理）；
 *  - 文件名可自定义，自动补当前语言扩展名；
 *  - 新卡片名自动生成「域名-加密器-序号」，避免重名；
 *  - 原卡片的分组、备注、请求头、代理等设置自动带来；
 *  - 上传完成即建卡并建立连接。
 */
import { Link2, Upload } from '@lucide/vue'
import { computed, onMounted, ref, watch } from 'vue'

import { useConnect } from '../../composables/useConnection'
import { useToast } from '../../composables/useToast'
import { api } from '../../lib/api'
import { t } from '../../lib/i18n'
import { beginTransfer, transferById } from '../../lib/transfers'
import type { ShellCard, TransferInfo, WebshellCombination } from '../../lib/types'
import { cards, connections, loadConnections, revealCreatedCard, selectedCard } from '../../store'
import Badge from '../ui/Badge.vue'
import AppSelect from '../ui/AppSelect.vue'
import Btn from '../ui/Btn.vue'
import MiniBar from '../ui/MiniBar.vue'

const toast = useToast()
const { connect: connectTo } = useConnect()
const card = computed(() => selectedCard.value)
const lang = computed(() => (card.value?.type || '').toUpperCase())

const combos = ref<WebshellCombination[]>([])
const encrypt = ref('EVAL')
const encrypts = computed(() =>
  combos.value.length
    ? [...new Set(combos.value.filter((c) => c.lang.toUpperCase() === lang.value).map((c) => c.encrypt))]
    : ['EVAL'],
)
const encLabel = (e: string): string => combos.value.find((c) => c.encrypt === e)?.encryptDisplay ?? e
// C#（ASPX/ASHX/ASMX）的 XOR 密钥固定为 Aspartame，不需要密码输入。
const isXor = computed(() => encrypt.value === 'XOR' && ['PHP', 'JSP', 'ASP'].includes(lang.value))
// PHP 的 eval 是传统密码 eval（@eval($_POST[password])）。
const isPHPEval = computed(() => encrypt.value === 'EVAL' && lang.value === 'PHP')

const xorPassword = ref('Aspartame')
const evalPassword = ref('aspartame')
const filename = ref('')
const running = ref(false)
const err = ref('')
const okPath = ref('')
const tid = ref('')

const lastUpload = ref<LastUpload | null>(null)
const connectUrl = ref('')
const info = computed<TransferInfo | null>(() => {
  const v = transferById(tid.value)
  return v && v.state === 'active' ? v : null
})

function extOfLang(v: string): string {
  switch (v.trim().toUpperCase()) {
    case 'PHP':
      return 'php'
    case 'JSP':
      return 'jsp'
    case 'ASP':
      return 'asp'
    case 'ASPX':
      return 'aspx'
    case 'ASHX':
      return 'ashx'
    case 'ASMX':
      return 'asmx'
    default:
      return ''
  }
}

/** 域名（不含端口）；解析失败时退回 target。 */
function hostOf(url: string): string {
  try {
    return new URL(url).hostname || 'target'
  } catch {
    return 'target'
  }
}

function encryptName(): string {
  return (encLabel(encrypt.value) || encrypt.value).replace(/[^A-Za-z0-9._-]+/g, '_')
}

/** 新卡片名：域名-加密器-序号（自动跳过已占用的名字）。 */
const cardName = computed(() => {
  if (!card.value) return ''
  const base = `${hostOf(card.value.url)}-${encryptName()}`
  const used = new Set(cards.value.map((c) => c.name))
  for (let i = 1; i < 1000; i++) {
    const n = `${base}-${i}`
    if (!used.has(n)) return n
  }
  return `${base}-${used.size + 1}`
})

function defaultFilename(): string {
  const e = extOfLang(lang.value)
  return `shell_${lang.value.toLowerCase()}_${encrypt.value.toLowerCase()}${e ? `.${e}` : ''}`
}

function resetForCard(): void {
  err.value = ''
  okPath.value = ''
  const cacheKey = card.value?.name || ''
  const cached = cacheKey ? lastUploadCache.get(cacheKey) : undefined
  lastUpload.value = cached?.lastUpload ?? null
  connectUrl.value = cached?.connectUrl || cached?.lastUpload.url || ''
  const want = (card.value?.encryptor || '').trim().toUpperCase()
  const mapped = want === '' || want === 'NONE' ? 'EVAL' : want
  encrypt.value = encrypts.value.includes(mapped) ? mapped : 'EVAL'
  xorPassword.value = card.value?.password || 'Aspartame'
  evalPassword.value = card.value?.password || 'aspartame'
  filename.value = defaultFilename()
}

async function loadOptions(): Promise<void> {
  try {
    const r = await api.webshellOptions()
    if (r.success && r.combinations.length) combos.value = r.combinations
  } catch {
    /* 离线演示：保持 EVAL */
  }
  resetForCard()
}

/** generator 加密器 → 卡片加密器（与 /api/webshell/connect 的映射保持一致）。 */
function cardEncryptor(enc: string): string {
  // PHP 的 EVAL 是 $_POST 密码表单壳；其它语言 EVAL 仍是无传参最简壳。
  return enc
}

async function run(): Promise<void> {
  const c = card.value
  if (!c || running.value) return
  const ext = extOfLang(lang.value)
  let fn = filename.value.trim() || defaultFilename()
  if (ext && !fn.toLowerCase().endsWith(`.${ext}`)) fn += `.${ext}`
  const evalPwd = isPHPEval.value ? evalPassword.value.trim() || 'aspartame' : ''
  running.value = true
  err.value = ''
  okPath.value = ''
  lastUpload.value = null
  connectUrl.value = ''
  lastUploadCache.delete(c.name)
  tid.value = beginTransfer('up')
  let createdName = ''
  try {
    const g = await api.webshellGenerate({
      lang: lang.value,
      encrypt: encrypt.value,
      password: evalPwd,
      xorPassword: isXor.value ? xorPassword.value : '',
    })
    if (!g.success || !g.code) {
      err.value = g.message || t('webupload.genFail')
      return
    }
    const r = await api.webshellUpload(
      {
        lang: lang.value,
        encrypt: encrypt.value,
        name: c.name,
        filename: fn,
        code: g.code,
        hmacKeyBase64: g.hmacKeyBase64 || '',
        magicPrimeHex: g.magicPrimeHex || '',
        magicRootHex: g.magicRootHex || '',
        magicRootPath: g.magicRootPath || '',
        password: evalPwd,
        xorPassword: isXor.value ? xorPassword.value : '',
        forNewCard: true,
      },
      tid.value,
    )
    if (!r.url) {
      err.value = r.message || t('web.uploadFailed')
      return
    }
    const name = cardName.value
    const payload: Partial<ShellCard> = {
      ...c,
      id: 0,
      name,
      url: r.url,
      type: lang.value,
      encryptor: cardEncryptor(encrypt.value),
      password: isXor.value ? xorPassword.value : evalPwd,
      hmacKeyBase64: g.hmacKeyBase64 || '',
      magicPrimeHex: g.magicPrimeHex || '',
      magicRootHex: g.magicRootHex || '',
      magicRootPath: g.magicRootPath || '',
      rsaKeyId: '',
      webshellDir: r.remoteDir || '',
      createTime: '',
      os: '',
      lastOnlineTime: '',
      aspartameVersion: '',
      agentUrl: '',
      agentAesKeyBase64: '',
      agentIvBase64: '',
      agentHmacKeyBase64: '',
      agentLang: '',
    }
    // 无论本次是否已经写入成功，只要服务端给出了目标 URL，
    // 就保留本次生成的壳与密钥；用户改对路径后可点「建立连接」，不必重新生成/上传。
    lastUpload.value = {
      name,
      payload,
      remotePath: r.remotePath || '',
      remoteDir: r.remoteDir || '',
      url: r.url,
    }
    connectUrl.value = r.url
    lastUploadCache.set(c.name, { lastUpload: lastUpload.value, connectUrl: r.url })
    if (!r.success) {
      err.value = r.message || t('web.uploadFailed')
      return
    }
    okPath.value = r.remotePath || ''
    const created = await api.createShell(payload)
    if (!created.success) {
      err.value = created.message || t('web.uploadFailed')
      return
    }
    createdName = name
    await loadConnections()
    const fresh = connections.value.find((x) => x.name === name)
    if (!fresh) {
      err.value = t('web.cardCreated')
      return
    }
    toast.ok(t('web.connOk'), name)
    // 新壳首次访问需要 ASP.NET 现场编译，给足 30 秒
    await connectTo(fresh, undefined, 30_000)
  } catch (e) {
    err.value = e instanceof Error ? e.message : String(e)
    toast.err(t('web.uploadFailed'), err.value)
  } finally {
    // connectTo 成功会自动收起左栏；只要卡片已创建，失败/异常路径也要保证它可见。
    if (createdName) revealCreatedCard(createdName)
    running.value = false
    tid.value = ''
  }
}

/**
 * 建立连接：只连接上一次已生成 / 上传的文件；不重新生成，也不重新上传。
 * 若本次之前已经建卡，则复用原卡片；否则用保留的 URL / 密钥 / 协议材料建卡。
 */
async function connectOnly(): Promise<void> {
  const last = lastUpload.value
  if (!last || running.value) return
  const url = connectUrl.value.trim() || last.url
  if (!url) {
    err.value = t('webupload.connectUrlRequired')
    return
  }
  running.value = true
  err.value = ''
  let createdName = ''
  try {
    const name = last.name
    await loadConnections()
    let fresh = connections.value.find((x) => x.name === name)
    const fullCard = cards.value.find((x) => x.name === name)
    if (fresh) {
      if ((fresh.url || '').trim() !== url) {
        const updated = await api.updateShell({ ...(fullCard ?? {}), id: fresh.id, name, url }, name)
        if (!updated.success) {
          err.value = updated.message || t('web.connFail')
          toast.err(t('web.connFail'), err.value)
          return
        }
        await loadConnections()
        fresh = connections.value.find((x) => x.name === name)
      }
    } else {
      const payload: Partial<ShellCard> = { ...last.payload, id: 0, name, url }
      const created = await api.createShell(payload)
      if (!created.success) {
        err.value = created.message || t('web.cardCreated')
        toast.err(t('web.connFail'), err.value)
        return
      }
      createdName = name
      await loadConnections()
      fresh = connections.value.find((x) => x.name === name)
    }
    if (!fresh) {
      err.value = t('web.cardCreated')
      return
    }
    createdName = name
    last.payload.url = url
    const cacheKey = card.value?.name || ''
    if (cacheKey) lastUploadCache.set(cacheKey, { lastUpload: last, connectUrl: url })
    const ok = await connectTo(fresh, undefined, 30_000)
    if (!ok) err.value = t('web.connFail')
  } catch (e) {
    err.value = e instanceof Error ? e.message : String(e)
    toast.err(t('web.connFail'), err.value)
  } finally {
    if (createdName) revealCreatedCard(createdName)
    running.value = false
  }
}

onMounted(() => {
  void loadOptions()
})

watch(
  () => card.value?.name,
  () => resetForCard(),
)

watch(encrypts, () => {
  if (!encrypts.value.includes(encrypt.value)) encrypt.value = 'EVAL'
})

watch(encrypt, () => {
  filename.value = defaultFilename()
})

watch(connectUrl, (v) => {
  const key = card.value?.name || ''
  if (!key || !lastUpload.value) return
  lastUploadCache.set(key, { lastUpload: lastUpload.value, connectUrl: v })
})
</script>

<template>
  <div class="flex h-full min-h-0 flex-col">
    <div class="flex h-10 shrink-0 items-center gap-2 border-b border-line px-3">
      <Upload class="size-3.5 text-ink-3" />
      <span class="text-[12px] font-medium">{{ t('webupload.title') }}</span>
      <span class="flex-1" />
      <Badge v-if="card" tone="accent">{{ card.name }}</Badge>
      <Badge v-if="lang" tone="info">{{ lang }}</Badge>
    </div>

    <div v-if="!card" class="grid flex-1 place-items-center text-[12px] text-ink-3">
      {{ t('webupload.noCard') }}
    </div>

    <div v-else class="min-h-0 flex-1 overflow-y-auto p-3">
      <div class="mx-auto max-w-[560px] rounded-lg border border-line bg-app p-4">
        <label class="block">
          <span class="mb-1 block text-[11px] font-medium text-ink-2">{{ t('webupload.encryptor') }}</span>
          <AppSelect
            v-model="encrypt"
            :options="encrypts.map((e) => ({ value: e, label: encLabel(e) }))"
            class="h-7 w-full rounded-md border border-line bg-surface px-2 text-[11.5px] outline-none focus:border-accent/40"
          />
        </label>

        <label v-if="isXor" class="mt-3 block">
          <span class="mb-1 block text-[11px] font-medium text-ink-2">{{ t('web.xorPlaceholder') }}</span>
          <input
            v-model="xorPassword"
            class="h-7 w-full rounded-md border border-line bg-surface px-2 font-mono text-[11.5px] outline-none focus:border-accent/40"
          />
        </label>

        <label v-if="isPHPEval" class="mt-3 block">
          <span class="mb-1 block text-[11px] font-medium text-ink-2">{{ t('web.evalPasswordPh') }}</span>
          <input
            v-model="evalPassword"
            class="h-7 w-full rounded-md border border-line bg-surface px-2 font-mono text-[11.5px] outline-none focus:border-accent/40"
          />
        </label>

        <label class="mt-3 block">
          <span class="mb-1 flex items-center justify-between text-[11px] font-medium text-ink-2">
            <span>{{ t('webupload.filename') }}</span>
            <span class="text-[10px] font-normal text-ink-3">{{ t('webupload.filenameHint') }}</span>
          </span>
          <input
            v-model="filename"
            class="h-7 w-full rounded-md border border-line bg-surface px-2 font-mono text-[11.5px] outline-none focus:border-accent/40"
          />
        </label>

        <div class="mt-3">
          <div class="mb-1 flex items-center justify-between text-[11px] font-medium text-ink-2">
            <span>{{ t('webupload.cardName') }}</span>
            <span class="text-[10px] font-normal text-ink-3">{{ t('webupload.cardNameHint') }}</span>
          </div>
          <div class="truncate rounded-md border border-line bg-surface px-2 py-1 font-mono text-[11.5px] text-ink-2">
            {{ cardName }}
          </div>
        </div>

        <div v-if="lastUpload" class="mt-3">
          <label class="block">
            <span class="mb-1 block text-[11px] font-medium text-ink-2">{{ t('webupload.connectUrl') }}</span>
            <input
              v-model="connectUrl"
              class="h-7 w-full rounded-md border border-line bg-surface px-2 font-mono text-[11.5px] outline-none focus:border-accent/40"
            />
          </label>
          <p v-if="lastUpload.remotePath" class="mt-1 truncate font-mono text-[10px] text-ink-3" :title="lastUpload.remotePath">
            {{ lastUpload.remotePath }}
          </p>
        </div>

        <div class="mt-4 flex flex-wrap items-center gap-2">
          <Btn variant="primary" size="sm" :loading="running" @click="run">
            <Upload class="size-3" />{{ t('webupload.uploadAndConnect') }}
          </Btn>
          <Btn
            variant="soft"
            size="sm"
            :disabled="running || !lastUpload || !connectUrl.trim()"
            :title="t('webupload.connectOnlyHint')"
            @click="connectOnly"
          >
            <Link2 class="size-3" />{{ t('webupload.connectOnly') }}
          </Btn>
          <MiniBar v-if="info" :info="info" />
        </div>
        <p v-if="err" class="mt-2 text-[11px] leading-relaxed text-danger">{{ err }}</p>
        <p v-else-if="okPath" class="mt-2 truncate font-mono text-[10.5px] text-ink-3">{{ okPath }}</p>
        <p class="mt-3 text-[10.5px] leading-relaxed text-ink-3">{{ t('webupload.inheritHint') }}</p>
      </div>
    </div>
  </div>
</template>
