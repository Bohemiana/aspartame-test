import type { ShellCard } from './types'

/**
 * 卡片 JSON 编解码（前端侧）：与 Go internal/engine/sync/cardcodec.go /
 * Java ShellCardCodec 同形 —— 导出时可直接粘给 Java 版或另一台 Go 实例。
 *
 * 字段顺序与 cardFields 保持一致（对象字面量的插入序就是 JSON 输出序）；
 * 2 空格缩进（对齐 Gson pretty）；JS 不转义 HTML 字符（对齐 disableHtmlEscaping）。
 */

const MAGIC = 'ASPARTAME-CARD'
const FORMAT_VERSION = 1

function cardFields(card: Partial<ShellCard>): Record<string, unknown> {
  return {
    name: card.name ?? '',
    url: card.url ?? '',
    password: card.password ?? '',
    type: card.type ?? '',
    remark: card.remark ?? '',
    os: card.os ?? '',
    lastOnlineTime: card.lastOnlineTime ?? '',
    aspartameVersion: card.aspartameVersion ?? '',
    charset: card.charset || 'UTF-8',
    encryptor: card.encryptor ?? '',
    group: card.group ?? '',
    customHeader: card.customHeader ?? '',
    createTime: card.createTime ?? '',
    useProxy: Boolean(card.useProxy),
    proxyHost: card.proxyHost ?? '',
    proxyPort: card.proxyPort ?? '',
    proxyUsername: card.proxyUsername ?? '',
    proxyPassword: card.proxyPassword ?? '',
    proxyTemplateName: card.proxyTemplateName ?? '',
    rsaKeyId: card.rsaKeyId ?? '',
    hmacKeyBase64: card.hmacKeyBase64 ?? '',
    magicPrimeHex: card.magicPrimeHex ?? '',
    magicRootHex: card.magicRootHex ?? '',
    magicRootPath: card.magicRootPath ?? '',
    webshellDir: card.webshellDir ?? '',
    webshellDirManual: Boolean(card.webshellDirManual),
    agentUrl: card.agentUrl ?? '',
    agentAesKeyBase64: card.agentAesKeyBase64 ?? '',
    agentIvBase64: card.agentIvBase64 ?? '',
    agentHmacKeyBase64: card.agentHmacKeyBase64 ?? '',
    agentLang: card.agentLang ?? '',
  }
}

/** 单卡完整包：magic/v 与卡片字段平铺（复制一张卡给对方）。 */
export function toCardJSON(card: Partial<ShellCard>): string {
  return JSON.stringify({ magic: MAGIC, v: FORMAT_VERSION, ...cardFields(card) }, null, 2)
}

/** 多卡数组包（导出文件 / 批量复制）。 */
export function toCardArrayJSON(cards: Partial<ShellCard>[]): string {
  return JSON.stringify(
    { magic: MAGIC, v: FORMAT_VERSION, shells: cards.map(cardFields) },
    null,
    2,
  )
}
