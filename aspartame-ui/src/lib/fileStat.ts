/** 文件属性 / 权限展示与 chmod 位运算（FM6 / FM14）。 */
import { formatBytes } from './format'
import { t } from './i18n'

/** 属性字段标签（对齐 Java FileInfoDialog 字段映射；文案走 i18n）。 */
export const STAT_LABEL_KEYS: Record<string, string> = {
  NAME: 'files.stat.name',
  PATH: 'files.stat.path',
  SIZE: 'files.stat.size',
  MTIME: 'files.stat.mtime',
  ATIME: 'files.stat.atime',
  CTIME: 'files.stat.ctime',
  MD5: 'files.stat.md5',
  SHA1: 'files.stat.sha1',
  MODE: 'files.stat.mode',
  OWNER: 'files.stat.owner',
  GROUP: 'files.stat.group',
  UID: 'files.stat.uid',
  GID: 'files.stat.gid',
  NLINKS: 'files.stat.nlinks',
  INODE: 'files.stat.inode',
  ATTRIBUTES: 'files.stat.attributes',
}

export function modeToRwx(mode: string): string {
  const v = parseInt(mode.replace(/^0/, ''), 8)
  if (!Number.isFinite(v)) return ''
  const part = (n: number): string => `${n & 4 ? 'r' : '-'}${n & 2 ? 'w' : '-'}${n & 1 ? 'x' : '-'}`
  return `${part((v >> 6) & 7)}${part((v >> 3) & 7)}${part(v & 7)}`
}

export function statDisplay(key: string, raw: string): string {
  if (key === 'SIZE' && /^\d+$/.test(raw.trim())) {
    return t('files.stat.sizeBytes', { size: formatBytes(Number(raw)), raw: raw.trim() })
  }
  if (key === 'MODE' && /^0?[0-7]{3}$/.test(raw.trim())) {
    const oct = raw.trim().replace(/^0/, '')
    return `${oct} (${modeToRwx(oct)})`
  }
  return raw || t('files.statUnknown')
}

/** 取某一组（0=User/1=Group/2=Public）的八进制数字；输入非法时按 0 处理（勾选全灭）。 */
export function chmodPartDigit(mode: string, gi: number): number {
  const m = /^[0-7]{3}$/.exec(mode)
  if (!m) return 0
  return Number((m[0] ?? '').charAt(gi))
}

/** 某组某位（4=r/2=w/1=x）是否勾选。 */
export function chmodBitOn(mode: string, gi: number, bit: number): boolean {
  return (chmodPartDigit(mode, gi) & bit) !== 0
}

/** 翻转某组某位，返回新的三位八进制字符串。 */
export function chmodToggle(mode: string, gi: number, bit: number): string {
  const digits = [chmodPartDigit(mode, 0), chmodPartDigit(mode, 1), chmodPartDigit(mode, 2)]
  digits[gi] = (digits[gi] ?? 0) ^ bit
  return digits.join('')
}

/** 预览行：`预览: 644 (rw-r--r--)`（对齐 Java previewLabel）。 */
export function chmodPreview(mode: string): string {
  const m = /^[0-7]{3}$/.exec(mode)
  if (!m) return ''
  const trio = (d: number): string => `${d & 4 ? 'r' : '-'}${d & 2 ? 'w' : '-'}${d & 1 ? 'x' : '-'}`
  return `${t('files.chmodPreview')}: ${m[0]} (${trio(chmodPartDigit(mode, 0))}${trio(chmodPartDigit(mode, 1))}${trio(chmodPartDigit(mode, 2))})`
}
