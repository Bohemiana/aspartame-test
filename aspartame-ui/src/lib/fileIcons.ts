/** 文件扩展名 → 图标/色调映射（对齐 Java FileIcons.BY_EXT 的类别）。 */
import {
  Database,
  File,
  FileArchive,
  FileCog,
  FileCode2,
  FileImage,
  FileSpreadsheet,
  FileText,
  FileType,
  Folder,
  Presentation,
} from '@lucide/vue'
import type { Component } from 'vue'

import { formatBytes } from './format'
import { t } from './i18n'
import type { FileEntry } from './types'

interface ExtStyle {
  icon: Component
  tone: string
}

const EXT_STYLES: Record<string, ExtStyle> = {
  // 图片
  jpg: { icon: FileImage, tone: 'text-info/80' },
  jpeg: { icon: FileImage, tone: 'text-info/80' },
  png: { icon: FileImage, tone: 'text-info/80' },
  gif: { icon: FileImage, tone: 'text-info/80' },
  bmp: { icon: FileImage, tone: 'text-info/80' },
  svg: { icon: FileImage, tone: 'text-info/80' },
  ico: { icon: FileImage, tone: 'text-info/80' },
  webp: { icon: FileImage, tone: 'text-info/80' },
  // 文档
  doc: { icon: FileType, tone: 'text-info/85' },
  docx: { icon: FileType, tone: 'text-info/85' },
  xls: { icon: FileSpreadsheet, tone: 'text-ok/85' },
  xlsx: { icon: FileSpreadsheet, tone: 'text-ok/85' },
  ppt: { icon: Presentation, tone: 'text-warn/85' },
  pptx: { icon: Presentation, tone: 'text-warn/85' },
  pdf: { icon: FileText, tone: 'text-danger/85' },
  // 服务端脚本
  php: { icon: FileCode2, tone: 'text-accent/80' },
  php3: { icon: FileCode2, tone: 'text-accent/80' },
  php4: { icon: FileCode2, tone: 'text-accent/80' },
  php5: { icon: FileCode2, tone: 'text-accent/80' },
  php7: { icon: FileCode2, tone: 'text-accent/80' },
  php8: { icon: FileCode2, tone: 'text-accent/80' },
  jsp: { icon: FileCode2, tone: 'text-warn/80' },
  jspx: { icon: FileCode2, tone: 'text-warn/80' },
  asp: { icon: FileCode2, tone: 'text-info/80' },
  aspx: { icon: FileCode2, tone: 'text-info/80' },
  ashx: { icon: FileCode2, tone: 'text-info/80' },
  asmx: { icon: FileCode2, tone: 'text-info/80' },
  // 压缩
  zip: { icon: FileArchive, tone: 'text-warn/80' },
  tar: { icon: FileArchive, tone: 'text-warn/80' },
  '7z': { icon: FileArchive, tone: 'text-warn/80' },
  bz2: { icon: FileArchive, tone: 'text-warn/80' },
  xz: { icon: FileArchive, tone: 'text-warn/80' },
  rar: { icon: FileArchive, tone: 'text-warn/80' },
  gz: { icon: FileArchive, tone: 'text-warn/80' },
  // 可执行
  exe: { icon: FileCog, tone: 'text-ok/80' },
  dll: { icon: FileCog, tone: 'text-ok/80' },
  bat: { icon: FileCog, tone: 'text-ok/80' },
  cmd: { icon: FileCog, tone: 'text-ok/80' },
  ps1: { icon: FileCog, tone: 'text-ok/80' },
  // 数据库
  db: { icon: Database, tone: 'text-accent/80' },
  sqlite: { icon: Database, tone: 'text-accent/80' },
  mdb: { icon: Database, tone: 'text-accent/80' },
  sql: { icon: Database, tone: 'text-accent/80' },
  // 代码
  html: { icon: FileCode2, tone: 'text-info/70' },
  htm: { icon: FileCode2, tone: 'text-info/70' },
  css: { icon: FileCode2, tone: 'text-info/70' },
  js: { icon: FileCode2, tone: 'text-info/70' },
  ts: { icon: FileCode2, tone: 'text-info/70' },
  json: { icon: FileCode2, tone: 'text-info/70' },
  xml: { icon: FileCode2, tone: 'text-info/70' },
  yaml: { icon: FileCode2, tone: 'text-info/70' },
  yml: { icon: FileCode2, tone: 'text-info/70' },
  py: { icon: FileCode2, tone: 'text-info/70' },
  java: { icon: FileCode2, tone: 'text-info/70' },
  c: { icon: FileCode2, tone: 'text-info/70' },
  cpp: { icon: FileCode2, tone: 'text-info/70' },
  h: { icon: FileCode2, tone: 'text-info/70' },
  cs: { icon: FileCode2, tone: 'text-info/70' },
  go: { icon: FileCode2, tone: 'text-info/70' },
  rs: { icon: FileCode2, tone: 'text-info/70' },
  rb: { icon: FileCode2, tone: 'text-info/70' },
  sh: { icon: FileCode2, tone: 'text-info/70' },
  bash: { icon: FileCode2, tone: 'text-info/70' },
  // 文本 / 配置 / 日志
  txt: { icon: FileText, tone: 'text-ink-3' },
  md: { icon: FileText, tone: 'text-ink-3' },
  ini: { icon: FileText, tone: 'text-ink-3' },
  conf: { icon: FileText, tone: 'text-ink-3' },
  config: { icon: FileText, tone: 'text-ink-3' },
  properties: { icon: FileText, tone: 'text-ink-3' },
  env: { icon: FileText, tone: 'text-ink-3' },
  log: { icon: FileText, tone: 'text-ink-3' },
}

// FM13 图标替换：优先使用 Java 同款 PNG（aspartame-gui/src/main/resources/icons），
// 未覆盖的扩展名继续用 lucide 矢量图标兜底。
const EXT_ICONS: Record<string, string> = {
  txt: 'Txt.png',
  md: 'Txt.png',
  log: 'Txt.png',
  ini: 'Txt.png',
  conf: 'Txt.png',
  doc: 'word.png',
  docx: 'word.png',
  rtf: 'word.png',
  xls: 'excel.png',
  xlsx: 'excel.png',
  csv: 'excel.png',
  ppt: 'ppt.png',
  pptx: 'ppt.png',
  zip: 'format-zip.png',
  tar: 'format-zip.png',
  '7z': 'format-zip.png',
  bz2: 'format-zip.png',
  xz: 'format-zip.png',
  rar: 'rar.png',
  gz: 'gz.png',
  exe: 'exe.png',
  dll: 'exe.png',
  bat: 'exe.png',
  cmd: 'exe.png',
  ps1: 'exe.png',
  php: 'php.png',
  php3: 'php.png',
  php4: 'php.png',
  php5: 'php.png',
  php7: 'php.png',
  php8: 'php.png',
  jsp: 'JSP.png',
  jspx: 'JSP.png',
  asp: 'asp.png',
  aspx: 'asp.png',
  ashx: 'asp.png',
  asmx: 'asp.png',
  db: 'db.png',
  sqlite: 'db.png',
  mdb: 'db.png',
  sql: 'db.png',
}

export function extOf(entry: Pick<FileEntry, 'name'>): string {
  const name = entry.name ?? ''
  const dot = name.lastIndexOf('.')
  if (dot <= 0) return ''
  return name.slice(dot + 1).toLowerCase()
}

export function iconSrcFor(entry: FileEntry): string {
  if (entry.dir) return '/icons/folder.png'
  const f = EXT_ICONS[extOf(entry)]
  return f ? `/icons/${f}` : ''
}

export function iconFor(entry: FileEntry): Component {
  if (entry.dir) return Folder
  return EXT_STYLES[extOf(entry)]?.icon ?? File
}

export function toneFor(entry: FileEntry): string {
  if (entry.dir) return 'text-accent/85'
  return EXT_STYLES[extOf(entry)]?.tone ?? 'text-ink-3'
}

/** FM12：行名 tooltip（类型/大小/修改时间/权限）。 */
export function rowTitle(entry: FileEntry | undefined): string {
  if (!entry) return ''
  const kind = entry.dir
    ? t('files.type.dir')
    : t('files.type.file', { ext: extOf(entry).toUpperCase() || '—' })
  return [
    entry.name,
    `${t('files.type.label')}：${kind}`,
    `${t('files.col.size')}：${entry.dir ? '—' : formatBytes(entry.size ?? 0)}`,
    `${t('files.col.mtime')}：${entry.mtime || '—'}`,
    `${t('files.col.perms')}：${entry.perms || '—'}`,
  ].join('\n')
}
