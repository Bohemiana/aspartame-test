/** 远端路径工具：统一处理 Windows 盘符与 POSIX 路径。 */

/** Windows 盘符统一大写 + 反斜杠转正斜杠，保证目录树节点与当前路径能按前缀匹配。 */
export function normalizeRemotePath(p: string): string {
  let s = p.replace(/\\/g, '/')
  // 旧版执行器池把 webshell 文件路径当成工作目录缓存；目录类调用统一
  // 归一化到父目录，避免后续 joinRemote 拼出 "<shell>.aspx/子目录"。
  if (/\.(php|jsp|jspx|asp|aspx|ashx|asmx)$/i.test(s)) {
    const i = s.lastIndexOf('/')
    s = i > 0 ? s.slice(0, i) : i === 0 ? '/' : s
  }
  if (/^[a-zA-Z]:$/.test(s)) return s[0]!.toUpperCase() + ':/'
  return /^[a-zA-Z]:/.test(s) ? s[0]!.toUpperCase() + s.slice(1) : s
}

export function joinRemote(dir: string, name: string): string {
  // Windows 盘符项本身就是绝对路径（"C:/"），不能拼到 "/" 后面变成 "/C:/"。
  if (/^[a-zA-Z]:([\\/].*)?$/.test(name)) return normalizeRemotePath(name)
  const d = dir.replace(/\\/g, '/')
  if (d === '/') return `/${name}`
  if (!d || d === '.') return name
  return d.endsWith('/') ? d + name : `${d}/${name}`
}

export function parentPath(p: string): string | null {
  const norm = p.replace(/\\/g, '/')
  if (norm === '/' || norm === '') return null
  if (/^[a-zA-Z]:\/?$/.test(norm)) return '/'
  const trimmed = norm.endsWith('/') ? norm.slice(0, -1) : norm
  const idx = trimmed.lastIndexOf('/')
  if (idx <= 0) return '/'
  if (idx === 2 && /^[a-zA-Z]:\//.test(trimmed)) return trimmed.slice(0, 3) // "C:/a" → "C:/"
  return trimmed.slice(0, idx)
}

export function baseName(p: string): string {
  const norm = p.replace(/\\/g, '/')
  const i = norm.lastIndexOf('/')
  return i < 0 ? norm : norm.slice(i + 1)
}

export interface PathCrumb {
  label: string
  p: string
}

export function pathCrumbs(p: string): PathCrumb[] {
  const norm = p.replace(/\\/g, '/')
  const out: PathCrumb[] = []
  const drive = /^([a-zA-Z]:)\/?/.exec(norm)
  const parts = norm.split('/').filter(Boolean)
  let acc = ''
  if (drive) {
    acc = drive[1]!
    out.push({ label: `${drive[1]!}/`, p: `${acc}/` })
  } else {
    out.push({ label: '/', p: '/' })
  }
  for (const seg of parts) {
    if (drive && seg === drive[1]) continue
    acc = acc ? `${acc}/${seg}` : `/${seg}`
    out.push({ label: seg, p: acc })
  }
  return out
}
