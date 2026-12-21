/**
 * ANSI SGR → HTML 渲染（PEASS / linpeas 输出着色）。
 *
 * linpeas 会混用三类颜色：
 *  - 基础 30-37 / 90-97（含背景 40-47 / 100-107）；
 *  - 256 色：38;5;n / 48;5;n；
 *  - 真彩色：38;2;r;g;b / 48;2;r;g;b。
 *
 * 安全策略：先转义 HTML，再根据 SGR 状态生成 span；不会把远端输出当 HTML 执行。
 * 其它 CSI（光标移动、清屏等）直接丢弃，只保留 SGR 颜色/字重。
 */

interface AnsiStyle {
  fg?: string
  bg?: string
  /** fg/bg 来自 16 色基础段（30-37 / 40-47）：加粗时要升级成亮色段。 */
  fgBase?: number
  bgBase?: number
  bold: boolean
  dim: boolean
  italic: boolean
  underline: boolean
  strike: boolean
  reverse: boolean
}

interface RenderOptions {
  /** 每行结束重置颜色（过滤后的行不会继承上一行/被过滤行的状态）。 */
  resetEachLine?: boolean
}

const ESC_RE = /\x1b\[[0-9;?]*[ -/]*[@-~]/g

// 16 色指向 style.css 里的 --ansi-N：换主题时颜色自己跟着变，
// 不需要在 JS 里判断当前是深色还是浅色。
const BASIC = Array.from({ length: 8 }, (_, i) => `var(--ansi-${i})`)
const BRIGHT = Array.from({ length: 8 }, (_, i) => `var(--ansi-${i + 8})`)

function emptyStyle(): AnsiStyle {
  return {
    fg: undefined,
    bg: undefined,
    fgBase: undefined,
    bgBase: undefined,
    bold: false,
    dim: false,
    italic: false,
    underline: false,
    strike: false,
    reverse: false,
  }
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function pad2(n: number): string {
  return Math.max(0, Math.min(255, n)).toString(16).padStart(2, '0')
}

function rgb(r: number, g: number, b: number): string {
  return `#${pad2(r)}${pad2(g)}${pad2(b)}`
}

/** xterm 256 色板 → #rrggbb。 */
function xterm256(n: number): string {
  if (n < 0 || n > 255) return 'var(--ansi-7)'
  if (n < 8) return BASIC[n] as string
  if (n < 16) return BRIGHT[n - 8] as string
  if (n < 232) {
    const levels = [0, 95, 135, 175, 215, 255]
    const i = n - 16
    return rgb(levels[Math.floor(i / 36)] as number, levels[Math.floor((i % 36) / 6)] as number, levels[i % 6] as number)
  }
  const v = 8 + (n - 232) * 10
  return rgb(v, v, v)
}

/** 解析 38/48 扩展色，返回 [颜色, 消耗的参数个数]。 */
function extendedColor(params: number[], i: number): [string | undefined, number] {
  const mode = params[i + 1]
  if (mode === 5) {
    return [xterm256(params[i + 2] ?? -1), 2]
  }
  if (mode === 2) {
    return [rgb(params[i + 2] ?? 0, params[i + 3] ?? 0, params[i + 4] ?? 0), 4]
  }
  return [undefined, 1]
}

/** 应用一段 SGR 参数到样式状态。 */
function applySgr(style: AnsiStyle, params: number[]): void {
  if (params.length === 0) params = [0]
  for (let i = 0; i < params.length; i++) {
    const code = params[i] as number
    if (code === 0) {
      Object.assign(style, emptyStyle())
    } else if (code === 1) {
      style.bold = true
    } else if (code === 2) {
      style.dim = true
    } else if (code === 3) {
      style.italic = true
    } else if (code === 4) {
      style.underline = true
    } else if (code === 7) {
      style.reverse = true
    } else if (code === 9) {
      style.strike = true
    } else if (code === 21 || code === 22) {
      style.bold = false
      style.dim = false
    } else if (code === 23) {
      style.italic = false
    } else if (code === 24) {
      style.underline = false
    } else if (code === 27) {
      style.reverse = false
    } else if (code === 29) {
      style.strike = false
    } else if (code >= 30 && code <= 37) {
      style.fgBase = code - 30
      style.fg = BASIC[code - 30]
    } else if (code === 38) {
      const [color, used] = extendedColor(params, i)
      if (color) {
        style.fg = color
        style.fgBase = undefined
      }
      i += used
    } else if (code === 39) {
      style.fg = undefined
      style.fgBase = undefined
    } else if (code >= 40 && code <= 47) {
      style.bgBase = code - 40
      style.bg = BASIC[code - 40]
    } else if (code === 48) {
      const [color, used] = extendedColor(params, i)
      if (color) {
        style.bg = color
        style.bgBase = undefined
      }
      i += used
    } else if (code === 49) {
      style.bg = undefined
      style.bgBase = undefined
    } else if (code >= 90 && code <= 97) {
      style.fg = BRIGHT[code - 90]
      style.fgBase = undefined
    } else if (code >= 100 && code <= 107) {
      style.bg = BRIGHT[code - 100]
      style.bgBase = undefined
    }
  }
}

/** 生成一个 span 的 style 属性；无样式时返回空串。 */
function styleCss(style: AnsiStyle): string {
  const css: string[] = []
  // 终端惯例：加粗的 30-37 走亮色段。linpeas 几乎只用 [1;3Xm，
  // 不升级就会拿到为浅底调过的暗色，深底上糊成一片。
  const bump = (c: string | undefined, base: number | undefined): string | undefined =>
    style.bold && base !== undefined ? BRIGHT[base] : c
  let fg = bump(style.fg, style.fgBase)
  let bg = bump(style.bg, style.bgBase)
  if (style.reverse) {
    const swap = fg
    fg = bg ?? 'var(--t-app)'
    bg = swap ?? 'var(--t-ink)'
  }
  // 背景只上淡色底纹：实心底会把前景色「吃掉对比度」，还会切出一截截色条，
  // 在跟随主题的表面上尤其难看（linpeas 的 [1;31;103m 就是亮黄底）。
  if (bg) css.push(style.reverse ? `background-color:${bg}` : `background-color:color-mix(in oklab, ${bg} 24%, transparent)`)
  if (fg) css.push(`color:${fg}`)
  if (style.bold) css.push('font-weight:600')
  if (style.dim) css.push('opacity:.72')
  if (style.italic) css.push('font-style:italic')
  const deco: string[] = []
  if (style.underline) deco.push('underline')
  if (style.strike) deco.push('line-through')
  if (deco.length) css.push(`text-decoration:${deco.join(' ')}`)
  return css.join(';')
}

function renderText(style: AnsiStyle, text: string): string {
  if (!text) return ''
  const escaped = escapeHtml(text)
  const css = styleCss(style)
  return css ? `<span style="${css}">${escaped}</span>` : escaped
}

/** 把带 ANSI SGR 的文本渲染成安全 HTML。 */
export function ansiToHtml(input: string, opts: RenderOptions = {}): string {
  if (!input) return ''
  const out: string[] = []
  const style = emptyStyle()
  let last = 0
  ESC_RE.lastIndex = 0

  const flush = (end: number): void => {
    if (end <= last) return
    const text = input.slice(last, end)
    if (!opts.resetEachLine) {
      out.push(renderText(style, text))
      return
    }
    const parts = text.split('\n')
    for (let i = 0; i < parts.length; i++) {
      if (i > 0) {
        out.push('\n')
        Object.assign(style, emptyStyle())
      }
      out.push(renderText(style, parts[i] as string))
    }
  }

  for (let m = ESC_RE.exec(input); m; m = ESC_RE.exec(input)) {
    flush(m.index)
    const seq = m[0]
    if (seq.endsWith('m')) {
      const body = seq.slice(2, -1)
      const params = body
        .split(';')
        .map((v) => (v === '' ? 0 : Number.parseInt(v, 10)))
        .filter((n) => Number.isFinite(n))
      applySgr(style, params)
    }
    // 其它 CSI（清屏 / 光标）直接丢弃。
    last = m.index + seq.length
  }
  flush(input.length)
  return out.join('')
}

/** 去掉所有 ANSI 转义（复制 / 下载时输出纯文本）。 */
export function stripAnsi(input: string): string {
  if (!input) return ''
  return input
    .replace(/\x1b\][^\x07]*(?:\x07|\x1b\\)/g, '')
    .replace(ESC_RE, '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
}
