import { api } from './api'

/**
 * 界面缩放（GL6；对齐 Java `Main.java:31-40` 的根节点 Scale 变换）。
 *
 * 实现：对 `<html>` 应用 CSS zoom——Chromium/WebKit（含 WebView2）与 Firefox 126+ 下
 * 等价整页缩放：字号 / 间距 / 各面板一起缩放，且 vh/vw 仍随窗口（内容不会被裁掉）。
 *
 * 启动恢复（GL10 链条的缩放部分）：localStorage 先上防闪变 → 服务端 settings.zoom_scale 优先覆盖。
 */

const ZOOM_KEY = 'asp_zoom'
const ZOOM_MIN = 0.5
const ZOOM_MAX = 2

function clampZoom(v: number): number {
  if (!Number.isFinite(v)) return 1
  return Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, v))
}

/** 立即应用缩放（并写本地缓存）。保存设置成功后与启动恢复共用。 */
export function applyZoom(scale: number): void {
  const z = clampZoom(scale)
  const el = document.documentElement
  if (z === 1) el.style.removeProperty('zoom')
  else el.style.setProperty('zoom', String(z))
  // 供弹窗按缩放反算尺寸：CSS zoom 下 vh/vw 仍是未缩放的视口值，弹窗固定定位
  // 无法靠页面滚动抢救，必须把最大宽高除以缩放倍数才能保证完整落在视口内。
  el.style.setProperty('--asp-zoom', String(z))
  // RM8：放大（>1）时给 AppShell 一个设计最小尺寸，超出视口的部分由外层滚动容器
  // 提供横向/纵向拖动条；缩放 <=1 时保持原布局（不出现多余滚动条）。
  el.classList.toggle('zoom-in', z > 1)
  try {
    localStorage.setItem(ZOOM_KEY, String(z))
  } catch {
    /* 隐私模式等：忽略 */
  }
  // CSS zoom 变化不触发 window.resize：主动派发一次，让 xterm fit / 虚拟滚动等重算尺寸。
  window.dispatchEvent(new Event('resize'))
}

/** 启动恢复：本地缓存立即生效 → 服务端设置优先覆盖（离线时保留本地缓存）。 */
export async function initZoom(): Promise<void> {
  try {
    const cached = Number(localStorage.getItem(ZOOM_KEY))
    if (cached >= ZOOM_MIN && cached <= ZOOM_MAX && cached !== 1) applyZoom(cached)
  } catch {
    /* ignore */
  }
  try {
    const st = await api.settings()
    applyZoom(typeof st.zoom_scale === 'number' ? st.zoom_scale : 1)
  } catch {
    /* 离线：保留本地缓存 */
  }
}
