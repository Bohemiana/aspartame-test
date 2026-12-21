import { createApp } from 'vue'

import App from './App.vue'
import './style.css'

/** 启动动画最短展示时长（淡出前的停留时间）：太短会像一闪而过的白屏。 */
const SPLASH_MIN_MS = 1500
const startedAt = performance.now()

// GL4 启动动画：设置里关闭启动画面时（?splash=0）直接跳过网页骨架。
// 注意：服务端 CSP 为 script-src 'self'，index.html 里不能放内联脚本，跳过逻辑在模块里做。
const splashEl = document.getElementById('splash') as HTMLDivElement | null
const splashArt = document.getElementById('splash-art') as HTMLImageElement | null

/** 有图 → 隐藏文字品牌区；无图/取图失败 → 保留品牌占位。 */
function bindSplashArt(): void {
  if (!splashEl || !splashArt) return
  const showArt = (): void => splashEl.classList.add('has-art')
  const hideArt = (): void => splashArt.classList.add('art-off')
  if (splashArt.complete) {
    if (splashArt.naturalWidth > 0) showArt()
    else hideArt()
    return
  }
  splashArt.addEventListener('load', showArt, { once: true })
  splashArt.addEventListener('error', hideArt, { once: true })
}

if (/[?&]splash=0(&|$)/.test(location.search)) {
  splashEl?.remove()
} else {
  bindSplashArt()
}

createApp(App).mount('#app')

// 应用挂载完成后淡出并移除骨架（带最短展示时长；被上面跳过时此处理为空操作）。
const splash = document.getElementById('splash')
if (splash) {
  const wait = Math.max(0, SPLASH_MIN_MS - (performance.now() - startedAt))
  window.setTimeout(() => {
    splash.classList.add('splash-hide')
    window.setTimeout(() => splash.remove(), 320)
  }, wait)
}
