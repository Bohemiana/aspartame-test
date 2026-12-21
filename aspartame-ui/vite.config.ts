import tailwindcss from '@tailwindcss/vite'
import vue from '@vitejs/plugin-vue'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [vue(), tailwindcss()],
  server: {
    host: true, // WSL 里要让 Windows 浏览器能访问
    port: 5173,
    proxy: {
      // 开发时 /api 转发给 Go 服务；生产由 Go 服务直接托管 dist
      '/api': {
        target: 'http://127.0.0.1:7717',
        changeOrigin: true,
        ws: true, // 终端 /api/ws/terminal 走 WebSocket 升级
      },
    },
  },
  build: {
    target: 'chrome120',
    sourcemap: false,
    // 内嵌 UI 的产物名必须稳定：如果 index.html 引用带 hash 的 assets，
    // 而 assets 没跟着 Git 一起走，pull 到另一台机器后就会 404 + 白屏。
    // 这里把动态 import 合并进入口，并固定输出文件名，提交整份 dist 即可。
    cssCodeSplit: false,
    // 单文件内嵌 UI 只有一个入口，1.9MB 属于预期；不要每次构建都刷 chunk 体积警告。
    chunkSizeWarningLimit: 2500,
    rolldownOptions: {
      output: {
        codeSplitting: false,
        entryFileNames: 'assets/app.js',
        chunkFileNames: 'assets/[name].js',
        assetFileNames: 'assets/[name][extname]',
      },
    },
  },
})
