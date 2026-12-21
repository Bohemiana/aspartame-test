# aspartame-ui

Aspartame 的前端真源（Vue 3.5 + Vite + TypeScript + Tailwind v4 + Reka UI）。

> 规划 / 进度 / 决策（唯一真源）：`../docs/superpowers/plans/2026-10-18-go-rewrite-master-plan.md`
>
> 来源：从 `spike-electron/ui`（spike，已验收观感）原样拷贝；spike 目录冻结只读，**今后只改这里**。

## 开发

```bash
export PATH="$HOME/.local/opt/node/bin:$PATH"
npm install          # 首次
npm run dev          # 5173；/api 代理到 127.0.0.1:7717（Go 服务 --dev 模式）
```

配套起 Go 服务（另开终端）：

```bash
cd ../aspartame-core && go run ./cmd/aspartame serve --dev
# 或一键：bash ../aspartame-core/scripts/dev.sh
```

## 构建与嵌入

```bash
npm run build                    # 产出 dist/（含 vue-tsc 类型检查）
bash ../aspartame-core/scripts/sync-ui.sh --build   # 同步进 core 的 go:embed 目录
```

Go 二进制**内嵌** `dist/`（单文件交付）；开发时不需要同步。

## 目标准则（master-plan §5.2 / §6.2）

- 组件库 Reka UI（无样式）+ Tailwind v4 token；图标用 `@lucide/vue`，不用位图。
- 终端换 xterm.js、编辑器换 CodeMirror 6（Stage 4/5）。
- 字体 Inter / JetBrains Mono 需要**本地打包**（离线可用）——Stage 0 仍沿用 spike 的 Google Fonts 外链，属已知待办。
- `src/lib/fake.ts` 等 mock 展示代码保留到 Stage 1 接真实 `/api` 时再拆。
