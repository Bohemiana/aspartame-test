简体中文 | [English](README.en.md)

# Aspartame

**轻量、私密、开箱即用的多语言 WebShell 管理与安全测试工作台**

<!-- 如果公开仓库地址不是 Bohemiana/aspartame-test，请全局替换此名称 -->

[![Release](https://img.shields.io/github/v/release/Bohemiana/aspartame-test?include_prereleases&label=release&color=2f6feb)](https://github.com/Bohemiana/aspartame-test/releases)
[![Last commit](https://img.shields.io/github/last-commit/Bohemiana/aspartame-test?label=last%20commit)](https://github.com/Bohemiana/aspartame-test/commits/main)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-2f6feb.svg)](#下载与安装)
[![Status](https://img.shields.io/badge/status-Beta-f59e0b.svg)](#beta-说明)

## 开发初衷

- **轻量**：传统方案多依赖 Nginx / Apache / IIS 插件，部署耦合度高、排障链路长。Aspartame 将服务端与界面内嵌为单文件，Windows 双击即用，Linux 一个二进制即可作为 Web 版运行。
- **私有化**：云防护与管理平台对中小团队和个人用户成本偏高。Aspartame 坚持全本地运行，不依赖任何云端服务，适合内网、隔离网和自有服务器环境。
- **隐私优先**：卡片、配置和会话记录保存在本地 SQLite 数据库中，本地服务仅监听回环地址并启用一次性令牌校验，管理端与目标端的通信支持多种加密协议。
- **一体化**：无需在多个工具之间来回切换，文件管理、终端、数据库工作台、系统信息、生成器、代理隧道和常用工具都整合在同一个界面中。
- **平滑迁移**：兼容旧版 Java 工程的数据结构，提供一键检测与导入，导入前自动备份旧库，原有数据不丢失。

## 软件介绍

Aspartame 是一款面向**授权安全测试与日常运维排查**的多语言 WebShell 管理工作台，支持 PHP / JSP / ASP / ASPX / ASHX / ASMX 等常见脚本类型。项目采用 Go + Vue 3 重写，一套代码同时交付 Windows 桌面版、macOS 桌面版和 Linux 服务版，三端共用同一套界面与交互。

程序默认内嵌 Web UI 与常用组件，使用嵌入式 SQLite 存储数据，无需额外安装数据库或运行时；桌面端基于系统 WebView 提供原生窗口体验，Linux 服务版通过浏览器访问并提供 systemd 部署模板。界面支持简体中文 / English 双语切换，内置加密会话协议（ECDH / MAGIC / MAGIC_XOR）、文件管理、交互式终端、数据库工作台、系统与内网信息面板、WebShell 生成器、HTTP Agent 代理隧道、自动更新等能力。

> 当前版本处于 **Beta 阶段**，源码基于 Apache-2.0 协议开放，编译产物与文档通过 Releases 发布。请仅在合法授权的环境中使用。

## 主要功能

### 连接与通信

- 多类型 WebShell 卡片管理：新增、编辑、分组、收藏、搜索、导入 / 导出、连接测试与多会话标签。
- 加密协议支持：ECDH（AES-256-GCM）、MAGIC v3（AES-256-CTR + 棘轮 / 一次性 DH 换根）、MAGIC_XOR（HMAC 密钥流 + 一次性 DH 换根）以及基础编码 / 加密模式。
- 统一工作区：命令面板、标签页、传输面板、状态栏与离线演示模式。
- 中英双语界面，语言设置随配置持久化。

### 文件与终端

- 文件管理：目录浏览、上传 / 下载、在线编辑、搜索、压缩 / 解压、属性查看、十六进制预览与本地文件选择。
- 交互式终端：基于 xterm.js，支持管道半交互模式、Windows PTY 真终端以及 Linux 服务版本机终端。
- 传输任务面板：进度展示、失败重试、通知提醒。

### 数据库与信息面板

- 数据库工作台：通过目标 WebShell 所在脚本运行时执行 SQL，支持 MySQL / PostgreSQL / SQL Server / Oracle / SQLite 的连接管理、数据浏览、结构设计与 CSV / JSON / SQL 导出。
- 系统信息：系统概要、出网检测、进程与端口信息。
- 扩展面板：域环境信息收集、安全信息检查、提权信息收集、自定义常用工具一键上传。

### 生成器与代理

- WebShell 生成器：按语言与加密方式生成源码，支持复制、下载、一键上传和直接建卡连接。
- 反弹 Shell 生成器：多类型监听与混淆选项，支持生成命令、复制监听语句与历史记录。
- HTTP Agent 代理隧道：支持 PHP / JSP / ASP / ASPX / ASHX / ASMX，提供本地 SOCKS5 / HTTP 代理与事件日志。
- 内存马管理：面向 JSP / Tomcat 环境的 Filter 内存马注入与卸载。

### 数据与更新

- 本地 SQLite 单库存储，支持旧版 Java 数据一键迁移与自动备份。
- 可配置更新源（GitHub Release 或自定义 `update.json`），内置版本检查、下载与校验流程。
- 界面缩放、启动画面、代理模板、登录与安全设置等个性化选项。

## 下载与安装

请前往 [Releases](../../releases) 页面下载对应平台的最新 Beta 安装包，并使用同页附带的 `SHA256SUMS.txt` 校验文件完整性。

当前版本为预发布（Pre-release）版本，安装包命名规则如下：

| 平台 | 安装包 |
|---|---|
| Windows | `Aspartame-<version>-windows-amd64.exe` |
| macOS | `Aspartame-<version>-macos.zip` 或 `Aspartame-<version>-macos-<arch>-electron.zip` |
| Linux | `aspartame-<version>-linux-amd64.tar.gz` |

### Windows 桌面版

1. 下载 `Aspartame-<version>-windows-amd64.exe` 并双击运行。
2. 数据目录默认与程序同目录（便携模式），可用 `--data-dir` 指定其他目录。
3. 首次启动会自动检测并迁移旧的 `%APPDATA%\Aspartame\aspartame.db`。

### macOS 桌面版

1. 解压下载的 zip，将 `Aspartame.app` 拖入「应用程序」。
2. 未签名 / 未公证版本首次打开：右键 →「打开」→ 再点「打开」。
3. 若提示「已损坏」，执行：

   ```bash
   xattr -dr com.apple.quarantine /Applications/Aspartame.app
   ```

> macOS 原生 `.app` 需要 macOS 11 及以上；如果 Release 提供的是 Electron 备用包，按压缩包内说明操作即可。

### Linux 服务版（Web 版）

```bash
tar xzf aspartame-<version>-linux-amd64.tar.gz
sudo cp aspartame /usr/local/bin/
sudo mkdir -p /var/lib/aspartame
sudo aspartame serve --addr 0.0.0.0:9876 --data-dir /var/lib/aspartame
```

- 压缩包内附带 `aspartame.service` systemd 模板与 `README.txt` 部署说明。
- 默认数据目录为 `~/.config/aspartame/`，可用 `--data-dir` 或 `--portable` 修改。
- 监听非回环地址时会强制启用密码登录，首次启动的随机密码仅在终端打印一次；忘记密码可用 `--reset-password` 重置，或用 `ASPARTAME_PASSWORD` 环境变量预置密码。
- 建议通过 Nginx / Caddy 反向代理并启用 TLS；终端 WebSocket 需要透传 `Upgrade` 头，并尽量限制为内网 / VPN 可达。

## 安全与隐私

- **本地服务安全**：桌面端仅监听 `127.0.0.1` 随机端口，每次启动生成一次性访问令牌且只保存在内存；校验 `Origin` / `Host`，无 CORS 头，并启用安全响应头。
- **服务版登录保护**：绑定非回环地址自动开启强制登录；登录失败限速（5 次 / 分钟）；会话 Cookie 使用 HttpOnly + SameSite=Lax，默认有效期 12 小时（可在界面中调整 1–720 小时）；修改密码后其他设备会话立即失效。
- **通信加密**：管理端与目标端之间支持 ECDH / MAGIC / MAGIC_XOR 等加密协议，密钥按卡片隔离保存。
- **本地数据**：默认使用嵌入式 SQLite 单文件存储，不链接任何数据库服务端驱动，也不向云端上传数据；仅在用户配置更新源后才会访问对应地址检查更新。

## 数据与迁移

- 主库文件为 `aspartame.db`，表结构与旧版 Java 工程保持一致，便于按表直拷或整体迁移。
- 内置迁移命令：`aspartame migrate` 用于探测旧库，`--import` 执行导入；导入前会自动备份旧库为 `*.bak-<时间戳>`，旧库只读，重复导入幂等。
- Linux 服务版默认数据目录：`~/.config/aspartame/`；桌面版默认便携模式（数据跟随程序目录），两种模式都可通过 `--data-dir` 覆盖。

## Beta 说明

- 当前为 Beta 预发布版本，功能与协议仍可能调整，升级前请先备份 `aspartame.db` 及数据目录。
- **MAGIC v3 为破坏性升级**：旧的 MAGIC v1 / v2 / v2.3 壳已失效，需要重新生成并部署 v3 壳；客户端与目标壳必须保持配套版本。
- 安装包暂未进行 Windows 代码签名和 Apple 公证，首次运行可能被 SmartScreen / Gatekeeper 拦截，请确认下载来源与校验和后再放行。
- 程序内嵌的部分第三方工具遵循其各自许可证；使用前请确认目标环境的授权与合规要求。

## 反馈与参与

- 问题反馈与功能建议：请通过 GitHub Issues 提交，并尽量附上版本号、操作系统和复现步骤（请勿上传密钥、数据库或目标环境敏感信息）。
- 安全问题：请通过 GitHub Security Advisories 私下报告，避免在公开 Issue 中披露细节。
- 欢迎提交 Issue 反馈问题、参与讨论或提交 Pull Request 改进代码与文档。

## 许可与合规声明

- 本项目源码基于 [Apache License 2.0](LICENSE) 开源。
- 项目内嵌的第三方组件与工具（如 winpty、Mimikatz、Potato 系列等）归各自作者所有，遵循其原始许可，不属于本项目 Apache-2.0 许可的覆盖范围；再分发前请自行确认对应许可要求。
- **本软件仅限合法授权的安全测试、渗透测试与运维排查使用。** 使用者必须确保已获得目标系统的明确授权，并遵守所在地法律法规。严禁用于任何未授权的访问、攻击或破坏行为；因使用本软件造成的一切后果由使用者自行承担。
