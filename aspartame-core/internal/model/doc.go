// Package model 是跨层共享的数据结构，对等 Java 版 model/ 目录。
//
// 与 JSON API、SQLite 列、目标端模板共同构成"三重契约"：
//   - ShellCard（表 aspartames）：卡片/连接配置
//   - Settings（表 settings 单行 id=1）：全局设置
//   - 其余：RSA 密钥、代理模板、DB 连接、反弹 Shell 历史等
//
// 字段命名与 JSON tag 需与 aspartame-web 的接口契约保持一致（D7）。
package model
