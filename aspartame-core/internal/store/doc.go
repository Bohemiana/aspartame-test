// Package store 是本地 SQLite 存储层，对等 Java 版 service/database/DatabaseService.java。
//
// 设计要点（master-plan §4.4 / §8.9）：
//   - 单一数据库 aspartame.db（首次启动自动建 schema），列名与 Java 版一字不差，迁移=按表复制；
//   - 七张表：aspartames、settings、rsa_keys、reverse_shell_history、app_kv、proxy_templates、db_connections；
//   - 新表：shell_sessions（ECDH 会话复用；MAGIC v3 不落库）、migrated_v1（迁移标记）；
//   - 单写者：SetMaxOpenConns(1) + WAL，避免锁竞争；禁止长事务（迁移除外）。
package store
