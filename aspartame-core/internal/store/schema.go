package store

// 本文件是 SQLite schema 的唯一真源：列名/默认值与 Java 版一字不差（迁移=按表直拷）。
//
// Java 侧口径：
//   - aspartames:        DatabaseService.java 的 CREATE TABLE + 20 余个 ALTER TABLE ADD COLUMN
//   - settings:          DatabaseService.java（单行 id=1，13 列）
//   - rsa_keys / reverse_shell_history / app_kv: DatabaseService.java
//   - proxy_templates:   network/ProxyTemplateService.java
//   - db_connections:    database/DatabaseConnectionService.java
//   - shell_sessions:    Go 版新增（master-plan §4.4），无 Java 对应

// ddl 是按执行顺序排列的建表语句（IF NOT EXISTS，幂等）。
var ddl = []string{
	`CREATE TABLE IF NOT EXISTS aspartames (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		url TEXT NOT NULL,
		password TEXT NOT NULL,
		type TEXT NOT NULL,
		remark TEXT,
		os TEXT,
		last_online_time TEXT,
		aspartame_version TEXT,
		available_exec_func TEXT,
		group_name TEXT,
		create_time TEXT,
		use_proxy INTEGER DEFAULT 0,
		proxy_host TEXT,
		proxy_port TEXT,
		proxy_username TEXT,
		proxy_password TEXT,
		proxy_template_name TEXT,
		custom_header TEXT,
		encryptor TEXT,
		charset TEXT DEFAULT 'UTF-8',
		rsa_key_id TEXT,
		hmac_key_base64 TEXT,
		webshell_dir TEXT,
		webshell_dir_manual INTEGER DEFAULT 0,
		agent_url TEXT,
		agent_aes_key_base64 TEXT,
		agent_iv_base64 TEXT,
		agent_hmac_key_base64 TEXT,
		agent_lang TEXT,
		magic_prime_hex TEXT,
		magic_root_hex TEXT,
		magic_root_path TEXT,
		bypass_method TEXT,
		bypass_files TEXT,
		bypass_trigger TEXT)`,

	`CREATE TABLE IF NOT EXISTS rsa_keys (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL UNIQUE,
		public_key TEXT NOT NULL,
		private_key TEXT NOT NULL,
		create_time TEXT)`,

	`CREATE TABLE IF NOT EXISTS settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		proxy_enabled INTEGER DEFAULT 0,
		proxy_host TEXT DEFAULT '127.0.0.1',
		proxy_port TEXT DEFAULT '8080',
		proxy_username TEXT DEFAULT 'admin',
		proxy_password TEXT DEFAULT 'admin',
		zoom_scale REAL DEFAULT 1.0,
		dark_mode INTEGER DEFAULT 0,
		ping_targets TEXT DEFAULT '114.114.114.114, 223.5.5.5',
		dns_targets TEXT DEFAULT 'baidu.com, qq.com',
		language TEXT DEFAULT 'zh',
		splash_enabled INTEGER DEFAULT 1,
		splash_image_path TEXT DEFAULT '/icons/manic.jpg')`,

	`CREATE TABLE IF NOT EXISTS reverse_shell_history (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ip TEXT NOT NULL,
		port TEXT NOT NULL,
		type TEXT NOT NULL,
		method TEXT NOT NULL DEFAULT '',
		last_used TEXT)`,

	`CREATE TABLE IF NOT EXISTS app_kv (
		k TEXT PRIMARY KEY,
		v TEXT)`,

	`CREATE TABLE IF NOT EXISTS proxy_templates (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL UNIQUE,
		host TEXT NOT NULL,
		port TEXT NOT NULL,
		username TEXT,
		password TEXT,
		enabled INTEGER DEFAULT 1)`,

	`CREATE TABLE IF NOT EXISTS db_connections (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		card TEXT NOT NULL DEFAULT '',
		name TEXT NOT NULL,
		type TEXT NOT NULL,
		host TEXT NOT NULL,
		port INTEGER NOT NULL,
		database TEXT NOT NULL,
		username TEXT NOT NULL,
		password TEXT NOT NULL,
		sid INTEGER DEFAULT 0)`,

	// Go 版新增：ECDH 会话缓存（MAGIC v3 链值只驻内存；历史 magic 记录不再读取）。
	`CREATE TABLE IF NOT EXISTS shell_sessions (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		proto TEXT NOT NULL,
		sid TEXT NOT NULL,
		uses INTEGER NOT NULL DEFAULT 0,
		last_seen TEXT,
		secret_b64 TEXT,
		UNIQUE(name, proto))`,

	// 内存马注入记录（右键注入/卸载用；filterName 是卸载的唯一凭据）。
	`CREATE TABLE IF NOT EXISTS memshell_records (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			card TEXT NOT NULL,
			filter_name TEXT NOT NULL,
			url_pattern TEXT NOT NULL,
			protocol TEXT NOT NULL,
			class_name TEXT NOT NULL DEFAULT '',
			created_at TEXT,
			UNIQUE(card, filter_name))`,

	// 服务版审计：登录 / 平台同步记录。只追加，触发器在数据库层禁止 UPDATE/DELETE。
	`CREATE TABLE IF NOT EXISTS audit_events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ts TEXT NOT NULL,
		kind TEXT NOT NULL,
		ip TEXT NOT NULL DEFAULT '',
		user_agent TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT '')`,

	`CREATE TRIGGER IF NOT EXISTS audit_events_no_update
		BEFORE UPDATE ON audit_events
		BEGIN
			SELECT RAISE(ABORT, 'audit_events is append-only');
		END`,

	`CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
		BEFORE DELETE ON audit_events
		BEGIN
			SELECT RAISE(ABORT, 'audit_events is append-only');
		END`,
}

// columnSets 是每张表的"完整列集合"（老库兼容：缺列自动 ALTER 补齐）。
var columnSets = map[string][]string{
	"aspartames": {
		"os", "last_online_time", "aspartame_version", "group_name", "create_time",
		"available_exec_func",
		"use_proxy", "proxy_host", "proxy_port", "proxy_username", "proxy_password",
		"proxy_template_name", "custom_header", "encryptor", "charset", "rsa_key_id",
		"hmac_key_base64", "webshell_dir", "webshell_dir_manual",
		"agent_url", "agent_aes_key_base64", "agent_iv_base64", "agent_hmac_key_base64", "agent_lang",
		"magic_prime_hex", "magic_root_hex", "magic_root_path",
		"bypass_method", "bypass_files", "bypass_trigger",
	},
	"settings": {
		"dark_mode", "ping_targets", "dns_targets", "language", "splash_enabled", "splash_image_path",
	},
	"db_connections": {
		"sid", "card",
	},
	"reverse_shell_history": {
		"method",
	},
}

// knownTables 是迁移/预览关心的表（顺序=导入顺序，先主数据后附属）。
var knownTables = []string{
	"aspartames",
	"rsa_keys",
	"settings",
	"proxy_templates",
	"db_connections",
	"reverse_shell_history",
	"app_kv",
}

// 默认 settings 行（与 Java 版 INSERT OR IGNORE 的初值完全一致）。
const insertDefaultSettings = `INSERT OR IGNORE INTO settings
	(id, proxy_enabled, proxy_host, proxy_port, proxy_username, proxy_password, zoom_scale,
	 dark_mode, ping_targets, dns_targets, language, splash_enabled, splash_image_path)
	VALUES (1, 0, '127.0.0.1', '8080', 'admin', 'admin', 1.0, 0,
	 '114.114.114.114, 223.5.5.5', 'baidu.com, qq.com', 'zh', 1, '/icons/manic.jpg')`
