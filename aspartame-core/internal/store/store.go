package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	_ "modernc.org/sqlite" // 纯 Go SQLite 驱动：无 cgo，交叉编译不被破坏（master-plan §5.1）
)

// Store 是本地 SQLite 存储（单写者：MaxOpenConns(1) + WAL）。
type Store struct {
	db   *sql.DB
	path string
}

// Open 打开（必要时创建）主库并保证 schema 就绪。
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("store: 数据库路径为空")
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("store: 创建数据目录失败: %w", err)
		}
	}

	db, err := sql.Open("sqlite", dsn(path, false))
	if err != nil {
		return nil, fmt.Errorf("store: 打开数据库失败: %w", err)
	}
	// 单写者：WAL 下也只有一个写连接，天然避免 SQLITE_BUSY（§8.5）。
	db.SetMaxOpenConns(1)
	db.SetConnMaxIdleTime(0)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: 数据库不可用: %w", err)
	}

	s := &Store{db: db, path: path}
	if err := s.initSchema(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Path 返回主库文件路径。
func (s *Store) Path() string { return s.path }

// DB 暴露底层 *sql.DB（仅限内部包与测试；业务代码请走本包方法）。
func (s *Store) DB() *sql.DB { return s.db }

// Close 关闭数据库（幂等）。
func (s *Store) Close() error {
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}

// dsn 生成 modernc.org/sqlite 的连接串。
// readOnly=true 用于打开旧库（迁移），绝不写它（§8.9）。
//
// 路径可能含空格/中文：交给 url 编码。Windows 盘符路径（C:/x）必须补前导斜杠，
// 否则会生成 file://C:/x（SQLite 会把 "C:" 当 authority），正确形式是 file:///C:/x。
func dsn(path string, readOnly bool) string {
	q := url.Values{}
	if readOnly {
		q.Set("mode", "ro")
	}
	q.Add("_pragma", "busy_timeout(5000)")
	if !readOnly {
		q.Add("_pragma", "journal_mode(WAL)")
		q.Add("_pragma", "synchronous(NORMAL)")
	}
	p := filepath.ToSlash(path)
	if runtime.GOOS == "windows" && !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	u := url.URL{Scheme: "file", Path: p, RawQuery: q.Encode()}
	return u.String()
}

// initSchema 建表 + 补列 + settings 默认行。
func (s *Store) initSchema(ctx context.Context) error {
	for _, stmt := range ddl {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("store: 建表失败: %w\nSQL: %s", err, stmt)
		}
	}
	if err := s.ensureColumns(ctx); err != nil {
		return err
	}
	// 旧默认探测目标迁移：去掉不可达的境外地址，只保留国内目标。
	if _, err := s.db.ExecContext(ctx,
		`UPDATE settings SET ping_targets='114.114.114.114, 223.5.5.5'
		 WHERE ping_targets IN ('8.8.8.8, 1.1.1.1, 114.114.114.114', '8.8.8.8, www.baidu.com')`); err != nil {
		return fmt.Errorf("store: 迁移 Ping 目标默认值失败: %w", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE settings SET dns_targets='baidu.com, qq.com'
		 WHERE dns_targets IN ('google.com, baidu.com, qq.com')`); err != nil {
		return fmt.Errorf("store: 迁移 DNS 目标默认值失败: %w", err)
	}
	if err := s.migrateEncryptorNames(ctx); err != nil {
		return err
	}
	// 数据库连接改为按 WebShell 隔离；升级时清掉旧的全局连接。
	if err := s.purgeLegacyDBConnections(ctx); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, insertDefaultSettings); err != nil {
		return fmt.Errorf("store: 初始化 settings 失败: %w", err)
	}
	return nil
}

// encryptorRenameKey 是旧协议名重命名的“已执行”标记（app_kv）。
// 必须只执行一次：升级后新建的 PHP EVAL 是密码表单壳，不能每次启动都被改成 INPUT_EVAL。
const encryptorRenameKey = "encryptor_rename_input_eval_v1"

// migrateEncryptorNames 一次性修正历史协议名：
//   - PHP 的 none_eval / EVAL 实际都是 php://input 壳 → INPUT_EVAL；
//   - 非 PHP 的 none_eval 维持原语义 → EVAL（JSP/ASP 等仍按无传参最简壳连接）。
func (s *Store) migrateEncryptorNames(ctx context.Context) error {
	var marker string
	err := s.db.QueryRowContext(ctx, `SELECT v FROM app_kv WHERE k = ?`, encryptorRenameKey).Scan(&marker)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("store: 读取旧协议名迁移标记失败: %w", err)
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`UPDATE aspartames SET encryptor='EVAL'
			 WHERE UPPER(encryptor)='NONE_EVAL' AND UPPER(TRIM(type))<>'PHP'`); err != nil {
			return fmt.Errorf("store: 迁移 none_eval 加密器名失败: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE aspartames SET encryptor='INPUT_EVAL'
			 WHERE UPPER(TRIM(type))='PHP' AND UPPER(encryptor) IN ('EVAL','NONE_EVAL')`); err != nil {
			return fmt.Errorf("store: 迁移 PHP eval 加密器名失败: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO app_kv(k, v) VALUES(?, ?)
			 ON CONFLICT(k) DO UPDATE SET v = excluded.v`,
			encryptorRenameKey, "1"); err != nil {
			return fmt.Errorf("store: 写入旧协议名迁移标记失败: %w", err)
		}
		return nil
	})
}

// ensureColumns 给已存在的老库补上缺失的列（等价 Java 的 ALTER ... ADD COLUMN 兼容路径）。
// 列已存在时 ALTER 报错，这里按列名先查询再决定，避免依赖错误文本。
func (s *Store) ensureColumns(ctx context.Context) error {
	for table, cols := range columnSets {
		have, err := s.columns(ctx, table)
		if err != nil {
			return err
		}
		for _, col := range cols {
			if have[col] {
				continue
			}
			stmt := fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s", table, col)
			if _, err := s.db.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("store: 补列失败 %s: %w", stmt, err)
			}
			slog.Info("store: 老库补列", "table", table, "column", col)
		}
	}
	return nil
}

// columns 返回表的列名集合（表不存在时返回空集合）。
func (s *Store) columns(ctx context.Context, table string) (map[string]bool, error) {
	return columnsOf(ctx, s.db, table)
}

// columnsOf 返回任意连接上某表的列名集合。
func columnsOf(ctx context.Context, db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, "PRAGMA table_info("+table+")")
	if err != nil {
		return nil, fmt.Errorf("store: 读取表结构失败 %s: %w", table, err)
	}
	defer rows.Close()

	cols := map[string]bool{}
	for rows.Next() {
		var (
			cid     int
			name    string
			ctype   string
			notNull int
			dflt    any
			pk      int
		)
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			return nil, fmt.Errorf("store: 解析表结构失败 %s: %w", table, err)
		}
		cols[name] = true
	}
	return cols, rows.Err()
}

// tableExists 判断表是否存在（迁移探测用）。
func (s *Store) tableExists(ctx context.Context, table string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("store: 查询表 %s 失败: %w", table, err)
	}
	return n > 0, nil
}

// countRows 统计表行数（表不存在返回 0）。
func (s *Store) countRows(ctx context.Context, table string) (int, error) {
	ok, err := s.tableExists(ctx, table)
	if err != nil || !ok {
		return 0, err
	}
	var n int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: 统计 %s 行数失败: %w", table, err)
	}
	return n, nil
}

// inTx 在一个事务里执行 fn（失败自动回滚）。
// 注意：单连接池下不要在 fn 内再调用本 Store 的方法（会等同一把连接 → 死锁）。
func (s *Store) inTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: 开启事务失败: %w", err)
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: 提交事务失败: %w", err)
	}
	return nil
}

// placeholders 生成 "?,?,?" 形式（n 个参数）。
func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}
