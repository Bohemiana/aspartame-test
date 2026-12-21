package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"

	"aspartame/internal/model"
)

// LoadSettings 读取 settings 单行（id=1）；行缺失时返回 Java 默认值。
func (s *Store) LoadSettings(ctx context.Context) (model.Settings, error) {
	row := s.db.QueryRowContext(ctx, `SELECT COALESCE(proxy_enabled, 0),
		COALESCE(proxy_host, ''), COALESCE(proxy_port, ''), COALESCE(proxy_username, ''), COALESCE(proxy_password, ''),
		COALESCE(zoom_scale, 1.0), COALESCE(dark_mode, 0), COALESCE(ping_targets, ''), COALESCE(dns_targets, ''),
		COALESCE(language, 'zh'), COALESCE(splash_enabled, 1), COALESCE(splash_image_path, '')
		FROM settings WHERE id = 1`)

	var (
		st       model.Settings
		proxyEn  int
		darkMode int
		splashEn int
	)
	err := row.Scan(&proxyEn, &st.ProxyHost, &st.ProxyPort, &st.ProxyUsername, &st.ProxyPassword,
		&st.ZoomScale, &darkMode, &st.PingTargets, &st.DNSTargets, &st.Language, &splashEn, &st.SplashImagePath)
	if errors.Is(err, sql.ErrNoRows) {
		return model.DefaultSettings(), nil
	}
	if err != nil {
		return st, fmt.Errorf("store: 读取 settings 失败: %w", err)
	}
	st.ProxyEnabled = proxyEn == 1
	st.DarkMode = darkMode == 1
	st.SplashEnabled = splashEn == 1
	return st, nil
}

// SaveSettings 整体写回 settings（id=1）；先确保默认行存在。
func (s *Store) SaveSettings(ctx context.Context, st model.Settings) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, insertDefaultSettings); err != nil {
			return fmt.Errorf("store: 初始化 settings 失败: %w", err)
		}
		_, err := tx.ExecContext(ctx, `UPDATE settings SET proxy_enabled = ?, proxy_host = ?,
			proxy_port = ?, proxy_username = ?, proxy_password = ?, zoom_scale = ?, dark_mode = ?,
			ping_targets = ?, dns_targets = ?, language = ?, splash_enabled = ?, splash_image_path = ?
			WHERE id = 1`,
			boolInt(st.ProxyEnabled), st.ProxyHost, st.ProxyPort, st.ProxyUsername, st.ProxyPassword,
			st.ZoomScale, boolInt(st.DarkMode), st.PingTargets, st.DNSTargets, st.Language,
			boolInt(st.SplashEnabled), st.SplashImagePath)
		if err != nil {
			return fmt.Errorf("store: 保存 settings 失败: %w", err)
		}
		return nil
	})
}

// Setting 读取 app_kv 单键；不存在返回空串（Java loadSetting 语义）。
func (s *Store) Setting(ctx context.Context, key string) (string, error) {
	if key == "" {
		return "", nil
	}
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT v FROM app_kv WHERE k = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("store: 读取设置项 %s 失败: %w", key, err)
	}
	return v, nil
}

// SetSetting 写入 app_kv 单键（UPSERT，Java saveSetting 语义）。
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	if key == "" {
		return nil
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO app_kv(k, v) VALUES(?, ?)
			ON CONFLICT(k) DO UPDATE SET v = excluded.v`,
			key, value)
		if err != nil {
			return fmt.Errorf("store: 保存设置项 %s 失败: %w", key, err)
		}
		return nil
	})
}

// ListRSAKeys 返回全部 RSA 密钥（create_time 倒序，Java getAllRsaKeyPairs 口径）。
func (s *Store) ListRSAKeys(ctx context.Context) ([]model.RSAKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, public_key, private_key, COALESCE(create_time, '') FROM rsa_keys ORDER BY create_time DESC, id DESC`)
	if err != nil {
		return nil, fmt.Errorf("store: 查询 RSA 密钥失败: %w", err)
	}
	defer rows.Close()

	var out []model.RSAKey
	for rows.Next() {
		var k model.RSAKey
		if err := rows.Scan(&k.ID, &k.Name, &k.PublicKey, &k.PrivateKey, &k.CreateTime); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// GetRSAKeyByName 按名称取一把密钥；不存在返回 ErrNotFound。
func (s *Store) GetRSAKeyByName(ctx context.Context, name string) (*model.RSAKey, error) {
	var k model.RSAKey
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, public_key, private_key, create_time FROM rsa_keys WHERE name = ?`, name).
		Scan(&k.ID, &k.Name, &k.PublicKey, &k.PrivateKey, &k.CreateTime)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 读取 RSA 密钥失败: %w", err)
	}
	return &k, nil
}

// SaveRSAKey 新增一把密钥（名称唯一，重名报错）。
func (s *Store) SaveRSAKey(ctx context.Context, k model.RSAKey) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO rsa_keys(name, public_key, private_key, create_time) VALUES(?,?,?,?)`,
			k.Name, k.PublicKey, k.PrivateKey, k.CreateTime)
		if err != nil {
			return fmt.Errorf("store: 保存 RSA 密钥失败: %w", err)
		}
		return nil
	})
}

// DeleteRSAKey 按名称删除密钥。
func (s *Store) DeleteRSAKey(ctx context.Context, name string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM rsa_keys WHERE name = ?`, name)
		if err != nil {
			return fmt.Errorf("store: 删除 RSA 密钥失败: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// SaveReverseShellHistory 记录一条反弹 Shell 历史：已存在（ip+port+type）则只更新
// last_used 与 method（RB9：同时记住上次用的具体手法，便于回填选择）。
func (s *Store) SaveReverseShellHistory(ctx context.Context, ip, port, typ, method string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var id int64
		err := tx.QueryRowContext(ctx,
			`SELECT id FROM reverse_shell_history WHERE ip = ? AND port = ? AND type = ?`, ip, port, typ).Scan(&id)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			_, err = tx.ExecContext(ctx,
				`INSERT INTO reverse_shell_history (ip, port, type, method, last_used) VALUES (?, ?, ?, ?, ?)`,
				ip, port, typ, method, nowStamp())
		case err != nil:
			return fmt.Errorf("store: 查询反弹 Shell 历史失败: %w", err)
		default:
			_, err = tx.ExecContext(ctx,
				`UPDATE reverse_shell_history SET last_used = ?, method = ? WHERE ip = ? AND port = ? AND type = ?`,
				nowStamp(), method, ip, port, typ)
		}
		if err != nil {
			return fmt.Errorf("store: 保存反弹 Shell 历史失败: %w", err)
		}
		return nil
	})
}

// ListReverseShellHistory 返回最近使用的历史（默认 10 条，Java getReverseShellHistory 口径）。
func (s *Store) ListReverseShellHistory(ctx context.Context, limit int) ([]model.ReverseShellEntry, error) {
	if limit <= 0 {
		limit = 10
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT ip, port, type, COALESCE(method, ''), COALESCE(last_used, '') FROM reverse_shell_history
		 ORDER BY last_used DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: 查询反弹 Shell 历史失败: %w", err)
	}
	defer rows.Close()

	var out []model.ReverseShellEntry
	for rows.Next() {
		var e model.ReverseShellEntry
		if err := rows.Scan(&e.IP, &e.Port, &e.Type, &e.Method, &e.LastUsed); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// LastReverseShellConfig 返回最近一次使用的反弹 Shell 配置；没有历史时返回 nil。
func (s *Store) LastReverseShellConfig(ctx context.Context) (*model.ReverseShellEntry, error) {
	list, err := s.ListReverseShellHistory(ctx, 1)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, ErrNotFound
	}
	return &list[0], nil
}

// ListProxyTemplates 返回全部代理模板（按名称排序，Java getAllTemplates 口径）。
func (s *Store) ListProxyTemplates(ctx context.Context) ([]model.ProxyTemplate, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, host, port, COALESCE(username, ''), COALESCE(password, ''), COALESCE(enabled, 1)
		 FROM proxy_templates ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("store: 查询代理模板失败: %w", err)
	}
	defer rows.Close()

	var out []model.ProxyTemplate
	for rows.Next() {
		var t model.ProxyTemplate
		var enabled int
		if err := rows.Scan(&t.ID, &t.Name, &t.Host, &t.Port, &t.Username, &t.Password, &enabled); err != nil {
			return nil, err
		}
		t.Enabled = enabled == 1
		out = append(out, t)
	}
	return out, rows.Err()
}

// SaveProxyTemplate 新增代理模板（name 唯一）。
func (s *Store) SaveProxyTemplate(ctx context.Context, t model.ProxyTemplate) (int64, error) {
	var id int64
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`INSERT INTO proxy_templates(name, host, port, username, password, enabled) VALUES(?,?,?,?,?,?)`,
			t.Name, t.Host, t.Port, t.Username, t.Password, boolInt(t.Enabled))
		if err != nil {
			return fmt.Errorf("store: 保存代理模板失败: %w", err)
		}
		id, err = res.LastInsertId()
		return err
	})
	return id, err
}

// UpdateProxyTemplate 按 id 更新代理模板。
func (s *Store) UpdateProxyTemplate(ctx context.Context, t model.ProxyTemplate) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE proxy_templates SET name = ?, host = ?, port = ?, username = ?, password = ?, enabled = ?
			 WHERE id = ?`,
			t.Name, t.Host, t.Port, t.Username, t.Password, boolInt(t.Enabled), t.ID)
		if err != nil {
			return fmt.Errorf("store: 更新代理模板失败: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// DeleteProxyTemplate 按 id 删除代理模板。
func (s *Store) DeleteProxyTemplate(ctx context.Context, id int64) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM proxy_templates WHERE id = ?`, id)
		if err != nil {
			return fmt.Errorf("store: 删除代理模板失败: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// boolToInt 把布尔转成 SQLite 的 0/1（DB24：Oracle SID 开关）。
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ListDBConnections 返回指定 WebShell 卡片下保存的连接。
func (s *Store) ListDBConnections(ctx context.Context, card string) ([]model.DBConnection, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, COALESCE(card, ''), name, type, host, port, database, username, password, sid
		 FROM db_connections WHERE COALESCE(card, '') = ? ORDER BY id`, card)
	if err != nil {
		return nil, fmt.Errorf("store: 查询数据库连接失败: %w", err)
	}
	defer rows.Close()

	var out []model.DBConnection
	for rows.Next() {
		var c model.DBConnection
		// DB24：老库补列后 sid 可能为 NULL（ALTER 无默认值），用 NullInt64 容错。
		var sid sql.NullInt64
		if err := rows.Scan(&c.ID, &c.Card, &c.Name, &c.Type, &c.Host, &c.Port, &c.Database, &c.Username, &c.Password, &sid); err != nil {
			return nil, err
		}
		c.Sid = sid.Valid && sid.Int64 != 0
		out = append(out, c)
	}
	return out, rows.Err()
}

// purgeLegacyDBConnections 清掉按 WebShell 隔离前保存的全局连接（card 为空）。
func (s *Store) purgeLegacyDBConnections(ctx context.Context) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM db_connections WHERE TRIM(COALESCE(card, '')) = ''`)
	if err != nil {
		return fmt.Errorf("store: 清理旧数据库连接失败: %w", err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		slog.Info("store: 已删除未归属的旧数据库连接", "count", n)
	}
	return nil
}

// SaveDBConnection 新增数据库连接（Java saveConnection 语义：允许重名，靠 id 区分）。
func (s *Store) SaveDBConnection(ctx context.Context, c model.DBConnection) (int64, error) {
	var id int64
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`INSERT INTO db_connections(card, name, type, host, port, database, username, password, sid) VALUES(?,?,?,?,?,?,?,?,?)`,
			c.Card, c.Name, c.Type, c.Host, c.Port, c.Database, c.Username, c.Password, boolToInt(c.Sid))
		if err != nil {
			return fmt.Errorf("store: 保存数据库连接失败: %w", err)
		}
		id, err = res.LastInsertId()
		return err
	})
	return id, err
}

// UpdateDBConnection 按 id 更新数据库连接。
func (s *Store) UpdateDBConnection(ctx context.Context, c model.DBConnection) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE db_connections SET name = ?, type = ?, host = ?, port = ?, database = ?, username = ?, password = ?, sid = ?
			 WHERE id = ? AND COALESCE(card, '') = ?`,
			c.Name, c.Type, c.Host, c.Port, c.Database, c.Username, c.Password, boolToInt(c.Sid), c.ID, c.Card)
		if err != nil {
			return fmt.Errorf("store: 更新数据库连接失败: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// DeleteDBConnectionByID 按 id + 所属卡片删除数据库连接（web 契约 /api/db/connections/{id}）。
func (s *Store) DeleteDBConnectionByID(ctx context.Context, id int64, card string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM db_connections WHERE id = ? AND COALESCE(card, '') = ?`, id, card)
		if err != nil {
			return fmt.Errorf("store: 删除数据库连接失败: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// SaveSession 写入/更新一条协议会话缓存（Stage 2 用；UNIQUE(name, proto)）。
func (s *Store) SaveSession(ctx context.Context, sess model.Session) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO shell_sessions(name, proto, sid, uses, last_seen, secret_b64)
			VALUES(?,?,?,?,?,?)
			ON CONFLICT(name, proto) DO UPDATE SET sid = excluded.sid, uses = excluded.uses,
				last_seen = excluded.last_seen, secret_b64 = excluded.secret_b64`,
			sess.Name, sess.Proto, sess.SID, sess.Uses, sess.LastSeen, sess.Secret)
		if err != nil {
			return fmt.Errorf("store: 保存会话失败: %w", err)
		}
		return nil
	})
}

// GetSession 读取某卡片某协议的会话；不存在返回 ErrNotFound。
func (s *Store) GetSession(ctx context.Context, name, proto string) (*model.Session, error) {
	var sess model.Session
	err := s.db.QueryRowContext(ctx,
		`SELECT name, proto, sid, uses, COALESCE(last_seen, ''), COALESCE(secret_b64, '')
		 FROM shell_sessions WHERE name = ? AND proto = ?`, name, proto).
		Scan(&sess.Name, &sess.Proto, &sess.SID, &sess.Uses, &sess.LastSeen, &sess.Secret)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 读取会话失败: %w", err)
	}
	return &sess, nil
}

// DeleteSession 删除某卡片某协议的会话。
func (s *Store) DeleteSession(ctx context.Context, name, proto string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM shell_sessions WHERE name = ? AND proto = ?`, name, proto)
		if err != nil {
			return fmt.Errorf("store: 删除会话失败: %w", err)
		}
		return nil
	})
}
