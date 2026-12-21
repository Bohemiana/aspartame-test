package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"aspartame/internal/model"
)

// ErrNotFound 表示目标记录不存在。
var ErrNotFound = errors.New("记录不存在")

// cardFields 是卡片表的列（顺序固定，读写共用）。
var cardFields = []string{
	"id", "name", "url", "password", "type", "remark", "os", "last_online_time", "aspartame_version",
	"available_exec_func",
	"group_name", "create_time", "use_proxy", "proxy_host", "proxy_port", "proxy_username", "proxy_password",
	"proxy_template_name", "custom_header", "encryptor", "charset", "rsa_key_id", "hmac_key_base64", "webshell_dir", "webshell_dir_manual",
	"agent_url", "agent_aes_key_base64", "agent_iv_base64", "agent_hmac_key_base64", "agent_lang",
	"magic_prime_hex", "magic_root_hex", "magic_root_path",
	"bypass_method", "bypass_files", "bypass_trigger",
}

// cardColumns 是逗号分隔的列名（迁移按列交集复制时用来定顺序）。
var cardColumns = strings.Join(cardFields, ", ")

// cardSelect 生成 SELECT 列表：文本列统一 COALESCE(…, ”)，避免老库 NULL 扫进 string 报错
// （Java 侧 rs.getString 对 NULL 返回 null，Go 这里统一退化成空串）。
func cardSelect() string {
	out := make([]string, 0, len(cardFields))
	for _, c := range cardFields {
		switch c {
		case "id", "use_proxy":
			out = append(out, c)
		case "webshell_dir_manual":
			// ensureColumns 给老库补列时不会带 DEFAULT；NULL 必须读成“未手动指定”。
			out = append(out, "COALESCE("+c+", 0)")
		default:
			out = append(out, "COALESCE("+c+", '')")
		}
	}
	return strings.Join(out, ", ")
}

// ListCards 返回全部卡片（同名取最新一条，按 create_time 升序）——与 Java getAllAspartames 完全同口径。
func (s *Store) ListCards(ctx context.Context) ([]model.Card, error) {
	q := `SELECT ` + cardSelect() + ` FROM aspartames
		WHERE id IN (SELECT MAX(id) FROM aspartames GROUP BY name)
		ORDER BY create_time ASC, id ASC`
	return s.queryCards(ctx, q)
}

// GetCardByName 按名称取最新一条（Java getAspartameByName 口径）。
func (s *Store) GetCardByName(ctx context.Context, name string) (*model.Card, error) {
	if name == "" {
		return nil, ErrNotFound
	}
	q := `SELECT ` + cardSelect() + ` FROM aspartames WHERE name = ? ORDER BY id DESC LIMIT 1`
	cards, err := s.queryCards(ctx, q, name)
	if err != nil {
		return nil, err
	}
	if len(cards) == 0 {
		return nil, ErrNotFound
	}
	return &cards[0], nil
}

// AddCard 插入一张卡片；CreateTime 为空时自动填当前时间（Java addAspartame 语义）。
func (s *Store) AddCard(ctx context.Context, c *model.Card) (int64, error) {
	c.Normalize()
	if c.CreateTime == "" {
		c.CreateTime = nowStamp()
	}
	var id int64
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO aspartames
			(name, url, password, type, remark, os, last_online_time, aspartame_version, available_exec_func,
			 group_name, create_time, use_proxy, proxy_host, proxy_port, proxy_username, proxy_password,
			 proxy_template_name, custom_header, encryptor, charset, rsa_key_id, hmac_key_base64, webshell_dir, webshell_dir_manual,
			 agent_url, agent_aes_key_base64, agent_iv_base64, agent_hmac_key_base64, agent_lang,
			 magic_prime_hex, magic_root_hex, magic_root_path,
			 bypass_method, bypass_files, bypass_trigger)
			VALUES (`+placeholders(35)+`)`,
			c.Name, c.URL, c.Password, c.Type, c.Remark, c.OS, c.LastOnlineTime, c.AspartameVersion, c.AvailableExecFunc,
			c.Group, c.CreateTime, boolInt(c.UseProxy), c.ProxyHost, c.ProxyPort, c.ProxyUsername, c.ProxyPassword,
			c.ProxyTemplateName, c.CustomHeader, c.Encryptor, c.Charset, c.RSAKeyID, c.HMACKeyBase64, c.WebshellDir, boolInt(c.WebshellDirManual),
			c.AgentURL, c.AgentAESKeyBase64, c.AgentIVBase64, c.AgentHMACKeyBase64, c.AgentLang,
			c.MagicPrimeHex, c.MagicRootHex, c.MagicRootPath,
			c.BypassMethod, c.BypassFiles, c.BypassTrigger)
		if err != nil {
			return fmt.Errorf("store: 插入卡片失败: %w", err)
		}
		id, err = res.LastInsertId()
		return err
	})
	if err != nil {
		return 0, err
	}
	c.ID = id
	c.Alive = c.LastOnlineTime != ""
	return id, nil
}

// UpdateCard 按原始名定位、整体更新一张卡片（Java updateAspartame(item, originalName) 语义：
// 同名多条时命中最新的一条，名称允许被改）。
func (s *Store) UpdateCard(ctx context.Context, c *model.Card, originalName string) error {
	c.Normalize()
	if originalName == "" {
		originalName = c.Name
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE aspartames SET
			name = ?, url = ?, password = ?, type = ?, available_exec_func = ?, remark = ?, group_name = ?,
			use_proxy = ?, proxy_host = ?, proxy_port = ?, proxy_username = ?, proxy_password = ?,
			proxy_template_name = ?, custom_header = ?, encryptor = ?, charset = ?, rsa_key_id = ?,
			hmac_key_base64 = ?, webshell_dir = ?, webshell_dir_manual = ?,
			agent_url = ?, agent_aes_key_base64 = ?, agent_iv_base64 = ?, agent_hmac_key_base64 = ?, agent_lang = ?,
			magic_prime_hex = ?, magic_root_hex = ?, magic_root_path = ?,
			bypass_method = ?, bypass_files = ?, bypass_trigger = ?
			WHERE id = (SELECT id FROM aspartames WHERE name = ? ORDER BY id DESC LIMIT 1)`,
			c.Name, c.URL, c.Password, c.Type, c.AvailableExecFunc, c.Remark, c.Group,
			boolInt(c.UseProxy), c.ProxyHost, c.ProxyPort, c.ProxyUsername, c.ProxyPassword,
			c.ProxyTemplateName, c.CustomHeader, c.Encryptor, c.Charset, c.RSAKeyID,
			c.HMACKeyBase64, c.WebshellDir, boolInt(c.WebshellDirManual),
			c.AgentURL, c.AgentAESKeyBase64, c.AgentIVBase64, c.AgentHMACKeyBase64, c.AgentLang,
			c.MagicPrimeHex, c.MagicRootHex, c.MagicRootPath,
			c.BypassMethod, c.BypassFiles, c.BypassTrigger,
			originalName)
		if err != nil {
			return fmt.Errorf("store: 更新卡片失败: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		// 卡片改名时同步数据库连接的归属，避免连接变成孤立记录。
		if c.Name != originalName {
			if _, err := tx.ExecContext(ctx,
				`UPDATE db_connections SET card = ? WHERE COALESCE(card, '') = ?`, c.Name, originalName); err != nil {
				return fmt.Errorf("store: 同步数据库连接归属失败: %w", err)
			}
		}
		return nil
	})
}

// DeleteCardByName 按名称删除最新一条（Java deleteAspartame 语义）。
func (s *Store) DeleteCardByName(ctx context.Context, name string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`DELETE FROM aspartames WHERE id = (SELECT id FROM aspartames WHERE name = ? ORDER BY id DESC LIMIT 1)`, name)
		if err != nil {
			return fmt.Errorf("store: 删除卡片失败: %w", err)
		}
		// 级联删除该卡片的数据库连接，防止同名新卡片继承旧连接。
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM db_connections WHERE COALESCE(card, '') = ?`, name); err != nil {
			return fmt.Errorf("store: 删除卡片数据库连接失败: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// UpdateCardRuntimeInfo 只更新运行期探测出来的四列（Java updateAspartameInfo + Go 新增的可用执行函数）。
func (s *Store) UpdateCardRuntimeInfo(ctx context.Context, name, osName, lastOnlineTime, version, execFunc string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE aspartames SET os = ?, last_online_time = ?, aspartame_version = ?,
			available_exec_func = ?
			WHERE id = (SELECT id FROM aspartames WHERE name = ? ORDER BY id DESC LIMIT 1)`,
			osName, lastOnlineTime, version, execFunc, name)
		if err != nil {
			return fmt.Errorf("store: 更新卡片运行信息失败: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// UpdateCardOS 只更新探测出来的 os 列，不覆盖 last_online/version/exec。
func (s *Store) UpdateCardOS(ctx context.Context, name, osName string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE aspartames SET os = ?
			WHERE id = (SELECT id FROM aspartames WHERE name = ? ORDER BY id DESC LIMIT 1)`,
			osName, name)
		if err != nil {
			return fmt.Errorf("store: 更新卡片 OS 失败: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// UpdateCardWebshellDir 只更新 webshell_dir（Java updateWebshellDir；空值不改）。
func (s *Store) UpdateCardWebshellDir(ctx context.Context, name, dir string) error {
	if name == "" || dir == "" {
		return nil
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE aspartames SET webshell_dir = ?
			WHERE id = (SELECT id FROM aspartames WHERE name = ? ORDER BY id DESC LIMIT 1)`, dir, name)
		if err != nil {
			return fmt.Errorf("store: 更新 webshell_dir 失败: %w", err)
		}
		return nil
	})
}

// UpdateCardAgentInfo 只更新 agent 相关列（Java updateAgentInfo；空值不改该列）。
func (s *Store) UpdateCardAgentInfo(ctx context.Context, name string, upd model.AgentInfoUpdate) error {
	sets, vals := upd.Columns()
	if len(sets) == 0 {
		return nil
	}
	q := "UPDATE aspartames SET " + joinSets(sets) +
		" WHERE id = (SELECT id FROM aspartames WHERE name = ? ORDER BY id DESC LIMIT 1)"
	vals = append(vals, name)
	return s.inTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, q, vals...)
		if err != nil {
			return fmt.Errorf("store: 更新 agent 信息失败: %w", err)
		}
		return nil
	})
}

// ListGroups 返回去重后的分组名（Java getAllGroups 口径）。
func (s *Store) ListGroups(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT DISTINCT group_name FROM aspartames WHERE group_name IS NOT NULL AND group_name != '' ORDER BY group_name`)
	if err != nil {
		return nil, fmt.Errorf("store: 查询分组失败: %w", err)
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// queryCards 执行查询并把行映射成 Card。
func (s *Store) queryCards(ctx context.Context, query string, args ...any) ([]model.Card, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 查询卡片失败: %w", err)
	}
	defer rows.Close()

	var out []model.Card
	for rows.Next() {
		c, err := scanCard(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// scanCard 把一行映射成 Card（NULL → 空串/0，与 Java mapRow 一致）。
func scanCard(rs *sql.Rows) (model.Card, error) {
	var (
		c                 model.Card
		usePrxy           int
		webshellDirManual int
	)
	err := rs.Scan(&c.ID, &c.Name, &c.URL, &c.Password, &c.Type, &c.Remark, &c.OS, &c.LastOnlineTime,
		&c.AspartameVersion, &c.AvailableExecFunc, &c.Group, &c.CreateTime, &usePrxy, &c.ProxyHost, &c.ProxyPort,
		&c.ProxyUsername, &c.ProxyPassword, &c.ProxyTemplateName, &c.CustomHeader, &c.Encryptor,
		&c.Charset, &c.RSAKeyID, &c.HMACKeyBase64, &c.WebshellDir, &webshellDirManual,
		&c.AgentURL, &c.AgentAESKeyBase64, &c.AgentIVBase64, &c.AgentHMACKeyBase64, &c.AgentLang,
		&c.MagicPrimeHex, &c.MagicRootHex, &c.MagicRootPath,
		&c.BypassMethod, &c.BypassFiles, &c.BypassTrigger)
	if err != nil {
		return c, fmt.Errorf("store: 解析卡片行失败: %w", err)
	}
	c.UseProxy = usePrxy == 1
	c.WebshellDirManual = webshellDirManual == 1
	c.Normalize()
	return c, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// nowStamp 返回 Java 版同款时间戳格式（yyyy-MM-dd HH:mm:ss，本地时区）。
func nowStamp() string { return time.Now().Format("2006-01-02 15:04:05") }

func joinSets(sets []string) string {
	out := ""
	for i, s := range sets {
		if i > 0 {
			out += ", "
		}
		out += s
	}
	return out
}
