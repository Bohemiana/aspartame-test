package model

// Card 是一张 webshell 连接卡片（表 aspartames）。
//
// JSON 字段对齐 aspartame-web 的 /api/shells（convertToShellList）：
// 历史键名保持原样；id/webshellDir/agent* 是 Go 版补充字段（JQ 兼容超集）。
type Card struct {
	ID               int64  `json:"id"`
	Name             string `json:"name"`
	URL              string `json:"url"`
	Password         string `json:"password"`
	Type             string `json:"type"`
	Remark           string `json:"remark"`
	OS               string `json:"os"`
	LastOnlineTime   string `json:"lastOnlineTime"`
	AspartameVersion string `json:"aspartameVersion"`
	// AvailableExecFunc 是探活时目标报告的 PHP 可用命令执行函数（system/shell_exec/.../none）。
	// Java 只存内存，Go 落库（多一列 available_exec_func），重启后无需先测活即可执行命令。
	AvailableExecFunc string `json:"availableExecFunc"`
	Charset           string `json:"charset"`
	Encryptor         string `json:"encryptor"`
	Group             string `json:"group"`
	CustomHeader      string `json:"customHeader"`
	CreateTime        string `json:"createTime"`

	// 代理（每卡片独立，Java 版语义）
	UseProxy          bool   `json:"useProxy"`
	ProxyHost         string `json:"proxyHost"`
	ProxyPort         string `json:"proxyPort"`
	ProxyUsername     string `json:"proxyUsername"`
	ProxyPassword     string `json:"proxyPassword"`
	ProxyTemplateName string `json:"proxyTemplateName"`

	RSAKeyID      string `json:"rsaKeyId"`
	HMACKeyBase64 string `json:"hmacKeyBase64"`
	WebshellDir   string `json:"webshellDir"`
	// WebshellDirManual 表示用户明确指定目录；自动探测不得覆盖 webshell_dir。按卡片保存。
	WebshellDirManual bool `json:"webshellDirManual"`

	// MAGIC v3 客户端元数据。
	// MagicPrimeHex 是生成 shell 时随机写入壳里的 2048 位素数（hex）。客户端做
	// 一次性 DH 必须与壳共用同一个 p，所以它必须随卡片保存（p 是公开参数）。
	MagicPrimeHex string `json:"magicPrimeHex"`
	// MagicRootHex/MagicRootPath 仅保留兼容旧卡：ASP 的 MAGIC 与 MAGIC_XOR
	// 均已改走 X25519 换根，不再使用这两个字段（旧纯棘轮壳已不兼容）。
	MagicRootHex  string `json:"magicRootHex"`
	MagicRootPath string `json:"magicRootPath"`

	// 已上传 Agent 的信息（URL + 密钥）
	AgentURL           string `json:"agentUrl"`
	AgentAESKeyBase64  string `json:"agentAesKeyBase64"`
	AgentIVBase64      string `json:"agentIvBase64"`
	AgentHMACKeyBase64 string `json:"agentHmacKeyBase64"`
	AgentLang          string `json:"agentLang"`

	// PHP disable_functions 固定绕过手法（由「安全 → 绕过 Disable」创建卡片时写入）。
	// BypassFiles 是 JSON 数组（远端 .so 等文件路径），BypassTrigger 是 LD_PRELOAD 触发函数。
	BypassMethod  string `json:"bypassMethod,omitempty"`
	BypassFiles   string `json:"bypassFiles,omitempty"`
	BypassTrigger string `json:"bypassTrigger,omitempty"`

	// Alive 是派生字段（不入库）：与 Java 版一致 —— 有 lastOnlineTime 即视为曾在线。
	Alive bool `json:"alive"`
}

// Normalize 补齐空值（列表展示与写库前的统一口径）。
func (c *Card) Normalize() {
	if c.Charset == "" {
		c.Charset = "UTF-8"
	}
	if c.Type == "" {
		c.Type = "PHP"
	}
	c.Alive = c.LastOnlineTime != ""
}

// Display 返回 "name  url" 形式的一行摘要（迁移预览/日志用，不含敏感字段）。
func (c *Card) Display() string {
	out := c.Name
	if c.URL != "" {
		out += "  " + c.URL
	}
	if c.Type != "" {
		out += "  [" + c.Type + "]"
	}
	return out
}

// Settings 是 settings 表的单行配置（id=1），JSON 键与 Java loadSettings() 一致。
type Settings struct {
	ProxyEnabled    bool    `json:"proxy_enabled"`
	ProxyHost       string  `json:"proxy_host"`
	ProxyPort       string  `json:"proxy_port"`
	ProxyUsername   string  `json:"proxy_username"`
	ProxyPassword   string  `json:"proxy_password"`
	ZoomScale       float64 `json:"zoom_scale"`
	DarkMode        bool    `json:"dark_mode"`
	PingTargets     string  `json:"ping_targets"`
	DNSTargets      string  `json:"dns_targets"`
	Language        string  `json:"language"`
	SplashEnabled   bool    `json:"splash_enabled"`
	SplashImagePath string  `json:"splash_image_path"`
}

// DefaultSettings 返回与 Java 版 CREATE TABLE 默认值完全一致的初始设置。
func DefaultSettings() Settings {
	return Settings{
		ProxyHost:       "127.0.0.1",
		ProxyPort:       "8080",
		ProxyUsername:   "admin",
		ProxyPassword:   "admin",
		ZoomScale:       1.0,
		PingTargets:     "8.8.8.8, 1.1.1.1, 114.114.114.114",
		DNSTargets:      "google.com, baidu.com, qq.com",
		Language:        "zh",
		SplashEnabled:   true,
		SplashImagePath: "/icons/manic.jpg",
	}
}

// RSAKey 是 rsa_keys 表的一行。
type RSAKey struct {
	ID         int64  `json:"id,omitempty"`
	Name       string `json:"name"`
	PublicKey  string `json:"publicKey"`
	PrivateKey string `json:"privateKey"`
	CreateTime string `json:"createTime"`
}

// ProxyTemplate 是 proxy_templates 表的一行（全局代理解析模板）。
type ProxyTemplate struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Host     string `json:"host"`
	Port     string `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
	Enabled  bool   `json:"enabled"`
}

// DBConnection 是 db_connections 表的一行（数据库工作台保存的连接）。
// Card 是所属 WebShell 卡片名：连接按卡片隔离，不同卡片互相不可见。
type DBConnection struct {
	ID       int64  `json:"id"`
	Card     string `json:"card"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Database string `json:"database"`
	Username string `json:"username"`
	Password string `json:"password"`
	// Sid 为 true 时按 Oracle SID 连接（DB24：等价 Java thin @host:port:SID）。
	Sid bool `json:"sid,omitempty"`
}

// ReverseShellEntry 是 reverse_shell_history 表的一行。
type ReverseShellEntry struct {
	IP   string `json:"ip"`
	Port string `json:"port"`
	Type string `json:"type"`
	// Method 是上次使用的具体手法（普通=bash/powershell，混淆=方法名，RB9）。
	Method   string `json:"method,omitempty"`
	LastUsed string `json:"lastUsed"`
}

// Session 是 shell_sessions 表的一行（Go 版新增：ECDH 会话缓存；MAGIC v3 不再落库）。
type Session struct {
	Name     string `json:"name"`     // 卡片名
	Proto    string `json:"proto"`    // ecdh（magic 旧记录仅存在于历史库）
	SID      string `json:"sid"`      // 会话 ID（hex）
	Uses     int    `json:"uses"`     // 已用次数
	LastSeen string `json:"lastSeen"` // RFC3339
	Secret   string `json:"secret"`   // 协议私有数据（如 K_sess base64），Stage 2 定义
}

// AgentInfoUpdate 描述"只更新非空 agent 字段"的一次局部更新（Java updateAgentInfo 语义）。
// nil 指针=该列不变；空字符串=写入空值。
type AgentInfoUpdate struct {
	URL           *string
	AESKeyBase64  *string
	IVBase64      *string
	HMACKeyBase64 *string
	Lang          *string
}

// Columns 把非 nil 字段翻译成 SQL SET 片段与参数。
func (u AgentInfoUpdate) Columns() ([]string, []any) {
	var sets []string
	var vals []any
	add := func(col string, v *string) {
		if v != nil {
			sets = append(sets, col+" = ?")
			vals = append(vals, *v)
		}
	}
	add("agent_url", u.URL)
	add("agent_aes_key_base64", u.AESKeyBase64)
	add("agent_iv_base64", u.IVBase64)
	add("agent_hmac_key_base64", u.HMACKeyBase64)
	add("agent_lang", u.Lang)
	return sets, vals
}
