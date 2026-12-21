package sync

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"aspartame/internal/model"
)

// 导出/同步用的 JSON 格式常量（与 Java ShellCardCodec 一致）。
const (
	Magic         = "ASPARTAME-CARD"
	FormatVersion = 1
)

// cardFields 是卡片在 JSON 里的字段顺序（与 Java ShellCardCodec.toMap 一致）。
//
// 偏差（stage3 计划 #2）：不含 availableExecFunc —— Go 本地库没有该列，
// Java web 端的 toMap 也没有它，只有 GUI 内存里有。
type cardFields struct {
	Name               string `json:"name"`
	URL                string `json:"url"`
	Password           string `json:"password"`
	Type               string `json:"type"`
	Remark             string `json:"remark"`
	OS                 string `json:"os"`
	LastOnlineTime     string `json:"lastOnlineTime"`
	AspartameVersion   string `json:"aspartameVersion"`
	Charset            string `json:"charset"`
	Encryptor          string `json:"encryptor"`
	Group              string `json:"group"`
	CustomHeader       string `json:"customHeader"`
	CreateTime         string `json:"createTime"`
	UseProxy           bool   `json:"useProxy"`
	ProxyHost          string `json:"proxyHost"`
	ProxyPort          string `json:"proxyPort"`
	ProxyUsername      string `json:"proxyUsername"`
	ProxyPassword      string `json:"proxyPassword"`
	ProxyTemplateName  string `json:"proxyTemplateName"`
	RSAKeyID           string `json:"rsaKeyId"`
	HMACKeyBase64      string `json:"hmacKeyBase64"`
	WebshellDir        string `json:"webshellDir"`
	WebshellDirManual  bool   `json:"webshellDirManual"`
	AgentURL           string `json:"agentUrl"`
	AgentAESKeyBase64  string `json:"agentAesKeyBase64"`
	AgentIVBase64      string `json:"agentIvBase64"`
	AgentHMACKeyBase64 string `json:"agentHmacKeyBase64"`
	AgentLang          string `json:"agentLang"`
	// MAGIC v3 元数据：为空时不出现在 JSON 里，保持旧卡片同步签名不变。
	MagicPrimeHex string `json:"magicPrimeHex,omitempty"`
	MagicRootHex  string `json:"magicRootHex,omitempty"`
	MagicRootPath string `json:"magicRootPath,omitempty"`
}

// cardPack 是"单张卡片整包"：magic/v 与卡片字段平铺在同一层（Java ShellCardCodec.toJson）。
type cardPack struct {
	Magic string `json:"magic"`
	V     int    `json:"v"`
	cardFields
}

// arrayPack 是多卡数组包（Java ShellCardCodec.toJsonArray / 同步上传载荷）。
type arrayPack struct {
	Magic  string       `json:"magic"`
	V      int          `json:"v"`
	Shells []cardFields `json:"shells"`
}

// ToJSONCard 把单张卡片序列化成带 magic/v 的完整包（导出/复制给对方用）。
func ToJSONCard(c model.Card) string {
	return marshalJSON(cardPack{Magic: Magic, V: FormatVersion, cardFields: toFields(c)}, true)
}

// ToJSONArray 把多张卡片序列化成数组包（导出文件用；2 空格缩进，关闭 HTML 转义——对齐 Java Gson pretty）。
func ToJSONArray(cards []model.Card) string {
	return marshalJSON(arrayPack{Magic: Magic, V: FormatVersion, Shells: fieldsOf(cards)}, true)
}

// ToJSONArrayCompact 同 ToJSONArray 但输出紧凑 JSON（同步请求体用；签名覆盖的就是这段字节）。
func ToJSONArrayCompact(cards []model.Card) string {
	return marshalJSON(arrayPack{Magic: Magic, V: FormatVersion, Shells: fieldsOf(cards)}, false)
}

// ParseObject 把一段 JSON 解析成对象字段表；不是合法 JSON 对象时返回 nil。
func ParseObject(s string) map[string]any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil
	}
	m, _ := v.(map[string]any)
	return m
}

// ListFromJSON 把一段卡片 JSON 解析成卡片列表，兼容三种形态（Java ShellCardCodec.listFromJson）：
//
//  1. {"magic":..,"shells":[...]} 数组包
//  2. [ {...}, {...} ] 裸数组
//  3. {...} 单个对象（含 magic 完整包或 web 端裸字段对象）
//
// name 与 url 都为空的条目会被丢弃。
func ListFromJSON(s string) []model.Card {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil
	}
	return cardsFromRoot(root)
}

// cardsFromRoot 处理已解码的 JSON 根节点（三形态判定）。
func cardsFromRoot(root any) []model.Card {
	switch v := root.(type) {
	case []any:
		out := make([]model.Card, 0, len(v))
		for _, e := range v {
			if c, ok := cardFromAny(e); ok {
				out = append(out, c)
			}
		}
		return out
	case map[string]any:
		if shells, exists := v["shells"]; exists {
			if arr, ok := shells.([]any); ok {
				out := make([]model.Card, 0, len(arr))
				for _, e := range arr {
					if c, ok := cardFromAny(e); ok {
						out = append(out, c)
					}
				}
				return out
			}
		}
		if c, ok := cardFromAny(v); ok {
			return []model.Card{c}
		}
	}
	return nil
}

// cardFromAny 把 JSON 元素转成 Card；非对象 / 空卡片（name 与 url 都空）返回 false。
func cardFromAny(e any) (model.Card, bool) {
	m, ok := e.(map[string]any)
	if !ok {
		return model.Card{}, false
	}
	return cardFromMap(m)
}

// cardFromMap 按 Java ShellCardCodec.fromMap 逐字段映射（缺失字段退化为空串/默认值）。
func cardFromMap(m map[string]any) (model.Card, bool) {
	c := model.Card{
		Name:               str(m, "name"),
		URL:                str(m, "url"),
		Password:           str(m, "password"),
		Type:               str(m, "type"),
		Remark:             str(m, "remark"),
		OS:                 str(m, "os"),
		LastOnlineTime:     str(m, "lastOnlineTime"),
		AspartameVersion:   str(m, "aspartameVersion"),
		Charset:            str(m, "charset"),
		Encryptor:          str(m, "encryptor"),
		Group:              str(m, "group"),
		CustomHeader:       str(m, "customHeader"),
		CreateTime:         str(m, "createTime"),
		UseProxy:           boolVal(m, "useProxy"),
		ProxyHost:          str(m, "proxyHost"),
		ProxyPort:          str(m, "proxyPort"),
		ProxyUsername:      str(m, "proxyUsername"),
		ProxyPassword:      str(m, "proxyPassword"),
		ProxyTemplateName:  str(m, "proxyTemplateName"),
		RSAKeyID:           str(m, "rsaKeyId"),
		HMACKeyBase64:      str(m, "hmacKeyBase64"),
		WebshellDir:        str(m, "webshellDir"),
		WebshellDirManual:  boolVal(m, "webshellDirManual"),
		AgentURL:           str(m, "agentUrl"),
		AgentAESKeyBase64:  str(m, "agentAesKeyBase64"),
		AgentIVBase64:      str(m, "agentIvBase64"),
		AgentHMACKeyBase64: str(m, "agentHmacKeyBase64"),
		AgentLang:          str(m, "agentLang"),
		MagicPrimeHex:      str(m, "magicPrimeHex"),
		MagicRootHex:       str(m, "magicRootHex"),
		MagicRootPath:      str(m, "magicRootPath"),
	}
	if c.Charset == "" {
		c.Charset = "UTF-8" // Java：charset 空 → "UTF-8"
	}
	if strings.TrimSpace(c.Name) == "" && strings.TrimSpace(c.URL) == "" {
		return model.Card{}, false // 不是一张卡片
	}
	c.Alive = c.LastOnlineTime != ""
	return c, true
}

// WireCards 返回可直接嵌入 JSON 响应的卡片数组（pull 响应用；字段顺序与导出/同步载荷一致）。
func WireCards(cards []model.Card) any { return fieldsOf(cards) }

// cardsFromAny 处理"pull 响应里的 cards 字段"：数组（服务端标准形态）或 JSON 字符串。
func cardsFromAny(v any) []model.Card {
	if v == nil {
		return nil
	}
	if s, ok := v.(string); ok {
		return ListFromJSON(s)
	}
	return cardsFromRoot(v)
}

// toFields 把 Card 转成有序字段结构。
func toFields(c model.Card) cardFields {
	return cardFields{
		Name:               c.Name,
		URL:                c.URL,
		Password:           c.Password,
		Type:               c.Type,
		Remark:             c.Remark,
		OS:                 c.OS,
		LastOnlineTime:     c.LastOnlineTime,
		AspartameVersion:   c.AspartameVersion,
		Charset:            orDefault(c.Charset, "UTF-8"),
		Encryptor:          c.Encryptor,
		Group:              c.Group,
		CustomHeader:       c.CustomHeader,
		CreateTime:         c.CreateTime,
		UseProxy:           c.UseProxy,
		ProxyHost:          c.ProxyHost,
		ProxyPort:          c.ProxyPort,
		ProxyUsername:      c.ProxyUsername,
		ProxyPassword:      c.ProxyPassword,
		ProxyTemplateName:  c.ProxyTemplateName,
		RSAKeyID:           c.RSAKeyID,
		HMACKeyBase64:      c.HMACKeyBase64,
		WebshellDir:        c.WebshellDir,
		WebshellDirManual:  c.WebshellDirManual,
		AgentURL:           c.AgentURL,
		AgentAESKeyBase64:  c.AgentAESKeyBase64,
		AgentIVBase64:      c.AgentIVBase64,
		AgentHMACKeyBase64: c.AgentHMACKeyBase64,
		AgentLang:          c.AgentLang,
		MagicPrimeHex:      c.MagicPrimeHex,
		MagicRootHex:       c.MagicRootHex,
		MagicRootPath:      c.MagicRootPath,
	}
}

func fieldsOf(cards []model.Card) []cardFields {
	out := make([]cardFields, 0, len(cards))
	for _, c := range cards {
		out = append(out, toFields(c))
	}
	return out
}

// marshalJSON 序列化（关闭 HTML 转义——对齐 Java GsonBuilder.disableHtmlEscaping）。
func marshalJSON(v any, pretty bool) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if pretty {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(v); err != nil {
		// 纯 struct/切片编码不会失败；真出现说明内存级故障
		panic("sync: 序列化卡片失败: " + err.Error())
	}
	return strings.TrimRight(buf.String(), "\n")
}

// str 取字符串字段（宽容：数字/布尔转字符串，nil → ""）——对等 Java String.valueOf 语义。
func str(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		if t {
			return "true"
		}
		return "false"
	default:
		return fmt.Sprint(t)
	}
}

// boolVal 宽容解析布尔（bool / 非 0 数字 / 忽略大小写的 "true"）——对等 Java ShellCardCodec.bool。
func boolVal(m map[string]any, key string) bool {
	switch t := m[key].(type) {
	case bool:
		return t
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return i != 0
		}
		if f, err := t.Float64(); err == nil {
			return f != 0
		}
		return false
	case float64:
		return t != 0
	case string:
		return strings.EqualFold(strings.TrimSpace(t), "true")
	default:
		return false
	}
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
