// Package encryptor 是加密器注册表与实现，对等 Java 的 encryptor/ 包 + service/encryptor/EncryptorService。
//
// 结构：
//   - Registry：按语言注册协议名（Config），并提供 EncodeRequest / DecodeResponse 的统一下发点；
//   - codecs.go：各协议的具体算法（字节级对齐 Java，见每个函数注释里的 Java 出处）；
//   - php.go / lang.go：各语言的协议清单与形状；
//   - rsa.go：RSA+AES 混合加密（每请求状态，不复现 Java 的 lastAesKey/lastIv 可变字段，§8.4）。
//
// 重要设计（与 Java 不同，但更有意为之）：
//   - **无全局可变状态**：XOR 密码、RSA 的 AES key/IV 都由调用方传入/传出（Java EncryptorService
//     用单例字段存 lastAesKey/lastIv，并发会串数据，§3.5 明确不复现）；
//   - **16 进制/Base58/ASCII 走 UTF-8 字节**（Java 走 Java char，非 ASCII 会丢高位/越界），
//     对纯 ASCII payload（PHP/JSP/C# 源码）两者字节一致；非 ASCII 时 Go 的行为才是目标端真正期望的。
package encryptor

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"aspartame/internal/engine/connection"
)

// Config 是一个加密协议的元信息（对等 Java model/EncryptorConfig 的只读部分）。
type Config struct {
	Name             string          `json:"name"`
	Description      string          `json:"description"`
	Language         string          `json:"language"`
	Enabled          bool            `json:"enabled"`
	RequestEncoding  string          `json:"requestEncodingType"`
	ResponseDecoding string          `json:"responseDecodingType"`
	ConnectionType   connection.Type `json:"connectionType"`
	ClientCode       string          `json:"clientCode,omitempty"`
}

// Options 是编码请求时的上下文（密码/RSA 密钥/语言）。
type Options struct {
	Language string // php / jsp / asp / aspx / asmx / other（RSA 选择时用）
	Password string // XOR 密码（默认 Aspartame）
	RSA      *Key   // RSA 密钥对（encryptor == RSA 时使用）
	URL      string // 目标 URL（.NET EVAL 按目标记住程序集已下发状态）
	// ForceFull 强制 .NET EVAL 发全量容器（收到 NEED_DLL 哨兵时重试用）。
	ForceFull bool
}

// State 是一次编码产生的"解码需要的信息"（目前只有 RSA 用得上）。
type State struct {
	AESKey []byte
	IV     []byte
}

// codec 是一个协议的编解码器。
type codec interface {
	// Encode 返回 payload 与解码状态（多数协议返回 nil state）。
	Encode(data string, opts Options) (string, *State, error)
	// Decode 用 Encode 返回的状态解响应。
	Decode(data string, st *State) (string, error)
}

// Registry 是协议注册表。
type Registry struct {
	mu         sync.RWMutex
	byLanguage map[string][]*Config
	byName     map[string]*Config
	codecs     map[string]codec // key = 语言 + "\x00" + 协议名（小写）
	global     map[string]codec // key = 协议名（小写）—— 语言无关的自定义协议（other）
}

// NewRegistry 构造并注册全部内置协议（对等 Java EncryptorService 的 initialize + registry 内置）。
func NewRegistry() *Registry {
	r := &Registry{
		byLanguage: map[string][]*Config{},
		byName:     map[string]*Config{},
		codecs:     map[string]codec{},
		global:     map[string]codec{},
	}
	registerPHP(r)
	registerJSP(r)
	registerASP(r)
	registerASPX(r)
	registerASHX(r)
	registerASMX(r)
	registerOther(r)
	return r
}

// Languages 返回有协议的语言（排序）。
func (r *Registry) Languages() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.byLanguage))
	for k := range r.byLanguage {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ByLanguage 返回某语言的协议清单（大小写不敏感）。
func (r *Registry) ByLanguage(lang string) []*Config {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]*Config(nil), r.byLanguage[strings.ToLower(lang)]...)
}

// ByName 按名称取协议（大小写不敏感；None/空返回 nil）。
func (r *Registry) ByName(name string) *Config {
	if name == "" || strings.EqualFold(name, "None") {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.byName[strings.ToLower(name)]
}

// Names 返回所有协议名（排序，便于 UI/CLI 展示）。
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.byName))
	for k := range r.byName {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Headers 返回该语言+协议需要的额外请求头。
// 必须按语言查 configFor：Base58/ASCII/XOR/EVAL 在 JSP、ASP、.NET 下同名但
// 传输形态不同（raw body vs 表单），只看协议名会让 .NET 的 exec 配置污染 JSP/ASP。
// 不再发送 X-Encrypt：壳端从不读取它，纯客户端冗余且是稳定的可识别特征。
func (r *Registry) Headers(lang, name string) map[string]string {
	cfg := r.configFor(lang, name)
	if cfg == nil {
		// 显示名 Exec 没有独立 Config（按语言走 codec alias），但同样走表单。
		if strings.EqualFold(name, "Exec") {
			return map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
		}
		return map[string]string{}
	}
	h := map[string]string{}
	// Exec 模式走表单参数（request.getParameter），必须覆盖 octet-stream。
	if strings.EqualFold(cfg.RequestEncoding, "exec") {
		h["Content-Type"] = "application/x-www-form-urlencoded"
	}
	return h
}

// EncodeRequest 编码请求 payload；返回解码所需的 State。
func (r *Registry) EncodeRequest(lang, name, data string, opts Options) (string, *State, error) {
	if name == "" || strings.EqualFold(name, "None") {
		return data, nil, nil
	}
	if opts.Language == "" {
		opts.Language = lang
	}
	c := r.lookup(lang, name)
	if c == nil {
		return data, nil, nil // 与 Java 一致：未知协议原样返回
	}
	return c.Encode(data, opts)
}

// DecodeResponse 解码响应；state 必须来自对应的 EncodeRequest。
// Config.ResponseDecoding 为 none 时直接返回原文（服务端只解码请求）。
func (r *Registry) DecodeResponse(lang, name, data string, st *State) (string, error) {
	if name == "" || strings.EqualFold(name, "None") {
		return data, nil
	}
	c := r.lookup(lang, name)
	if c == nil {
		return data, nil
	}
	if cfg := r.configFor(lang, name); cfg != nil && strings.EqualFold(cfg.ResponseDecoding, "none") {
		return data, nil
	}
	return c.Decode(data, st)
}

// configFor 按语言+协议名取配置（ByName 只按名字，同名跨语言会取到最后注册的那个）。
func (r *Registry) configFor(lang, name string) *Config {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, cfg := range r.byLanguage[strings.ToLower(lang)] {
		if strings.EqualFold(cfg.Name, name) {
			return cfg
		}
	}
	return nil
}

// lookup 按"语言专属 → 全局"顺序找 codec。
func (r *Registry) lookup(lang, name string) codec {
	key := strings.ToLower(lang) + "\x00" + strings.ToLower(name)
	r.mu.RLock()
	defer r.mu.RUnlock()
	if c, ok := r.codecs[key]; ok {
		return c
	}
	if c, ok := r.global[strings.ToLower(name)]; ok {
		return c
	}
	return nil
}

// register 注册一个协议（config + 编解码器）。
// globalCodec=true 时该协议对任何语言可用（如 other 的自定义协议）。
func (r *Registry) register(cfg *Config, c codec, globalCodec bool) {
	lang := strings.ToLower(cfg.Language)
	cfg.Enabled = true
	if cfg.ConnectionType == "" {
		cfg.ConnectionType = connection.Resolve(lang, cfg.Name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.byLanguage[lang] = append(r.byLanguage[lang], cfg)
	r.byName[strings.ToLower(cfg.Name)] = cfg
	if c != nil {
		if globalCodec {
			r.global[strings.ToLower(cfg.Name)] = c
		} else {
			r.codecs[lang+"\x00"+strings.ToLower(cfg.Name)] = c
		}
	}
}

// registerGlobalCodec 只注册"名字 → 编解码器"（不进语言列表；Java CustomEncryptors 的示例协议如此）。
func (r *Registry) registerGlobalCodec(name string, c codec) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.global[strings.ToLower(name)] = c
}

// registerCodecAlias 给某语言注册一个"只用于查找"的协议名别名（不进语言列表），
// 用于兼容卡片里保存的旧协议名（如 JSP 的 none_eval → EVAL）。
func (r *Registry) registerCodecAlias(lang, name string, c codec) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.codecs[strings.ToLower(lang)+"\x00"+strings.ToLower(name)] = c
}

// identityCodec 是"原样透传"的编解码（none_eval / None / 未知）。
type identityCodec struct{}

func (identityCodec) Encode(data string, _ Options) (string, *State, error) { return data, nil, nil }
func (identityCodec) Decode(data string, _ *State) (string, error)          { return data, nil }

// 计数：确保注册表构建后没有重复协议名（同名跨语言是允许的，同语言重名是 bug）。
func (r *Registry) duplicateNames() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	seen := map[string]int{}
	for lang, list := range r.byLanguage {
		for _, cfg := range list {
			seen[lang+"\x00"+strings.ToLower(cfg.Name)]++
		}
	}
	var dups []string
	for k, n := range seen {
		if n > 1 {
			dups = append(dups, fmt.Sprintf("%s x%d", k, n))
		}
	}
	sort.Strings(dups)
	return dups
}

// DefaultRegistry 是进程级默认注册表（无状态，可安全共享）。
var DefaultRegistry = NewRegistry()

// ErrUnknownProtocol 表示注册表里没有该协议（调用方一般应容忍：Java 是原样透传）。
var ErrUnknownProtocol = fmt.Errorf("未知加密协议")
