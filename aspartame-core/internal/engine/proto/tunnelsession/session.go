// Package tunnelsession 定义 ECDH v2 会话缓存的持久化抽象（MAGIC v3 链值只驻内存，不落库）。
//
// 背景（master-plan §3.3/§4.4）：Java 版把会话存在文件（MAGIC 服务端）/内存（客户端），
// Go 版统一落本地库 `shell_sessions` 表（键 = 卡片名 + 协议），进程重启后 240s 内仍可复用。
//
// 本包只有数据形状 + 接口，不依赖 store（store 适配器在 internal/engine/tunnel）。
package tunnelsession

import (
	"context"
	"errors"
	"time"
)

// Proto 取值。
const (
	ProtoECDH = "ecdh"
	// ProtoMagic 仅用于兼容历史库里可能存在的 magic 记录；MAGIC v3 不再写入该键。
	ProtoMagic = "magic"
)

// ErrNotFound 表示没有该（卡片, 协议）的会话记录。
var ErrNotFound = errors.New("tunnelsession: 会话不存在")

// Stored 是一条持久化的会话记录。
//
// SecretB64 的含义按协议不同：
//   - ECDH 旧壳：会话密钥 K 的 base64（K 无法从卡片重新派生，必须落盘才能跨重启复用）；
//   - ASP v2.6 棘轮壳：不落盘（每条命令轮换密钥，落盘会破坏"旧抓包不可解"），
//     进程重启后重新握手；
//   - MAGIC：共享密钥指纹（SHA-256(KEY) 全 hex），用于识别"用户换了 KEY"——
//     K_sess 本身可由 KEY+SID 重新派生，不落盘。
type Stored struct {
	SID       string // 会话 ID（hex）
	Uses      int
	LastSeen  time.Time
	SecretB64 string
}

// Persister 是会话缓存的持久化出口（可为 nil = 纯内存）。
type Persister interface {
	Save(ctx context.Context, name, proto, sid string, uses int, lastSeen time.Time, secretB64 string) error
	// Load 找不到时返回 ErrNotFound。
	Load(ctx context.Context, name, proto string) (*Stored, error)
	Delete(ctx context.Context, name, proto string) error
}
