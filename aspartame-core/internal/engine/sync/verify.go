package sync

import (
	"crypto/hmac"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Verifier 是同步接口的服务端校验器（对等 Java com.aspartame.service.SyncAuthService）。
//
// 校验顺序（任一不过直接拒绝）：
//  1. 未配置任何密钥 → 整体关闭（fail-closed，不会退化成"无认证可写"）；
//  2. 缺少任一签名头 / 未知 keyId；
//  3. 时间戳窗口 ±5 分钟（杜绝抓包后留着重放）；
//  4. nonce 去重（窗口内即时重放）；
//  5. 常量时间签名比对（容忍大写与两侧空白）。
type Verifier struct {
	mu     sync.Mutex
	keys   map[string]string
	nonces map[string]int64 // nonce -> 过期时刻（毫秒）

	// Now 可注入时钟（测试用）；nil = time.Now。
	Now func() time.Time
}

// NewVerifier 创建空的校验器（未配置密钥时 Enabled()=false，一切请求被拒）。
func NewVerifier() *Verifier {
	return &Verifier{keys: map[string]string{}, nonces: map[string]int64{}}
}

// LoadFromEnv 读取环境变量 ASPARTAME_SYNC_KEYS（"id=secret,id2=secret2"，两侧空白 trim）。
func (v *Verifier) LoadFromEnv() { v.LoadFromProperty(os.Getenv("ASPARTAME_SYNC_KEYS")) }

// LoadFromProperty 解析 "id=secret,id2=secret2" 形式的配置；非法片段直接跳过。
func (v *Verifier) LoadFromProperty(raw string) {
	if strings.TrimSpace(raw) == "" {
		return
	}
	for _, pair := range strings.Split(raw, ",") {
		i := strings.Index(pair, "=")
		if i <= 0 {
			continue
		}
		id := strings.TrimSpace(pair[:i])
		secret := strings.TrimSpace(pair[i+1:])
		if id != "" && secret != "" {
			v.SetKey(id, secret)
		}
	}
}

// SetKey 设置/覆盖一把密钥；secret 为空表示删除该 keyId。
func (v *Verifier) SetKey(id, secret string) {
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if strings.TrimSpace(secret) == "" {
		delete(v.keys, id)
		return
	}
	v.keys[id] = secret
}

// Enabled 当前是否至少有一把可用密钥。
func (v *Verifier) Enabled() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, s := range v.keys {
		if s != "" {
			return true
		}
	}
	return false
}

// Verify 校验一次同步请求：通过返回 ""，否则返回可直接展示给用户的拒绝原因。
//
// body 必须是请求的原始字节（按 UTF-8 解码成字符串）——签名覆盖的就是它。
func (v *Verifier) Verify(method, path, body, keyID, ts, nonce, sig string) string {
	if !v.Enabled() {
		return "同步功能未启用：请配置同步密钥（设置界面，或环境变量 ASPARTAME_SYNC_KEYS=keyId=secret）"
	}
	if keyID == "" || ts == "" || nonce == "" || sig == "" {
		return "缺少签名头"
	}

	v.mu.Lock()
	secret, ok := v.keys[keyID]
	v.mu.Unlock()
	if !ok {
		return "未知的密钥标识"
	}

	tsVal, err := strconv.ParseInt(strings.TrimSpace(ts), 10, 64)
	if err != nil {
		return "时间戳格式错误"
	}
	skew := v.nowMillis() - tsVal
	if skew < 0 {
		skew = -skew
	}
	if skew > MaxSkewMillis {
		return fmt.Sprintf("请求已过期（时间戳偏差 %d 秒），请检查两端时钟", skew/1000)
	}

	if !v.rememberNonce(nonce, tsVal) {
		return "重复请求（nonce 已被使用）"
	}

	expected := Sign(secret, method, path, tsVal, nonce, body)
	// 常量时间比较（对等 Java MessageDigest.isEqual）；容忍大写与两侧空白。
	if !hmac.Equal([]byte(expected), []byte(strings.ToLower(strings.TrimSpace(sig)))) {
		return "签名校验失败：密钥不匹配或请求被篡改"
	}
	return ""
}

func (v *Verifier) nowMillis() int64 {
	if v.Now != nil {
		return v.Now().UnixMilli()
	}
	return time.Now().UnixMilli()
}

// rememberNonce 记录 nonce；返回 false 表示已用过（重放）。
//
// 清理策略对等 Java：按 hashCode%64 抽样触发全表清理，另加兜底阈值。
func (v *Verifier) rememberNonce(nonce string, tsVal int64) bool {
	expireAt := tsVal + MaxSkewMillis
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, dup := v.nonces[nonce]; dup {
		return false
	}
	v.nonces[nonce] = expireAt
	if javaHashCode(nonce)%64 == 0 || len(v.nonces) > 8192 {
		now := v.nowMillis()
		for k, exp := range v.nonces {
			if exp < now {
				delete(v.nonces, k)
			}
		}
	}
	return true
}

// javaHashCode 复刻 Java String.hashCode（ASCII nonce 场景与 UTF-16 语义一致）。
func javaHashCode(s string) int32 {
	var h int32
	for _, r := range s {
		h = 31*h + int32(r)
	}
	return h
}
