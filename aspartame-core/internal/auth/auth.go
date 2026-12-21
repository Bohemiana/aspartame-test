// Package auth 提供服务版（serve 绑非回环地址）强制密码登录所需的密码哈希、会话表与失败限速。
//
// 设计口径（master-plan §8.11 与 §8.12 第 7 条）：
//   - 密码只存哈希（PBKDF2-HMAC-SHA256 + 随机盐），数据库里没有明文；
//   - 会话是进程内内存表（重启即失效），Cookie 由 api 层负责（HttpOnly + SameSite=Lax）；
//   - 登录失败按来源 IP 限速（默认 5 次/分钟），成功后清零；
//   - 限速/哈希都是纯函数式小对象，便于单测（不依赖 store 与 HTTP）。
package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// 哈希编码格式：pbkdf2-sha256$<迭代次数>$<salt base64url>$<hash base64url>
const (
	hashScheme        = "pbkdf2-sha256"
	hashParts         = 4
	SaltLen           = 16
	KeyLen            = 32
	DefaultIterations = 210_000 // OWASP 2023 对 PBKDF2-HMAC-SHA256 的建议量级
)

// passwordAlphabet 是随机初始密码的字母表（去掉 0/O/1/l/I 等易混字符）。
const passwordAlphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// HashPassword 生成可入库的密码哈希字符串。
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("auth: 密码不能为空")
	}
	salt := make([]byte, SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("auth: 生成盐失败: %w", err)
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, DefaultIterations, KeyLen)
	if err != nil {
		return "", fmt.Errorf("auth: 派生密钥失败: %w", err)
	}
	return strings.Join([]string{
		hashScheme,
		strconv.Itoa(DefaultIterations),
		base64.RawURLEncoding.EncodeToString(salt),
		base64.RawURLEncoding.EncodeToString(key),
	}, "$"), nil
}

// IsHash 判断字符串是否是本包生成的合法哈希（用于"库里存的是不是可用密码"）。
func IsHash(encoded string) bool {
	_, err := parseHash(encoded)
	return err == nil
}

// VerifyPassword 校验密码是否匹配哈希；编码非法/密码为空一律 false（fail-closed）。
func VerifyPassword(encoded, password string) bool {
	if password == "" {
		return false
	}
	p, err := parseHash(encoded)
	if err != nil {
		return false
	}
	key, err := pbkdf2.Key(sha256.New, password, p.salt, p.iter, len(p.key))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(key, p.key) == 1
}

type hashPartsParsed struct {
	iter int
	salt []byte
	key  []byte
}

func parseHash(encoded string) (hashPartsParsed, error) {
	var p hashPartsParsed
	parts := strings.Split(encoded, "$")
	if len(parts) != hashParts || parts[0] != hashScheme {
		return p, errors.New("auth: 哈希格式不合法")
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1000 || iter > 10_000_000 {
		return p, errors.New("auth: 迭代次数不合法")
	}
	salt, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return p, errors.New("auth: 盐不合法")
	}
	key, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil || len(key) < 16 {
		return p, errors.New("auth: 哈希不合法")
	}
	p.iter, p.salt, p.key = iter, salt, key
	return p, nil
}

// GeneratePassword 生成 n 位随机初始密码（无歧义字母表；用于首次启动打印到终端）。
func GeneratePassword(n int) (string, error) {
	if n <= 0 {
		n = 16
	}
	out := make([]byte, 0, n)
	buf := make([]byte, 64)
	limit := 256 - (256 % len(passwordAlphabet)) // 拒绝采样上限，消除取模偏差
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("auth: 生成密码失败: %w", err)
		}
		for _, b := range buf {
			if int(b) >= limit {
				continue
			}
			out = append(out, passwordAlphabet[int(b)%len(passwordAlphabet)])
			if len(out) == n {
				break
			}
		}
	}
	return string(out), nil
}
