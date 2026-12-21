package encryptor

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"strings"

	"aspartame/internal/engine/connection"
)

// 本文件对等 Java service/encryptor/RsaKeyService.java + encryptor/{jsp,asp,aspx,asmx}/Rsa*Encryptor.java。
//
// 协议（三语言一致）：payload = base64(RS A( AESKey )) ":::" base64(IV) ":::" base64(AES-CBC(payload))，
// AES 用 256 位密钥 + CBC/PKCS#5，IV 随机 16 字节。
//
// 与 Java 的两处有意不同（见 stage2 计划「偏差记录」）：
//  1. **解码状态随请求返回**（Java 用单例字段 lastAesKey/lastIv，并发串数据）；
//  2. **MGF1 哈希按语言选择**：jsp 用 SHA-1（JVM 默认，与其自身模板字节兼容），
//     asp/aspx/asmx 用 SHA-256（与 .NET RSAEncryptionPadding.OaepSHA256 兼容，
//     Java 那三处用 SHA-1 MGF 但服务端模板是 PKCS#1 v1.5，本来就不兼容）。

// Key 是一对 RSA 密钥（base64：公钥 X.509 SPKI，私钥 PKCS#8）。
type Key struct {
	PublicKeyBase64  string
	PrivateKeyBase64 string

	pub  *rsa.PublicKey
	priv *rsa.PrivateKey
}

// GenerateKeyPair 生成 2048 位密钥对（与 Java KeyPairGenerator "RSA" 默认 2048 一致）。
func GenerateKeyPair(bits int) (*Key, error) {
	if bits <= 0 {
		bits = 2048
	}
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, fmt.Errorf("生成 RSA 密钥失败: %w", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("导出公钥失败: %w", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("导出私钥失败: %w", err)
	}
	return &Key{
		PublicKeyBase64:  base64.StdEncoding.EncodeToString(spki),
		PrivateKeyBase64: base64.StdEncoding.EncodeToString(pkcs8),
		pub:              &priv.PublicKey,
		priv:             priv,
	}, nil
}

// ParseKey 解析 base64 密钥对（公钥必填；私钥可空——客户端只需要公钥加密）。
func ParseKey(publicKeyBase64, privateKeyBase64 string) (*Key, error) {
	k := &Key{PublicKeyBase64: publicKeyBase64, PrivateKeyBase64: privateKeyBase64}
	if pub, err := ParsePublicKey(publicKeyBase64); err == nil {
		k.pub = pub
	} else if publicKeyBase64 != "" {
		return nil, err
	}
	if priv, err := ParsePrivateKey(privateKeyBase64); err == nil {
		k.priv = priv
	} else if privateKeyBase64 != "" {
		return nil, err
	}
	return k, nil
}

// ParsePublicKey 解析 base64(X.509 SPKI)。
func ParsePublicKey(b64 string) (*rsa.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("公钥 base64 解码失败: %w", err)
	}
	// 兼容 PEM 形式（用户可能直接贴 PEM）
	if block, _ := pem.Decode(raw); block != nil {
		raw = block.Bytes
	}
	pub, err := x509.ParsePKIXPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("解析公钥失败: %w", err)
	}
	rp, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("公钥不是 RSA")
	}
	return rp, nil
}

// ParsePrivateKey 解析 base64(PKCS#8)（也接受 PKCS#1）。
func ParsePrivateKey(b64 string) (*rsa.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("私钥 base64 解码失败: %w", err)
	}
	if block, _ := pem.Decode(raw); block != nil {
		raw = block.Bytes
	}
	if k, err := x509.ParsePKCS8PrivateKey(raw); err == nil {
		if rk, ok := k.(*rsa.PrivateKey); ok {
			return rk, nil
		}
		return nil, errors.New("私钥不是 RSA")
	}
	if rk, err := x509.ParsePKCS1PrivateKey(raw); err == nil {
		return rk, nil
	}
	return nil, errors.New("解析私钥失败：既不是 PKCS#8 也不是 PKCS#1")
}

// rsaCodec 实现 RSA 混合加密（编码用公钥，解码用本地保存的 AES key/IV）。
type rsaCodec struct{ language string }

// oaepMGFHash 返回该语言的 OAEP MGF1 哈希。
func (c rsaCodec) oaepMGFHash() hash.Hash {
	if strings.EqualFold(c.language, "jsp") {
		return sha1.New() // JVM 默认 MGF1-SHA1，与其 JSP 模板兼容
	}
	return sha256.New()
}

func (c rsaCodec) Encode(data string, opts Options) (string, *State, error) {
	key := opts.RSA
	if key == nil || key.pub == nil {
		return "", nil, fmt.Errorf("%s RSA 加密需要公钥（卡片未绑定 RSA 密钥或密钥无效）", strings.ToUpper(c.language))
	}

	// 1) 随机 AES-256 密钥 + IV
	aesKey := make([]byte, 32)
	if _, err := rand.Read(aesKey); err != nil {
		return "", nil, fmt.Errorf("生成 AES 密钥失败: %w", err)
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return "", nil, fmt.Errorf("初始化 AES 失败: %w", err)
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return "", nil, fmt.Errorf("生成 IV 失败: %w", err)
	}

	// 2) AES-CBC/PKCS#5 加密 payload
	padded := pkcs5Pad([]byte(data), aes.BlockSize)
	encrypted := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(encrypted, padded)

	// 3) RSA-OAEP 加密 AES 密钥
	mfg := c.oaepMGFHash()
	encKey, err := rsa.EncryptOAEP(mfg, rand.Reader, key.pub, aesKey, nil)
	if err != nil {
		return "", nil, fmt.Errorf("RSA 加密 AES 密钥失败: %w", err)
	}

	payload := base64.StdEncoding.EncodeToString(encKey) + ":::" +
		base64.StdEncoding.EncodeToString(iv) + ":::" +
		base64.StdEncoding.EncodeToString(encrypted)
	return payload, &State{AESKey: aesKey, IV: iv}, nil
}

// Decode 用本次请求的 AES key/IV 解响应（Java 用 lastAesKey/lastIv 的等价语义，但作用域正确）。
func (c rsaCodec) Decode(data string, st *State) (string, error) {
	if st == nil || len(st.AESKey) == 0 || len(st.IV) == 0 || data == "" {
		return data, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(data))
	if err != nil {
		return data, nil // 不是密文（可能是错误页面），原样返回让上层判断
	}
	block, err := aes.NewCipher(st.AESKey)
	if err != nil {
		return data, nil
	}
	if len(raw) == 0 || len(raw)%aes.BlockSize != 0 {
		return data, nil
	}
	plain := make([]byte, len(raw))
	cipher.NewCBCDecrypter(block, st.IV).CryptBlocks(plain, raw)
	plain, ok := pkcs5Unpad(plain, aes.BlockSize)
	if !ok {
		return data, nil
	}
	return string(plain), nil
}

// DecryptHybrid 是给"我们能拿到私钥"的场景（自测/服务端模拟）用的解密入口。
func DecryptHybrid(payload string, key *Key) (string, error) {
	if key == nil || key.priv == nil {
		return "", errors.New("没有私钥，无法解密")
	}
	parts := strings.Split(strings.TrimSpace(payload), ":::")
	if len(parts) != 3 {
		return "", fmt.Errorf("payload 不是三段式（%d 段）", len(parts))
	}
	encKey, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		return "", err
	}
	iv, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return "", err
	}
	body, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return "", err
	}
	aesKey, err := rsa.DecryptOAEP(sha1.New(), rand.Reader, key.priv, encKey, nil)
	if err != nil {
		// 再试 MGF1-SHA256（asp/aspx/asmx 的编码路径）
		if aesKey2, err2 := rsa.DecryptOAEP(sha256.New(), rand.Reader, key.priv, encKey, nil); err2 == nil {
			aesKey = aesKey2
		} else {
			return "", fmt.Errorf("RSA 解密 AES 密钥失败: %w", err)
		}
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return "", err
	}
	plain := make([]byte, len(body))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, body)
	plain, ok := pkcs5Unpad(plain, aes.BlockSize)
	if !ok {
		return "", errors.New("PKCS#5 去填充失败")
	}
	return string(plain), nil
}

func pkcs5Pad(data []byte, blockSize int) []byte {
	pad := blockSize - len(data)%blockSize
	out := make([]byte, len(data)+pad)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(pad)
	}
	return out
}

func pkcs5Unpad(data []byte, blockSize int) ([]byte, bool) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return data, false
	}
	pad := int(data[len(data)-1])
	if pad == 0 || pad > blockSize || pad > len(data) {
		return data, false
	}
	for _, c := range data[len(data)-pad:] {
		if int(c) != pad {
			return data, false
		}
	}
	return data[:len(data)-pad], true
}

// registerRSA 把 RSA 协议注册到指定语言（jsp/asp/aspx/asmx）。
func registerRSA(r *Registry, language string, ct connection.Type) {
	r.register(&Config{
		Name:             "RSA",
		Description:      "RSA+AES 混合加密：2048 位 RSA 交换 AES-256 密钥 + AES-CBC 加密数据",
		Language:         language,
		RequestEncoding:  "rsa",
		ResponseDecoding: "rsa",
		ConnectionType:   ct,
	}, rsaCodec{language: language}, false)
}
