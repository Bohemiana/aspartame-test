package encryptor

import (
	"strings"

	"aspartame/internal/engine/jpsexec"
)

// JSP 静态协议（EVAL / Base58 / ASCII）：body 是编码后的 ASEX 薄容器。
// 薄容器 = u8 charset|u32 clsLen|cls|u16 nArgs|args（见 jpsexec.BodyPayload），
// 壳里直接 defineClass 执行——不携带引擎类、无哈希、无 hex 装甲。
func jspContainer(data string) (string, error) {
	b, err := jpsexec.BodyPayload(data)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// jspEvalCodec：body 直接是薄容器（二进制，由调用方按字节直通发送），响应明文。
type jspEvalCodec struct{}

func (jspEvalCodec) Encode(data string, opts Options) (string, *State, error) {
	c, err := jspContainer(data)
	return c, nil, err
}

func (jspEvalCodec) Decode(data string, _ *State) (string, error) { return data, nil }

// jspBase58Codec：请求/响应均为 Base58（打乱字符集 + 64 字节分块，与 PHP 一致）。
type jspBase58Codec struct{}

func (jspBase58Codec) Encode(data string, opts Options) (string, *State, error) {
	c, err := jspContainer(data)
	if err != nil {
		return "", nil, err
	}
	return phpBase58Encode(c), nil, nil
}

func (jspBase58Codec) Decode(data string, _ *State) (string, error) {
	s, ok := phpBase58Decode(strings.TrimSpace(data))
	if !ok {
		return data, nil
	}
	return s, nil
}

// jspXorCodec：请求/响应均为 Base64(XOR(ASEX 薄容器, password))。
// 与 EVAL/Base58/ASCII 一样先剥掉 ASEX 引擎/哈希，再传给 JSP 壳。
type jspXorCodec struct{}

func (jspXorCodec) Encode(data string, opts Options) (string, *State, error) {
	c, err := jspContainer(data)
	if err != nil {
		return "", nil, err
	}
	key := jspXorKey(opts.Password)
	return xorBase64Encode(c, key), &State{IV: []byte(key)}, nil
}

func (jspXorCodec) Decode(data string, st *State) (string, error) {
	key := "Aspartame"
	if st != nil && len(st.IV) > 0 {
		key = string(st.IV)
	}
	s, _ := xorBase64Decode(strings.TrimSpace(data), key)
	return s, nil
}

// jspAsciiCodec：请求/响应均为 ASCII（每字节 3 位十进制）。
type jspAsciiCodec struct{}

func (jspAsciiCodec) Encode(data string, opts Options) (string, *State, error) {
	c, err := jspContainer(data)
	if err != nil {
		return "", nil, err
	}
	return asciiEncode(c), nil, nil
}

func (jspAsciiCodec) Decode(data string, _ *State) (string, error) {
	s, _ := asciiDecode(data)
	return s, nil
}
