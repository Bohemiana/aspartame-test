package encryptor

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"

	"aspartame/internal/engine/jpsexec"
)

// dotnetStaticCodec 是 ASPX/ASHX/ASMX 的 ASEX 静态外层编码：
//   - e = "01"+base64(DLL)（不变）；
//   - p = 外层编码(Armor(ASEX))；Ae 只认 hex 装甲。
//
// 表单值做 URL 编码，避免 base64 的 '+' 被 ASP.NET Request.Form 解成空格。
type dotnetStaticCodec struct {
	language string
	kind     string
}

func dotnetEArmor() string {
	return "01" + base64.StdEncoding.EncodeToString(jpsexec.DLLClass())
}

func (c dotnetStaticCodec) Encode(data string, opts Options) (string, *State, error) {
	armored := jpsexec.Armor([]byte(data))
	var (
		encoded string
		state   *State
	)
	switch c.kind {
	case "base58":
		encoded = phpBase58Encode(armored)
	case "ascii":
		encoded = asciiEncode(armored)
	case "xor":
		key := jspXorKey(opts.Password)
		encoded = xorBase64Encode(armored, key)
		state = &State{IV: []byte(key)}
	default:
		return "", nil, fmt.Errorf(".NET 未知静态编码: %s", c.kind)
	}

	e := dotnetEArmor()
	if strings.EqualFold(c.language, "asmx") {
		return e + "|" + encoded, state, nil
	}
	return "e=" + url.QueryEscape(e) + "&p=" + url.QueryEscape(encoded), state, nil
}

func (c dotnetStaticCodec) Decode(data string, st *State) (string, error) {
	data = strings.TrimSpace(data)
	switch c.kind {
	case "base58":
		s, _ := phpBase58Decode(data)
		return s, nil
	case "ascii":
		s, _ := asciiDecodePreserveZero(data)
		return s, nil
	case "xor":
		key := "Aspartame"
		if st != nil && len(st.IV) > 0 {
			key = string(st.IV)
		}
		s, _ := xorBase64Decode(data, key)
		return s, nil
	default:
		return data, nil
	}
}
