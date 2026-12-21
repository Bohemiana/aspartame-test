//go:build diffharness

// 与 Java 侧 csgendiff.Main 输出同样格式的 Go 侧 dump（供 verify-csgen-vs-java.sh diff）。
//
// 单独跑：
//
//	go run -tags diffharness ./scripts/java-diff
package main

import (
	"fmt"

	"aspartame/internal/engine/csgen"
	"aspartame/internal/engine/encryptor"
)

func main() {
	out := []struct {
		name string
		body string
	}{
		{"aspx.whoami", csgen.Whoami(csgen.DialectResponse)},
		{"aspx.hostname", csgen.Hostname(csgen.DialectResponse)},
		{"aspx.sysinfo", csgen.Sysinfo(csgen.DialectResponse)},
		{"aspx.testOk", csgen.TestOK(csgen.DialectResponse)},
		{"aspx.exec", csgen.Exec(csgen.DialectResponse, "cmd.exe", "/c whoami")},
		{"aspx.ls", csgen.Ls(csgen.DialectResponse, `C:\inetpub`)},
		{"aspx.drives", csgen.Drives(csgen.DialectResponse)},
		{"aspx.stat", csgen.Stat(csgen.DialectResponse, `C:\a.txt`)},
		{"aspx.readBase64Partial", csgen.ReadBase64Partial(csgen.DialectResponse, `C:\a.bin`, 65536)},
		{"aspx.writeBase64", csgen.WriteBase64(csgen.DialectResponse, `C:\a.bin`, "AAEC")},
		{"ashx.whoami", csgen.Whoami(csgen.DialectContext)},
		{"ashx.sysinfo", csgen.Sysinfo(csgen.DialectContext)},
		{"ashx.testOk", csgen.TestOK(csgen.DialectContext)},
		{"ashx.exec", csgen.Exec(csgen.DialectContext, "cmd.exe", "/c whoami")},
		{"asmx.whoami", csgen.Whoami(csgen.DialectContext)},
		{"asmx.sysinfo", csgen.Sysinfo(csgen.DialectContext)},
		{"cs.none", encryptor.EncodeCSSource("class R {}", "None")},
		{"cs.base64", encryptor.EncodeCSSource("class R {}", "Base64")},
		{"cs.rot13", encryptor.EncodeCSSource("class R { void f(){ } }", "ROT13")},
		{"cs.xor", encryptor.EncodeCSSource("class R {}", "XOR")},
		{"cs.base58", encryptor.EncodeCSSource("class R {}", "Base58")},
		{"cs.ascii", encryptor.EncodeCSSource("class R {}", "ASCII")},
	}
	for _, item := range out {
		fmt.Printf("=== %s ===\n", item.name)
		fmt.Print(item.body)
	}
}
