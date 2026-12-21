//go:build nomimikatz

package collect

// BundledMimikatz 在 -tags nomimikatz 构建下不内置任何 mimikatz。
func BundledMimikatz(arch string) []byte { return nil }
