package jpsexec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
)

// Call 生成一个 JSP op 调用负载（ASEX v1，binary-safe string）。
func Call(op Op, args ...string) string {
	cls := classOf(op)
	return buildASEX(1, cls, args)
}

// dotnetType 是 .NET 单程序集里的 op 类型名。
var dotnetType = map[Op]string{
	OpCmd:    "AsCmd",
	OpProbe:  "AsProbe",
	OpList:   "AsList",
	OpStat:   "AsStat",
	OpRead:   "AsRead",
	OpTail:   "AsTail",
	OpWrite:  "AsWrite",
	OpExists: "AsExists",
	OpSize:   "AsSize",
	OpRm:     "AsRm",
	OpMkdir:  "AsMkdir",
	OpMove:   "AsMove",
	OpCopy:   "AsCopy",
	OpChmod:  "AsChmod",
	OpDrives: "AsDrives",
	OpWs:     "AsWs",
	OpSys:    "AsSys",
	OpEgress: "AsEgress",
	OpZip:    "AsZip",
	OpDb:     "AsDb",
	OpRunSC:  "AsRunSC",
}

// CallDotNet 生成 .NET op 调用负载：程序集经 e 参数单独下发，ASEX 内只带
// 程序集哈希与 [op类型名, 参数...]。
func CallDotNet(op Op, args ...string) string {
	name, ok := dotnetType[op]
	if !ok {
		panic("jpsexec: .NET 未注册的 op: " + string(op))
	}
	if len(args) > 60 {
		panic("jpsexec: 参数过多")
	}
	all := make([]string, 0, len(args)+1)
	all = append(all, name)
	all = append(all, args...)
	return buildASEX(0, DLLClass(), all)
}

func buildASEX(flags byte, cls []byte, args []string) string {
	h := sha256.Sum256(cls)
	var buf bytes.Buffer
	buf.Grow(6 + 32 + 4 + len(cls) + 2 + 16*len(args))
	buf.WriteString("ASEX")
	buf.WriteByte(1)
	buf.WriteByte(flags)
	buf.Write(h[:])
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], uint32(len(cls)))
	buf.Write(u32[:])
	buf.Write(cls)
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], uint16(len(args)))
	buf.Write(u16[:])
	for _, a := range args {
		binary.BigEndian.PutUint32(u32[:], uint32(len(a)))
		buf.Write(u32[:])
		buf.WriteString(a)
	}
	return buf.String()
}
