package jpsexec

// Op 是一个预编译执行器操作。
type Op string

const (
	OpCmd    Op = "cmd"
	OpProbe  Op = "probe"
	OpList   Op = "list"
	OpStat   Op = "stat"
	OpRead   Op = "read"
	OpTail   Op = "tail"
	OpWrite  Op = "write"
	OpExists Op = "exists"
	OpSize   Op = "size"
	OpRm     Op = "rm"
	OpMkdir  Op = "mkdir"
	OpMove   Op = "move"
	OpCopy   Op = "copy"
	OpChmod  Op = "chmod"
	OpZip    Op = "zip"
	OpDrives Op = "drives"
	OpWs     Op = "ws"
	OpDb     Op = "db"
	OpEgress Op = "egress"
	OpSys    Op = "sys"
	// OpRunSC 仅 .NET：CS Shellcode 进程内加载（无对应 .class，不可走 JSP Call）。
	OpRunSC Op = "runsc"
)

var opClass = map[Op]string{
	OpCmd:    "AsCmd.class",
	OpProbe:  "AsProbe.class",
	OpList:   "AsList.class",
	OpStat:   "AsStat.class",
	OpRead:   "AsRead.class",
	OpTail:   "AsTail.class",
	OpWrite:  "AsWrite.class",
	OpExists: "AsExists.class",
	OpSize:   "AsSize.class",
	OpRm:     "AsRm.class",
	OpMkdir:  "AsMkdir.class",
	OpMove:   "AsMove.class",
	OpCopy:   "AsCopy.class",
	OpChmod:  "AsChmod.class",
	OpZip:    "AsZip.class",
	OpDrives: "AsDrives.class",
	OpWs:     "AsWs.class",
	OpDb:     "AsDb.class",
	OpEgress: "AsEgress.class",
	OpSys:    "AsSys.class",
}

func classOf(op Op) []byte {
	name, ok := opClass[op]
	if !ok {
		panic("jpsexec: 未注册的 op: " + string(op))
	}
	return mustClass(name)
}
