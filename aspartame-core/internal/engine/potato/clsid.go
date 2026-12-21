package potato

// JuicyPotatoDefaultCLSID 是 WMI（winmgmt）的 CLSID。
//
// JuicyPotato 自带的默认值是 BITS，但 BITS 服务在按需启动时可能超过工具
// 固定 1 秒的 select 超时，随后 recv 一个未连接的 socket，报 10038。
// winmgmt 在 Windows 上常驻，DCOM 回连最快，因此默认改用它；需要 BITS
// 或其他 CLSID 时仍可由调用方显式传入。
const JuicyPotatoDefaultCLSID = "{8BC3F05E-D86B-11D0-A075-00C04FB68820}"

// JuicyPotatoCLSIDs 返回 JuicyPotato 在对应系统上的备用 CLSID（不含默认值）。
//
// 10038 除了服务冷启动，也可能是上一轮残留的 JuicyPotato 仍占着监听端口：
// 调用方每轮会轮换端口，再配合这里的 CLSID 轮换即可绕开。列表只放官方
// CLSID 列表中服务常驻或可被 DCOM 拉起的条目，失败时工具会很快退出。
func JuicyPotatoCLSIDs(build int) []string {
	var out []string
	switch {
	case build == 7600 || build == 7601:
		// Windows 7 / Server 2008 R2。
		out = append(out,
			"{72A7994A-3092-4054-B6BE-08FF81AEEFFC}",
			"{84D586C4-A423-11D2-B943-00C04F79D22F}",
			"{b8f87e75-d1d5-446b-931c-3f61b97bca7a}",
			"{4D111E08-CBF7-4f12-A926-2C7920AF52FC}",
		)
	case build >= 10240:
		// Windows 10 / Server 2016+。UsoSvc 与 TrustedInstaller 通常
		// 随系统更新组件存在；Xbox 服务在 Server 上多为禁用，不列入，
		// 避免在它们上面白等工具超时。
		out = append(out,
			"{B91D5831-B1BD-4608-8198-D72E155020F7}", // UsoSvc
			"{752073A1-23F2-4396-85F0-8FDB879ED0ED}", // TrustedInstaller
		)
	}
	// 首次尝试可能已经把 BITS 服务拉起；再给 BITS 一次机会，避免因为
	// 冷启动超过 1 秒而永久放弃这个最经典的 CLSID。
	return append(out, "{4991d34b-80a1-4291-83b6-3328366b9097}")
}
