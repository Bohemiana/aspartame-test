package collect

import (
	"context"
	"strings"
)

// WindowsSitrep 采集 Windows 主机态势（登录用户/管理员/共享/启动项/服务/计划任务/补丁/域）。
// 输出全部按段裁剪，避免大输出拖垮隧道。
func WindowsSitrep(ctx context.Context, run Runner) ([]SitrepSection, []string) {
	if run == nil {
		return nil, []string{"执行通道不可用"}
	}
	cmds := []struct{ name, cmd string }{
		{"登录用户", `quser 2>nul`},
		{"管理员组", `net localgroup administrators 2>nul`},
		{"共享", `net share 2>nul`},
		{"已连接会话", `net use 2>nul`},
		{"启动项", `wmic startup get Caption,Command,User /format:list 2>nul`},
		{"服务", `wmic service get Name,DisplayName,State,StartMode /format:list 2>nul`},
		{"计划任务", `schtasks /query /fo csv /nh 2>nul`},
		{"补丁", `wmic qfe get HotFixID,InstalledOn /format:csv 2>nul`},
		{"域/工作组", `wmic computersystem get Domain,PartOfDomain,Manufacturer,Model /format:list 2>nul`},
	}
	var out []SitrepSection
	var warns []string
	for _, c := range cmds {
		text := clean(run(ctx, c.cmd))
		if strings.TrimSpace(text) == "" {
			continue
		}
		out = append(out, SitrepSection{Name: c.name, Out: clip(text, 12000)})
	}
	if len(out) == 0 {
		warns = append(warns, "未能采集到态势信息（命令被禁用或权限不足）")
	}
	return out, warns
}
