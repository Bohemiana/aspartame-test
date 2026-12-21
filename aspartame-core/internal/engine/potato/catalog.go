package potato

import (
	"strings"
)

// Tool 描述一个Potato 家族工具。
type Tool struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Source      string   `json:"source"`
	License     string   `json:"license"`
	Exes        []string `json:"-"`

	NeedsSpooler    bool `json:"needsSpooler"`
	NeedsRedirector bool `json:"needsRedirector"`
	NeedsCLSID      bool `json:"needsCLSID"`
	NeedsDotNet     bool `json:"needsDotNet"`
	Bundled         bool `json:"bundled"`

	MinBuild int `json:"minBuild"`
	MaxBuild int `json:"maxBuild"`
}

// 常见 Windows 版本 build 号，用于给工具推荐做分段。
const (
	buildWin8       = 9200
	buildWin10_1809 = 17763
	buildServer2022 = 20348
)

var catalog = []Tool{
	{
		ID: "juicypotato", Name: "JuicyPotato",
		Description: "经典本地 COM 提权；适用于 Windows 7/8/10 1803 及 Server 2008/2012/2016。",
		Source:      "https://github.com/ohpe/juicy-potato", License: "MIT",
		Exes: []string{"JuicyPotato.exe"}, Bundled: true,
		NeedsCLSID: true, MaxBuild: 17134,
	},
	{
		ID: "juicypotatong", Name: "JuicyPotatoNG",
		Description: "JuicyPotato 的现代化重写；适用于 Windows 10 1809+ / 11、Server 2019/2022，无需外部重定向器。",
		Source:      "https://github.com/antonioCoco/JuicyPotatoNG", License: "MIT",
		Exes: []string{"JuicyPotatoNG.exe"}, Bundled: true,
		NeedsCLSID: true, MinBuild: 17763,
	},
	{
		ID: "roguepotato", Name: "RoguePotato",
		Description: "通过外部 135 端口重定向器绕过 DCOM 端口限制；适用于 1809+，需额外一台可达主机做 socat 转发。",
		Source:      "https://github.com/antonioCoco/RoguePotato", License: "MIT",
		Exes: []string{"RoguePotato.exe"}, Bundled: true,
		NeedsRedirector: true, NeedsCLSID: true, MinBuild: 17763,
	},
	{
		ID: "printspoofer", Name: "PrintSpoofer",
		Description: "利用打印后台服务（Spooler）的命名管道模拟；适用于 1809+ / Server 2019+，要求 Spooler 正在运行。",
		Source:      "https://github.com/itm4n/PrintSpoofer", License: "BSD-3-Clause",
		Exes: []string{"PrintSpoofer64.exe", "PrintSpoofer32.exe"}, Bundled: true,
		NeedsSpooler: true, MinBuild: 17763,
	},
	{
		ID: "godpotato", Name: "GodPotato",
		Description: "原生 .NET 实现，覆盖 Windows 8–11 / Server 2012–2022；对 Server 2022 成功率高。",
		Source:      "https://github.com/BeichenDream/GodPotato", License: "见上游",
		Exes: []string{"GodPotato-NET4.exe", "GodPotato-NET35.exe", "GodPotato-NET2.exe"}, Bundled: true,
		NeedsDotNet: true, MinBuild: 9200,
	},
	{
		ID: "sweetpotato", Name: "SweetPotato",
		Description: "多技术聚合（EfsPotato/PrintSpoofer/DCOM 等）自动择优；官方未发布 exe，需自行导入。",
		Source:      "https://github.com/CCob/SweetPotato", License: "MIT",
		Exes: []string{"SweetPotato.exe"}, Bundled: false,
		NeedsDotNet: true, MinBuild: 9200,
	},
}

// Tools 返回工具目录副本。
func Tools() []Tool {
	out := make([]Tool, len(catalog))
	copy(out, catalog)
	return out
}

// Get 按 ID 查找工具。
func Get(id string) (Tool, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, t := range catalog {
		if t.ID == id {
			return t, true
		}
	}
	return Tool{}, false
}

// ToolForExe 判断某个文件名属于哪个工具（导入时做白名单校验）。
func ToolForExe(name string) (Tool, bool) {
	name = strings.TrimSpace(name)
	for _, t := range catalog {
		for _, exe := range t.Exes {
			if strings.EqualFold(exe, name) {
				return t, true
			}
		}
	}
	return Tool{}, false
}

// ExeFor 选择目标架构/运行时对应的可执行文件。
func (t Tool) ExeFor(arch string, dotNet4 bool, build int) string {
	if len(t.Exes) == 0 {
		return ""
	}
	lower := strings.ToLower(arch)
	switch t.ID {
	case "printspoofer":
		if strings.Contains(lower, "86") || strings.Contains(lower, "i386") || strings.Contains(lower, "i686") {
			return "PrintSpoofer32.exe"
		}
		return "PrintSpoofer64.exe"
	case "godpotato":
		if dotNet4 {
			return "GodPotato-NET4.exe"
		}
		if build > 0 && build < buildWin8 {
			return "GodPotato-NET2.exe"
		}
		return "GodPotato-NET35.exe"
	}
	return t.Exes[0]
}

// Matches 判断工具是否适用于该 build（0 表示未知，不做硬拦截）。
func (t Tool) Matches(build int) bool {
	if build <= 0 {
		return true
	}
	if t.MinBuild > 0 && build < t.MinBuild {
		return false
	}
	if t.MaxBuild > 0 && build > t.MaxBuild {
		return false
	}
	return true
}

// ToolView 是返回给前端的工具信息。
type ToolView struct {
	Tool
	Exe         string `json:"exe"`
	Available   bool   `json:"available"`
	Size        int64  `json:"size,omitempty"`
	Recommended bool   `json:"recommended"`
}

// Recommend 按目标环境给出工具优先级（返回 ID 列表）。
func Recommend(e Env) []string {
	if !e.Windows || e.IsSystem {
		return nil
	}
	if !e.Impersonate && !e.AssignPrimary {
		return nil
	}
	var out []string
	add := func(id string) {
		for _, x := range out {
			if x == id {
				return
			}
		}
		out = append(out, id)
	}
	spoolerOK := e.Spooler
	switch {
	case e.Build >= buildServer2022:
		add("godpotato")
		add("juicypotatong")
		if spoolerOK {
			add("printspoofer")
		}
		add("sweetpotato")
	case e.Build >= buildWin10_1809:
		if spoolerOK {
			add("printspoofer")
		}
		add("juicypotatong")
		add("godpotato")
		add("sweetpotato")
	case e.Build >= buildWin8:
		add("juicypotato")
		add("godpotato")
	default:
		add("juicypotato")
	}
	return out
}

// Views 生成带可用性与推荐标记的工具列表。
func Views(dataDir string, e Env, tools []Tool) []ToolView {
	rec := map[string]bool{}
	for _, id := range Recommend(e) {
		rec[id] = true
	}
	out := make([]ToolView, 0, len(tools))
	for _, t := range tools {
		exe := t.ExeFor(e.Arch, e.DotNet4, e.Build)
		a, ok := ToolStatus(dataDir, t, e.Arch, e.DotNet4, e.Build)
		// 首选 exe 缺失但同工具的其他版本可用时，显示实际可用的文件名。
		if ok && a.Name != "" {
			exe = a.Name
		}
		out = append(out, ToolView{
			Tool: t, Exe: exe, Available: ok, Size: a.Size, Recommended: rec[t.ID],
		})
	}
	return out
}
