package potato

import (
	"fmt"
	"os"
	"path/filepath"
)

// AieMSIName 是 AlwaysInstallElevated 提权使用的通用 MSI 文件名。
// MSI 里的自定义动作会以安装进程身份运行 cmd /c CMD 属性指向的批处理；
// AIE 开启时安装进程就是 SYSTEM。
const AieMSIName = "AieRunner.msi"

// EnsureAieMSI 返回可用的 AIE 通用 MSI：数据目录 → 旁置目录 → 内置资源。
func EnsureAieMSI(dataDir string) (*Asset, error) {
	if a, ok := LocalAsset(dataDir, AieMSIName); ok {
		return a, nil
	}
	for _, dir := range SidecarDirs() {
		path := filepath.Join(dir, AieMSIName)
		if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
			return &Asset{Name: AieMSIName, Path: path, Size: st.Size(), Bundled: true}, nil
		}
	}
	data, err := bundledFS.ReadFile("assets/" + AieMSIName)
	if err != nil {
		return nil, fmt.Errorf("本机缺少 %s：请使用完整构建，或把文件放到 %s", AieMSIName, AssetDir(dataDir))
	}
	return &Asset{Name: AieMSIName, Data: data, Size: int64(len(data)), Bundled: true}, nil
}

// AieInstallCommand 生成安装 AIE MSI 的命令行，CMD 指向要执行的批处理。
func AieInstallCommand(msiexec, msiPath, batPath string) string {
	return winQuote(msiexec) + " /qn /norestart /i " + winQuote(msiPath) + " CMD=" + winQuote(batPath)
}

// AieUninstallCommand 生成卸载命令（清理 MSI 安装的 helper 与产品注册信息）。
func AieUninstallCommand(msiexec, msiPath string) string {
	return winQuote(msiexec) + " /qn /norestart /x " + winQuote(msiPath)
}
