本目录存放 Windows Potato 提权工具，构建时通过 go:embed 编入 Aspartame 主程序，
发行时只需要一个可执行文件；运行时由 SyncBundled 释放到数据目录 tools/potato/。
仅用于授权的安全测试环境。来源与版本：

  JuicyPotato.exe        ohpe/juicy-potato v0.1
                         https://github.com/ohpe/juicy-potato
                         License: MIT
  JuicyPotatoNG.exe      antonioCoco/JuicyPotatoNG v1.1（从官方 zip 解出）
                         https://github.com/antonioCoco/JuicyPotatoNG
                         License: MIT
  RoguePotato.exe        antonioCoco/RoguePotato 1.0（从官方 zip 解出）
                         https://github.com/antonioCoco/RoguePotato
                         License: MIT
  PrintSpoofer32.exe     itm4n/PrintSpoofer v1.0
  PrintSpoofer64.exe     https://github.com/itm4n/PrintSpoofer
                         License: BSD 3-Clause
  GodPotato-NET2.exe     BeichenDream/GodPotato V1.20
  GodPotato-NET35.exe    https://github.com/BeichenDream/GodPotato
  GodPotato-NET4.exe     License: 见上游仓库

SweetPotato 官方仓库没有发布编译好的 release，因此未内置；如需使用，请在
data/tools/potato/ 放入 SweetPotato.exe 或在页面里导入。如果你自行编译了
SweetPotato.exe，也可以放进本目录后重新构建，它会和其他工具一起内嵌。

  AieRunner.msi          本项目自建（scripts/build-aie-msi.sh），用于
                         AlwaysInstallElevated 场景：MSI 自定义动作会运行内置的
                         aieexec.exe（Go，386），由它执行 CMD 属性指向的批处理。
                         无第三方代码/许可约束；重新生成需 wixl（GNOME msitools）。

说明：
- 默认构建会把本目录的 exe 与 AieRunner.msi 编进主程序；首次打开Potato 提权页时
  释放到数据目录 tools/potato/。数据目录里用户自己替换/页面导入的同名文件优先，
  不会被内置版本覆盖。
- 如果担心杀软对主程序整体误报，可用 `go build -tags nopotato` 构建不带工具的
  版本，再按旧方式把 exe 放到数据目录或旁置目录；nopotato 构建如需 AIE 功能，
  请把 AieRunner.msi 放到数据目录 tools/potato/ 或旁置目录。
- 程序按以下顺序查找：数据目录 tools/potato → $ASPARTAME_POTATO_DIR → exe 同目录
  tools/potato → /usr/share/aspartame/tools/potato → 工作目录 tools/potato。
- 工具只会上传到目标机的临时目录，执行完可在页面里一键清理。
