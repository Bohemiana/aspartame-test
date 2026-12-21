把提权脚本放在这个目录，编译时会打包进程序（go:embed），运行时直接使用本地文件，不联网下载。

支持的文件名（按目标平台自动选择）：
  linpeas.sh            Linux
  winPEAS.bat           Windows（默认，轻量；推荐只放这个）
  winPEASx64.exe        Windows x64（可选，体积大，默认不用）
  winPEASx86.exe        Windows x86
  winPEASany.exe        Windows 通用 .NET
  winPEASarm64.exe      Windows ARM64

说明：
- Windows 目标默认使用轻量的 winPEAS.bat；需要完整 exe 时再放 exe 并在页面取消「轻量模式」；
- 文件放在这里后重新编译即可；运行时会释放到数据目录 tools/peass/ 下并优先使用；
- 目录里同时存在多个文件时，会按目标系统/架构自动挑选；
- 如果这里没有对应文件，程序仍会沿用旧逻辑（本机缓存 / 联网获取）。
