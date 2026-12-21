本目录存放内置的 mimikatz（构建期通过 go:embed 编入主程序，运行时从内存上传到目标，不落本机磁盘）。

来源：
  mimikatz 2.2.0-20220919（官方 Release 的 mimikatz_trunk.zip）
  https://github.com/gentilkiwi/mimikatz/releases/tag/2.2.0-20220919
  mimikatz.exe (x64)   1,355,264 bytes
  mimikatz.exe (Win32) 1,084,416 bytes
  作者：Benjamin DELPY `gentilkiwi`
  许可：CC BY 4.0 — https://creativecommons.org/licenses/by/4.0/

说明：
- 仅用于授权的安全测试；上传到目标后执行完立即删除。
- 主程序默认内置这两个文件；如担心杀软误报主程序，可用 `-tags nomimikatz`
  构建不含内置 mimikatz 的版本（仍可通过「常用工具」导入使用）。
- 32 位目标使用 mimikatz_win32.exe，其余使用 mimikatz_x64.exe。
