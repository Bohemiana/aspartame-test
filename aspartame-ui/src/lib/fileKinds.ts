/** 文本/二进制判定（FM16：对齐 Java MainController 的扩展名 + 首块字节嗅探）。 */

/** 明显二进制扩展名（无需嗅探直接走 HEX）。 */
export const BINARY_EXTS = [
  'exe', 'dll', 'so', 'dylib', 'bin', 'class', 'jar', 'war', 'pyc', 'o', 'a', 'lib',
  'zip', 'gz', 'tar', 'rar', '7z', 'bz2', 'xz', 'img', 'iso', 'db', 'sqlite', 'mdb',
  'png', 'jpg', 'jpeg', 'gif', 'bmp', 'ico', 'webp', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx',
]

/** 文本扩展名：命中即直接按文本打开。 */
export const TEXT_EXTS = [
  'txt', 'md', 'log', 'conf', 'config', 'ini', 'properties', 'env', 'yml', 'yaml',
  'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'jsp', 'jspx', 'asp', 'aspx', 'ashx', 'asmx',
  'js', 'ts', 'css', 'html', 'htm', 'json', 'xml', 'sql', 'sh', 'bash', 'py', 'java', 'c', 'cpp', 'h', 'cs', 'go', 'rs', 'rb',
]

export function isBinaryExt(ext: string): boolean {
  return BINARY_EXTS.includes(ext)
}

/** 文本扩展名之外，嗅探首块字节：不可打印（含 NUL）>30% → 二进制。 */
export function looksBinary(bin: string): boolean {
  if (!bin.length) return false
  let bad = 0
  for (let i = 0; i < bin.length; i++) {
    const c = bin.charCodeAt(i)
    if (c === 0 || (c < 0x20 && c !== 9 && c !== 10 && c !== 13)) bad++
  }
  return bad / bin.length > 0.3
}
