import { ref } from 'vue'

import { api } from '../lib/api'
import { t } from '../lib/i18n'
import { baseName, joinRemote } from '../lib/remotePath'
import type { FileEntry } from '../lib/types'
import { useToast } from './useToast'

interface FileClipboardOptions {
  pickedEntries: () => FileEntry[]
  fullPath: (name: string) => string
  cardName: () => string
  demo: () => boolean
  path: () => string
  load: (p: string) => Promise<void> | void
}

/** 文件面板内部剪贴板（FM1；对等 Java FileClipboard：跨目录保留、重启丢失）。 */
export function useFileClipboard(opts: FileClipboardOptions) {
  const toast = useToast()
  const clipboard = ref<{ action: 'copy' | 'cut'; paths: string[] } | null>(null)

  function resetClipboard(): void {
    clipboard.value = null
  }

  function setClipboard(action: 'copy' | 'cut'): void {
    const items = opts.pickedEntries()
    if (!items.length) return
    clipboard.value = { action, paths: items.map((e) => opts.fullPath(e.name)) }
  }

  /** 同目录粘贴自动改名：`<name>_copy.ext` / `<dir>_copy`（对齐 Java handlePaste）。 */
  function pasteSuffix(name: string): string {
    const dot = name.lastIndexOf('.')
    return dot > 0 ? `${name.slice(0, dot)}_copy${name.slice(dot)}` : `${name}_copy`
  }

  async function pasteInto(destDir: string): Promise<void> {
    const clip = clipboard.value
    if (!clip || !clip.paths.length) {
      toast.err(t('files.toast.clipEmpty'))
      return
    }
    if (opts.demo()) {
      toast.info(t('files.toast.demoTitle'), t('files.toast.demoBody'))
      return
    }
    let ok = 0
    for (const src of clip.paths) {
      const leaf = baseName(src)
      const isCut = clip.action === 'cut'
      const dst =
        !isCut && joinRemote(destDir, leaf) === src
          ? joinRemote(destDir, pasteSuffix(leaf))
          : joinRemote(destDir, leaf)
      try {
        const res = isCut
          ? await api.renamePath(opts.cardName(), src, dst)
          : await api.copyPath(opts.cardName(), src, destDir, dst)
        if (res.success) {
          ok++
          toast.ok(
            isCut
              ? t('files.toast.pasteMoveOk', { name: baseName(dst) })
              : t('files.toast.pasteCopyOk', { name: baseName(dst) }),
          )
        } else {
          toast.err(
            isCut
              ? t('files.toast.pasteMoveFail', { msg: res.message })
              : t('files.toast.pasteCopyFail', { msg: res.message }),
          )
        }
      } catch (e) {
        toast.err(
          isCut
            ? t('files.toast.pasteMoveFail', { msg: msg(e) })
            : t('files.toast.pasteCopyFail', { msg: msg(e) }),
        )
      }
    }
    if (clip.action === 'cut') clipboard.value = null // 对齐 Java：CUT 粘贴后清空
    if (ok) await opts.load(opts.path())
  }

  return { clipboard, setClipboard, pasteInto, resetClipboard }
}

function msg(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}
