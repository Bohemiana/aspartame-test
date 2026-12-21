import type { Component, Ref } from 'vue'
import { nextTick, onBeforeUnmount, ref, watch } from 'vue'

/** 被最小化的窗口：底部 MiniWindowsBar 按这份名单渲染恢复条。 */
export interface MiniWindowItem {
  id: string
  title: string
  icon: Component
  restore: () => void
  close: () => void
}

export const miniWindows = ref<MiniWindowItem[]>([])

export function addMiniWindow(item: MiniWindowItem): void {
  miniWindows.value = [...miniWindows.value.filter((w) => w.id !== item.id), item]
}

export function removeMiniWindow(id: string): void {
  miniWindows.value = miniWindows.value.filter((w) => w.id !== id)
}

interface DialogWindowOptions {
  id: string
  title: () => string
  icon: Component
  open: Ref<boolean>
  close: () => void
}

/**
 * 模态对话框的窗口控件：
 * - 最小化 = 关掉弹窗（组件仍挂载，表单状态保留）并登记底部恢复条；
 * - 恢复时 isRestoreOpen() 为 true，弹窗据此跳过 open 时对表单的重置；
 * - 最大化状态由弹窗把 win-maximized 类挂到内容节点。
 */
export function useDialogWindow(opts: DialogWindowOptions) {
  const maximized = ref(false)
  let restored = false

  function minimize(): void {
    if (!opts.open.value) return
    addMiniWindow({
      id: opts.id,
      title: opts.title(),
      icon: opts.icon,
      restore: () => {
        restored = true
        removeMiniWindow(opts.id)
        opts.open.value = true
        // 等本次 watcher/渲染刷新跑完再复位，恢复窗口的 watch 才能读到 true。
        void nextTick(() => {
          restored = false
        })
      },
      close: () => {
        removeMiniWindow(opts.id)
        maximized.value = false
        opts.close()
      },
    })
    opts.open.value = false
  }

  function isRestoreOpen(): boolean {
    return restored
  }

  function toggleMaximize(): void {
    maximized.value = !maximized.value
  }

  watch(opts.open, (v) => {
    if (v) {
      removeMiniWindow(opts.id)
    } else if (!miniWindows.value.some((w) => w.id === opts.id)) {
      // 完整关闭（不是最小化）时复位最大化，下次打开回到常规尺寸。
      maximized.value = false
    }
  })

  onBeforeUnmount(() => removeMiniWindow(opts.id))

  return { maximized, minimize, toggleMaximize, isRestoreOpen }
}
