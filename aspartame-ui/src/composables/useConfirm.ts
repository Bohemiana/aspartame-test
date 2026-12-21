import { ref } from 'vue'

import { t } from '../lib/i18n'

/**
 * 应用内确认弹窗（替代 window.confirm 的浏览器原生界面）。
 * 用法：`if (!(await confirmAction(msg, { danger: true }))) return`
 */
export interface ConfirmRequest {
  title: string
  message: string
  okText: string
  cancelText: string
  danger: boolean
  resolve: (ok: boolean) => void
}

export interface ConfirmOptions {
  title?: string
  okText?: string
  danger?: boolean
}

export const confirmRequest = ref<ConfirmRequest | null>(null)

export function confirmAction(message: string, opts: ConfirmOptions = {}): Promise<boolean> {
  // 上一个未处理的确认按“取消”收尾，避免 Promise 悬挂。
  confirmRequest.value?.resolve(false)
  return new Promise<boolean>((resolve) => {
    confirmRequest.value = {
      title: opts.title ?? t('common.confirmTitle'),
      message,
      okText: opts.okText ?? t('common.confirm'),
      cancelText: t('common.cancel'),
      danger: opts.danger ?? true,
      resolve,
    }
  })
}

export function resolveConfirm(ok: boolean): void {
  const req = confirmRequest.value
  confirmRequest.value = null
  req?.resolve(ok)
}
