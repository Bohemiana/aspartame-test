/** 文件面板弹窗状态（同一时刻只允许一个）。 */
export type FileModal =
  | { kind: 'prompt'; title: string; hint?: string; confirmText: string; action: (v: string) => Promise<void> }
  | { kind: 'confirm'; title: string; message: string; danger?: boolean; confirmText?: string; action: () => Promise<void> }
  | { kind: 'stat' }
  | { kind: 'search' }
  | { kind: 'disk' }
  | null
