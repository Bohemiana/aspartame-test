/**
 * 所有 AppSelect 实例共享的「当前打开的下拉」持有者。
 *
 * 必须放在独立模块里：写在 AppSelect.vue 的 <script setup> 顶层时，
 * 那个变量是每个组件实例各一份的，同页两个下拉互不知情，会同时展开。
 * 模块级单例则天然全局唯一。
 */
export const activeSelectHolder: { close: (() => void) | null } = { close: null }
