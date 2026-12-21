<script setup lang="ts">
import { t } from '../../../lib/i18n'

defineProps<{
  cellMenu: { open: boolean; x: number; y: number; tabKind: '' | 'sql' | 'data' | 'design' }
  treeMenu: { open: boolean; x: number; y: number; kind: '' | 'conn' | 'db' | 'table' }
}>()

defineEmits<{
  copyCell: []
  copyRow: []
  copyColumn: []
  viewFull: []
  setNull: []
  openConn: []
  newQuery: []
  editConn: []
  testConn: []
  refreshConn: []
  closeConn: []
  deleteConn: []
  setCurrentDb: []
  refreshDb: []
  openTable: []
  openDesign: []
  quickQuery: []
  countRows: []
  exportTable: []
  copyTableName: []
  refreshTable: []
  truncate: []
  drop: []
}>()

// 菜单项样式（与网格右键菜单一致；危险项红色）
const menuItem = 'block w-full px-3 py-1.5 text-left hover:bg-hover'
const menuItemDanger = `${menuItem} text-danger`
</script>

<template>
  <!-- 右键菜单（单元格/行/列） -->
  <div
    v-if="cellMenu.open"
    class="fixed z-50 min-w-[150px] rounded-md border border-line bg-elevated py-1 text-[12px] shadow-pop"
    :style="{ left: `${cellMenu.x}px`, top: `${cellMenu.y}px` }"
    data-ctx-menu
    @click.stop
    @contextmenu.prevent
  >
    <button :class="menuItem" @click="$emit('copyCell')">{{ t('db.ctx.copyCell') }}</button>
    <button :class="menuItem" @click="$emit('copyRow')">{{ t('db.ctx.copyRow') }}</button>
    <button :class="menuItem" @click="$emit('copyColumn')">{{ t('db.ctx.copyColumn') }}</button>
    <div class="my-1 h-px bg-line" />
    <button :class="menuItem" @click="$emit('viewFull')">{{ t('db.ctx.viewFull') }}</button>
    <button v-if="cellMenu.tabKind === 'data'" :class="menuItem" @click="$emit('setNull')">
      {{ t('db.ctx.setNull') }}
    </button>
  </div>

  <!-- 树节点右键菜单（DB3：连接/库/表；DB4：快速查询/TRUNCATE/DROP） -->
  <div
    v-if="treeMenu.open"
    class="fixed z-50 min-w-[170px] rounded-md border border-line bg-elevated py-1 text-[12px] shadow-pop"
    :style="{ left: `${treeMenu.x}px`, top: `${treeMenu.y}px` }"
    data-ctx-menu
    @click.stop
    @contextmenu.prevent
  >
    <template v-if="treeMenu.kind === 'conn'">
      <button :class="menuItem" @click="$emit('openConn')">{{ t('db.menu.openConn') }}</button>
      <button :class="menuItem" @click="$emit('newQuery')">{{ t('db.menu.newQuery') }}</button>
      <button :class="menuItem" @click="$emit('editConn')">{{ t('db.menu.editConn') }}</button>
      <button :class="menuItem" @click="$emit('testConn')">{{ t('db.menu.testConn') }}</button>
      <button :class="menuItem" @click="$emit('refreshConn')">{{ t('db.refresh') }}</button>
      <button :class="menuItem" @click="$emit('closeConn')">{{ t('db.menu.closeConn') }}</button>
      <div class="my-1 h-px bg-line" />
      <button :class="menuItemDanger" @click="$emit('deleteConn')">{{ t('db.menu.deleteConn') }}</button>
    </template>
    <template v-else-if="treeMenu.kind === 'db'">
      <button :class="menuItem" @click="$emit('newQuery')">{{ t('db.menu.newQuery') }}</button>
      <button :class="menuItem" @click="$emit('setCurrentDb')">{{ t('db.menu.setCurrentDb') }}</button>
      <button :class="menuItem" @click="$emit('refreshDb')">{{ t('db.refresh') }}</button>
    </template>
    <template v-else-if="treeMenu.kind === 'table'">
      <button :class="menuItem" @click="$emit('openTable')">{{ t('db.menu.openTable') }}</button>
      <button :class="menuItem" @click="$emit('openDesign')">{{ t('db.menu.design') }}</button>
      <button :class="menuItem" @click="$emit('quickQuery')">{{ t('db.menu.quickQuery') }}</button>
      <button :class="menuItem" @click="$emit('countRows')">{{ t('db.menu.countRows') }}</button>
      <button :class="menuItem" @click="$emit('exportTable')">{{ t('db.menu.exportTable') }}</button>
      <button :class="menuItem" @click="$emit('copyTableName')">{{ t('db.menu.copyTableName') }}</button>
      <button :class="menuItem" @click="$emit('refreshTable')">{{ t('db.refresh') }}</button>
      <div class="my-1 h-px bg-line" />
      <button :class="menuItemDanger" @click="$emit('truncate')">{{ t('db.menu.truncate') }}</button>
      <button :class="menuItemDanger" @click="$emit('drop')">{{ t('db.menu.drop') }}</button>
    </template>
  </div>
</template>
