<script setup lang="ts">
import { computed } from 'vue'

const props = withDefaults(defineProps<{ values: number[]; h?: number }>(), { h: 72 })

const VB_W = 440

/** Catmull-Rom → 三次贝塞尔，得到平滑曲线（viewBox 固定 440 宽，实际渲染拉伸） */
const geo = computed(() => {
  const v = props.values
  const H = props.h
  if (v.length < 2) return { line: '', area: '', lastY: H / 2 }
  const pad = 4
  const stepX = (VB_W - pad * 2) / (v.length - 1)
  const pts = v.map((val, i) => [pad + i * stepX, pad + (1 - val) * (H - pad * 2)] as const)

  let d = `M ${pts[0]![0]} ${pts[0]![1]}`
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[i - 1] ?? pts[i]!
    const p1 = pts[i]!
    const p2 = pts[i + 1]!
    const p3 = pts[i + 2] ?? p2
    const c1x = p1[0] + (p2[0] - p0[0]) / 6
    const c1y = p1[1] + (p2[1] - p0[1]) / 6
    const c2x = p2[0] - (p3[0] - p1[0]) / 6
    const c2y = p2[1] - (p3[1] - p1[1]) / 6
    d += ` C ${c1x} ${c1y}, ${c2x} ${c2y}, ${p2[0]} ${p2[1]}`
  }
  const last = pts[pts.length - 1]!
  return {
    line: d,
    area: `${d} L ${last[0]} ${H - pad} L ${pts[0]![0]} ${H - pad} Z`,
    lastY: last[1],
  }
})

const last = computed(() => props.values[props.values.length - 1] ?? 0)
</script>

<template>
  <div class="relative w-full" :style="{ height: `${h}px` }">
    <svg
      class="block h-full w-full"
      :viewBox="`0 0 ${VB_W} ${h}`"
      preserveAspectRatio="none"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="spark-fill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="var(--t-accent)" stop-opacity="0.26" />
          <stop offset="100%" stop-color="var(--t-accent)" stop-opacity="0" />
        </linearGradient>
      </defs>
      <path :d="geo.area" fill="url(#spark-fill)" />
      <path
        :d="geo.line"
        fill="none"
        stroke="var(--t-accent)"
        stroke-width="1.5"
        stroke-linecap="round"
        vector-effect="non-scaling-stroke"
      />
    </svg>

    <!-- 末端标记 + 当前值（用 HTML 定位，避免拉伸变形） -->
    <span
      class="absolute right-[2px] size-[7px] -translate-y-1/2 rounded-full border border-surface bg-accent"
      :style="{ top: `${geo.lastY}px` }"
    />
    <span class="nums absolute -top-1 right-0 text-[11px] font-medium text-ink-2">
      {{ (last * 100).toFixed(0) }}%
    </span>
  </div>
</template>
