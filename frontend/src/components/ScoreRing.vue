<template>
  <div class="relative size-36 shrink-0" role="img" :aria-label="`Security score ${score} percent, ${rating}`">
    <svg viewBox="0 0 120 120" class="size-full -rotate-90">
      <circle cx="60" cy="60" r="52" fill="none" stroke-width="10" class="stroke-ink-gray-2" />
      <circle
        cx="60"
        cy="60"
        r="52"
        fill="none"
        stroke-width="10"
        stroke-linecap="round"
        :stroke-dasharray="circumference"
        :stroke-dashoffset="circumference * (1 - score / 100)"
        :class="ringClass"
        class="transition-all duration-700"
      />
    </svg>
    <div class="absolute inset-0 flex flex-col items-center justify-center">
      <span class="text-3xl font-semibold text-ink-gray-9">{{ score }}%</span>
      <span class="text-sm text-ink-gray-5">score</span>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'

const props = defineProps<{ score: number; rating: string }>()
const circumference = 2 * Math.PI * 52
const ringClass = computed(
  () =>
    ({ Good: 'stroke-ink-green-3', 'Needs Attention': 'stroke-ink-amber-3', 'At Risk': 'stroke-ink-red-3' })[
      props.rating
    ] || 'stroke-ink-gray-4',
)
</script>
