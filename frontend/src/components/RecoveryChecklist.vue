<template>
  <section class="flex flex-col gap-4 rounded-xl border border-outline-gray-2 p-5">
    <div class="flex items-start justify-between gap-3">
      <div class="flex flex-col gap-0.5">
        <h3 class="text-lg font-semibold text-ink-gray-9">Breach checklist</h3>
        <p class="text-sm text-ink-gray-5">What to do after any suspected breach.</p>
      </div>
      <Badge :theme="recovery.done === recovery.total ? 'green' : 'orange'" size="md" :label="`${recovery.done} of ${recovery.total} done`" />
    </div>
    <div class="h-1.5 overflow-hidden rounded-full bg-surface-gray-2">
      <div class="h-full rounded-full transition-all" :style="{ background: 'var(--ink-green-5)', width: `${(recovery.done / (recovery.total || 1)) * 100}%` }" />
    </div>
    <ul class="flex flex-col divide-y divide-outline-gray-1">
      <li v-for="step in recovery.steps" :key="step.label" class="flex items-start gap-3 py-3">
        <span class="mt-0.5 size-4 shrink-0" :class="icons[step.status]" />
        <div class="flex flex-1 flex-col gap-0.5">
          <span class="text-base text-ink-gray-9" :class="step.status === 'done' ? 'text-ink-gray-5 line-through' : ''">{{ step.label }}</span>
          <span class="text-sm text-ink-gray-5">{{ step.detail }}</span>
        </div>
        <Button v-if="step.status !== 'done'" size="sm" variant="ghost" icon-right="lucide-arrow-up-right" :label="step.status === 'review' ? 'Review' : 'Do it'" :href="step.route" />
      </li>
    </ul>
  </section>
</template>

<script setup lang="ts">
import { Badge, Button } from 'frappe-ui'

defineProps<{ recovery: any }>()
const icons: Record<string, string> = {
  done: 'lucide-circle-check-big text-ink-green-5',
  todo: 'lucide-circle text-ink-gray-4',
  review: 'lucide-eye text-ink-blue-5',
}
</script>
