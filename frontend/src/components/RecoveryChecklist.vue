<template>
  <Panel title="After a breach" :sub="`${recovery.done} of ${recovery.total} done`" flush>
    <ul class="flex flex-col">
      <li v-for="step in recovery.steps" :key="step.label" class="flex items-start gap-3 rounded-lg px-2 py-2.5">
        <span class="mt-0.5 size-4 shrink-0" :class="icons[step.status]" aria-hidden="true" />
        <div class="flex min-w-0 flex-1 flex-col gap-0.5">
          <span class="text-base text-ink-gray-9" :class="step.status === 'done' ? 'text-ink-gray-5 line-through' : ''">
            {{ step.label }}
          </span>
          <span class="text-sm text-ink-gray-5">{{ step.detail }}</span>
        </div>
        <Button
          v-if="step.status !== 'done'"
          variant="ghost"
          icon-right="lucide-arrow-up-right"
          :label="step.status === 'review' ? 'Review' : 'Do it'"
          :href="step.route"
        />
      </li>
    </ul>
  </Panel>
</template>

<script setup lang="ts">
import { Button } from 'frappe-ui'
import Panel from '@/components/Panel.vue'

defineProps<{ recovery: any }>()
const icons: Record<string, string> = {
  done: 'lucide-circle-check-big text-ink-green-5',
  todo: 'lucide-circle text-ink-gray-4',
  review: 'lucide-eye text-ink-blue-5',
}
</script>
