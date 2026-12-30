<template>
  <div class="flex items-start gap-3 rounded-lg px-2 py-2.5">
    <span class="flex size-8 shrink-0 items-center justify-center rounded-lg" :class="statusTile[item.status]">
      <span class="size-4" :class="statusIcon[item.status]" aria-hidden="true" />
    </span>
    <div class="flex min-w-0 flex-1 flex-col gap-0.5">
      <span class="text-base font-medium text-ink-gray-9">{{ item.check }}</span>
      <span class="text-sm text-ink-gray-6" :class="compact ? 'truncate' : ''">
        {{ item.status !== 'Pass' && item.how_to_fix ? `${item.detail} ${item.how_to_fix}` : item.detail }}
      </span>
    </div>
    <div class="flex shrink-0 items-center gap-2">
      <Badge variant="outline" :theme="severityTheme[item.severity]" :label="item.severity" class="max-sm:hidden" />
      <Button
        v-if="item.fix_route && item.status !== 'Pass'"
        label="Fix it"
        icon-right="lucide-arrow-up-right"
        :href="item.fix_route"
      />
    </div>
  </div>
</template>

<script setup lang="ts">
import { Badge, Button } from 'frappe-ui'
import { severityTheme, statusIcon, statusTile } from '@/data/format'

defineProps<{ item: any; compact?: boolean }>()
</script>
