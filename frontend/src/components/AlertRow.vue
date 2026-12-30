<template>
  <router-link
    :to="{ name: 'Alert', params: { name: alert.name } }"
    class="flex items-center gap-3 rounded-lg px-2 py-2 transition-colors hover:bg-surface-gray-2"
  >
    <span class="flex size-8 shrink-0 items-center justify-center rounded-lg" :class="severityTile[alert.severity]">
      <span class="size-4" :class="alertIcon[alert.alert_type] || 'lucide-bell'" aria-hidden="true" />
    </span>
    <span class="flex min-w-0 flex-1 flex-col gap-0.5">
      <span class="truncate text-base text-ink-gray-9">{{ alert.subject }}</span>
      <span class="text-sm text-ink-gray-5">{{ alert.severity }} · {{ timeAgo(alert.creation) }}</span>
    </span>
  </router-link>
</template>

<script setup lang="ts">
import { alertIcon, severityTile, timeAgo } from '@/data/format'

defineProps<{ alert: any }>()
</script>
