<template>
  <Alert
    v-if="caution?.show && !dismissed"
    theme="amber"
    icon="lucide-shield-alert"
    title="Caution: your site needs attention"
    :primary-action="{ label: 'See what to fix', variant: 'solid', onClick: () => emit('fix') }"
    :secondary-action="
      reportable ? { label: 'Report to Frappe', iconLeft: 'lucide-life-buoy', onClick: () => emit('report') } : { label: 'Open alerts', route: { name: 'Alerts' } }
    "
    dismissible
    @dismiss="dismissed = true"
  >
    <template #description>
      <ul class="list-disc space-y-1 ps-4">
        <li v-for="reason in caution.reasons" :key="reason">{{ reason }}</li>
      </ul>
    </template>
  </Alert>
</template>

<script setup lang="ts">
import { ref } from 'vue'
import { Alert } from 'frappe-ui'

defineProps<{ caution?: { show: boolean; reasons: string[] }; reportable?: boolean }>()
const emit = defineEmits<{ fix: []; report: [] }>()
// Dismissing hides it for this visit only; it comes back while the cause remains.
const dismissed = ref(false)
</script>
