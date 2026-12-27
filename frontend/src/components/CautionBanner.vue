<template>
  <Alert
    v-if="caution?.show && !dismissed"
    theme="amber"
    icon="lucide-shield-alert"
    title="Your defences need work"
    :primary-action="{ label: 'See what to fix', variant: 'solid', onClick: () => emit('fix') }"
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

defineProps<{ caution?: { show: boolean; reasons: string[] } }>()
const emit = defineEmits<{ fix: [] }>()
// Dismissing hides it for this visit only; it comes back while the cause remains.
const dismissed = ref(false)
</script>
