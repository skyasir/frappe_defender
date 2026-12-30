<template>
  <Dialog v-model:open="open" :title="title" icon="lucide-siren" theme="red" size="2xl">
    <div v-if="alert" class="flex flex-col gap-3">
      <p class="text-base font-medium text-ink-gray-9">{{ alert.subject }}</p>
      <p class="text-sm text-ink-gray-5">{{ timeAgo(alert.creation) }}</p>
      <pre class="max-h-[50vh] overflow-auto whitespace-pre-wrap rounded-lg bg-surface-gray-1 p-4 font-sans text-sm text-ink-gray-8">{{ alert.details }}</pre>
    </div>
    <template #actions>
      <div class="flex flex-wrap justify-end gap-2">
        <Button label="Mark as checked" icon-left="lucide-check" :loading="ack.loading" @click="acknowledge" />
        <Button v-if="reportable" label="Report to Frappe" icon-left="lucide-life-buoy" @click="emit('report', alert.name)" />
        <Button
          label="See what happened"
          variant="solid"
          theme="red"
          icon-left="lucide-siren"
          :route="{ name: 'Alert', params: { name: alert.name } }"
          @click="open = false"
        />
      </div>
    </template>
  </Dialog>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { Button, Dialog, toast } from 'frappe-ui'
import { useAction } from '@/data/api'
import { timeAgo } from '@/data/format'

const open = defineModel<boolean>('open', { default: false })
const props = defineProps<{ alert: any; reportable?: boolean }>()
const emit = defineEmits<{ report: [name: string]; checked: [] }>()

const title = computed(() =>
  props.alert?.alert_type === 'Possible Attack' ? 'Possible attack on this site' : `${props.alert?.severity || ''} security alert`,
)

const ack = useAction('api.dashboard.acknowledge')
async function acknowledge() {
  await ack.submit({ names: [props.alert.name] })
  toast.success('Marked as checked')
  open.value = false
  emit('checked')
}
</script>
