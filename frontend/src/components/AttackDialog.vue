<template>
  <Dialog v-model:open="open" :title="title" icon="lucide-siren" theme="red" size="2xl">
    <div v-if="alert" class="flex flex-col gap-4">
      <div class="flex flex-col gap-1">
        <p class="text-base font-medium text-ink-gray-9">{{ alert.subject }}</p>
        <p class="text-sm text-ink-gray-6">{{ timeAgo(alert.creation) }}. Open it to see each change and stop them, step by step.</p>
      </div>
      <dl class="grid gap-3 sm:grid-cols-3">
        <div v-for="f in facts" :key="f.label" class="flex flex-col gap-0.5 rounded-lg bg-surface-gray-2 px-3 py-2.5">
          <dt class="text-sm text-ink-gray-6">{{ f.label }}</dt>
          <dd class="truncate text-base font-medium text-ink-gray-9" :class="f.mono && 'font-mono'">{{ f.value }}</dd>
        </div>
      </dl>
    </div>
    <template #actions>
      <div class="flex flex-wrap justify-end gap-2">
        <Button label="Mark as checked" icon-left="lucide-check" :loading="ack.loading" @click="acknowledge" />
        <Button v-if="reportable" label="Report to Frappe" icon-left="lucide-life-buoy" @click="emit('report', alert.name)" />
        <Button
          label="See what happened"
          variant="solid"
          theme="red"
          icon-right="lucide-arrow-right"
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
import { clock, parseDetails, timeAgo } from '@/data/format'

const open = defineModel<boolean>('open', { default: false })
const props = defineProps<{ alert: any; reportable?: boolean }>()
const emit = defineEmits<{ report: [name: string]; checked: [] }>()

const title = computed(() =>
  props.alert?.alert_type === 'Possible Attack' ? 'Possible attack on this site' : `${props.alert?.severity || ''} security alert`,
)

// Three numbers instead of the full text: the alert page has the rest.
const facts = computed(() => {
  const a = props.alert
  if (!a) return []
  const happened = parseDetails(a.details).happened
  const ips = [...new Set(happened.map((c) => c.meta.match(/IP ([0-9a-fA-F.:]+)/)?.[1]).filter(Boolean))]
  return [
    { label: 'Changes', value: String(happened.length || 1) },
    { label: 'From IP', value: (ips.length === 1 ? ips[0] : a.ip_address) || (ips.length ? `${ips.length} IPs` : 'Unknown'), mono: true },
    { label: 'Started', value: happened[0]?.time || clock(a.creation) },
  ]
})

const ack = useAction('api.dashboard.acknowledge')
async function acknowledge() {
  await ack.submit({ names: [props.alert.name] })
  toast.success('Marked as checked')
  open.value = false
  emit('checked')
}
</script>
