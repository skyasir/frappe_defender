<template>
  <Dialog v-model:open="open" title="Report to Frappe" icon="lucide-life-buoy" theme="amber" size="2xl">
    <div class="flex flex-col gap-4">
      <div v-if="draft.loading" class="flex justify-center py-10">
        <LoadingIndicator class="size-6 text-ink-gray-5" />
      </div>
      <template v-else-if="draft.data">
        <p class="text-base text-ink-gray-7">
          This opens a new ticket on the Frappe support portal with the subject filled in. The full report below is
          copied for you: paste it into the description and attach anything else you have.
        </p>
        <Alert
          v-if="draft.data.reported_on"
          theme="green"
          :title="`Already reported ${timeAgo(draft.data.reported_on)}`"
        />
        <FormControl :model-value="draft.data.subject" label="Subject" readonly />
        <FormControl v-model="body" type="textarea" label="Report" :rows="14" />
        <p class="text-sm text-ink-gray-5">
          Nothing is sent until you submit the ticket yourself. Never paste passwords, API keys or encryption keys.
        </p>
      </template>
    </div>
    <template #actions="{ close }">
      <div class="flex flex-wrap justify-end gap-2">
        <Button label="Email security@frappe.io instead" variant="ghost" :href="draft.data?.mailto" @click="markReported" />
        <Button
          label="Copy report and open support portal"
          variant="solid"
          icon-right="lucide-arrow-up-right"
          :disabled="!draft.data"
          @click="copyAndOpen(close)"
        />
      </div>
    </template>
  </Dialog>
</template>

<script setup lang="ts">
import { ref, watch } from 'vue'
import { Alert, Button, Dialog, FormControl, LoadingIndicator, toast, useCall } from 'frappe-ui'
import { useAction } from '@/data/api'
import { timeAgo } from '@/data/format'

const props = defineProps<{ alert: string | null }>()
const emit = defineEmits<{ reported: [] }>()
const open = defineModel<boolean>('open', { default: false })
const body = ref('')

const draft = useCall<any, { alert: string }>({
  url: '/api/v2/method/frappe_defender.api.report.get_report_draft',
  method: 'GET',
  immediate: false,
  params: () => ({ alert: props.alert as string }),
})
watch(
  () => [open.value, props.alert],
  () => {
    if (open.value && props.alert) draft.fetch()
  },
  { immediate: true },
)
watch(
  () => draft.data,
  (d) => (body.value = d?.body || ''),
)

const mark = useAction('api.report.mark_reported')
function markReported() {
  if (props.alert) mark.submit({ alert: props.alert }).then(() => emit('reported'))
}

async function copyAndOpen(close: () => void) {
  // Copy first: opening the tab moves focus away, and the clipboard needs focus.
  try {
    await navigator.clipboard.writeText(body.value)
  } catch {
    toast.warning('Could not copy automatically. Select the report text and copy it first.')
    return
  }
  const tab = window.open(draft.data.portal_url, '_blank')
  if (tab) tab.opener = null
  else toast.info('Allow pop-ups to open the support portal, or go to support.frappe.io.')
  toast.success('Report copied. Paste it into the ticket description.')
  markReported()
  close()
}
</script>
