<template>
  <PageHeader>
    <PageHeaderTitle title="Alerts" />
    <Button
      v-if="openOnPage.length"
      label="Mark all as checked"
      icon-left="lucide-check-check"
      :loading="ack.loading"
      @click="acknowledge(openOnPage.map((a) => a.name))"
    />
  </PageHeader>

  <div class="mx-auto flex w-full max-w-5xl flex-col gap-4 p-5">
    <Tabs v-model="tab" :tabs="tabs" variant="subtle" />

    <div v-if="alerts.loading && !alerts.data" class="flex justify-center py-16">
      <LoadingIndicator class="size-6 text-ink-gray-5" />
    </div>
    <div
      v-else-if="!alerts.data?.length"
      class="rounded-xl border border-outline-gray-2 p-10 text-center text-base text-ink-gray-6"
    >
      {{ tab === 'open' ? 'No unchecked alerts. All quiet.' : 'No alerts here.' }}
    </div>

    <div v-else class="divide-y divide-outline-gray-1 overflow-hidden rounded-xl border border-outline-gray-2">
      <div v-for="a in alerts.data" :key="a.name" class="flex flex-col gap-2 p-4 sm:flex-row sm:items-start sm:gap-4">
        <div class="flex shrink-0 items-center gap-2 sm:w-40">
          <Badge :theme="severityTheme[a.severity]" :label="a.severity" />
          <span class="text-sm text-ink-gray-5">{{ a.alert_type }}</span>
        </div>
        <div class="flex min-w-0 flex-1 flex-col gap-1">
          <span class="text-base font-medium text-ink-gray-9" :class="a.acknowledged && 'text-ink-gray-5'">
            {{ a.subject }}
          </span>
          <span v-if="a.details" class="whitespace-pre-line text-sm text-ink-gray-6">{{ a.details }}</span>
          <span class="text-sm text-ink-gray-5">
            {{ timeAgo(a.creation) }}<template v-if="a.ip_address"> · IP {{ a.ip_address }}</template>
          </span>
        </div>
        <div class="flex shrink-0 gap-2">
          <Button
            v-if="a.reference_doctype && a.reference_name"
            label="Open"
            variant="ghost"
            :href="`/desk/${slug(a.reference_doctype)}/${encodeURIComponent(a.reference_name)}`"
          />
          <Button
            v-if="onFrappeCloud"
            :label="a.reported_on ? 'Reported' : 'Report to Frappe'"
            icon-left="lucide-life-buoy"
            :variant="a.reported_on ? 'ghost' : 'subtle'"
            @click="openReport(a.name)"
          />
          <Button v-if="!a.acknowledged" label="Checked" icon-left="lucide-check" @click="acknowledge([a.name])" />
          <Badge v-else theme="gray" variant="outline" label="Checked" />
        </div>
      </div>
    </div>

    <Button v-if="alerts.hasNextPage" class="self-center" label="Load more" @click="alerts.next()" />
  </div>

  <ReportDialog v-model:open="reportOpen" :alert="reportAlert" @reported="alerts.reload()" />
</template>

<script setup lang="ts">
import { computed, inject, ref } from 'vue'
import { Badge, Button, LoadingIndicator, PageHeader, PageHeaderTitle, Tabs, toast, useList } from 'frappe-ui'
import ReportDialog from '@/components/ReportDialog.vue'
import { useAction } from '@/data/api'
import { severityTheme, timeAgo } from '@/data/format'

const dashboard: any = inject('dashboard')
const tab = ref<string | number>('open')
const tabs = [
  { value: 'open', label: 'Not checked' },
  { value: 'critical', label: 'Critical' },
  { value: 'all', label: 'All' },
]

const alerts = useList<any>({
  doctype: 'Security Alert',
  fields: ['name', 'alert_type', 'severity', 'subject', 'details', 'ip_address', 'creation', 'acknowledged', 'reference_doctype', 'reference_name', 'reported_on'],
  filters: () =>
    tab.value === 'open' ? { acknowledged: 0 } : tab.value === 'critical' ? { severity: 'Critical' } : {},
  orderBy: 'creation desc',
  limit: 30,
})

const openOnPage = computed(() => (alerts.data || []).filter((a: any) => !a.acknowledged))

const ack = useAction('api.dashboard.acknowledge')
async function acknowledge(names: string[]) {
  await ack.submit({ names })
  await Promise.all([alerts.reload(), dashboard.reload()])
  toast.success(names.length === 1 ? 'Marked as checked' : `${names.length} alerts marked as checked`)
}

const onFrappeCloud = computed(() => !!dashboard.data?.on_frappe_cloud)
const reportOpen = ref(false)
const reportAlert = ref<string | null>(null)
function openReport(name: string) {
  reportAlert.value = name
  reportOpen.value = true
}

const slug = (doctype: string) => doctype.toLowerCase().replace(/ /g, '-')
</script>
