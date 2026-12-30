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

  <div class="mx-auto flex w-full max-w-7xl flex-col gap-4 p-5">
    <div class="flex flex-wrap items-center gap-2">
      <TabButtons v-model="tab" :options="tabs" />
      <FormControl v-model="query" type="text" placeholder="Search alerts" class="w-56">
        <template #prefix><span class="lucide-search size-4 text-ink-gray-5" aria-hidden="true" /></template>
      </FormControl>
      <Select v-model="severity" :options="severityOptions" class="w-40" />
    </div>

    <div v-if="alerts.loading && !alerts.data" class="flex justify-center py-16">
      <LoadingIndicator class="size-6 text-ink-gray-5" />
    </div>
    <div v-else-if="!rows.length" class="rounded-xl border border-outline-gray-2 p-10 text-center text-base text-ink-gray-6">
      {{ tab === 'open' && !query && !severity ? 'No unchecked alerts. All quiet.' : 'No alerts match.' }}
    </div>

    <div v-else class="overflow-x-auto">
      <table class="w-full text-left">
        <thead>
          <tr class="border-b border-outline-gray-1 text-sm text-ink-gray-5">
            <th class="py-2 pr-4 font-normal">Alert</th>
            <th class="py-2 pr-4 font-normal">Severity</th>
            <th class="py-2 pr-4 font-normal max-md:hidden">By</th>
            <th class="py-2 pr-4 font-normal max-md:hidden">IP</th>
            <th class="py-2 text-right font-normal">When</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="a in rows"
            :key="a.name"
            class="cursor-pointer border-b border-outline-gray-1 transition-colors hover:bg-surface-gray-1"
            @click="router.push({ name: 'Alert', params: { name: a.name } })"
          >
            <td class="py-2.5 pr-4">
              <div class="flex min-w-0 items-center gap-3">
                <span class="flex size-8 shrink-0 items-center justify-center rounded-lg" :class="severityTile[a.severity]">
                  <span class="size-4" :class="alertIcon[a.alert_type] || 'lucide-bell'" aria-hidden="true" />
                </span>
                <div class="flex min-w-0 flex-col">
                  <span class="max-w-xl truncate text-base text-ink-gray-9" :class="a.acknowledged && 'text-ink-gray-6'">{{ a.subject }}</span>
                  <span class="text-sm text-ink-gray-5">{{ a.alert_type }}<template v-if="a.acknowledged"> · Checked</template></span>
                </div>
              </div>
            </td>
            <td class="py-2.5 pr-4"><Badge :theme="severityTheme[a.severity]" :label="a.severity" /></td>
            <td class="py-2.5 pr-4 text-sm text-ink-gray-7 max-md:hidden">{{ a.user || 'System' }}</td>
            <td class="py-2.5 pr-4 font-mono text-sm text-ink-gray-7 max-md:hidden">{{ a.ip_address || '' }}</td>
            <td class="whitespace-nowrap py-2.5 text-right text-sm text-ink-gray-6">{{ timeAgo(a.creation) }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <Button v-if="alerts.hasNextPage" class="self-center" label="Load more" @click="alerts.next()" />
  </div>
</template>

<script setup lang="ts">
import { computed, inject, ref } from 'vue'
import { useRouter } from 'vue-router'
import { Badge, Button, FormControl, LoadingIndicator, PageHeader, PageHeaderTitle, Select, TabButtons, toast, useList } from 'frappe-ui'
import { useAction } from '@/data/api'
import { alertIcon, severityTheme, severityTile, timeAgo } from '@/data/format'

const router = useRouter()
const dashboard: any = inject('dashboard')
const tab = ref('open')
const tabs = [
  { value: 'open', label: 'Open' },
  { value: 'checked', label: 'Checked' },
  { value: 'all', label: 'All' },
]
const query = ref('')
const severity = ref('')
const severityOptions = [
  { label: 'Any severity', value: '' },
  ...['Critical', 'High', 'Medium', 'Low'].map((s) => ({ label: s, value: s })),
]

const alerts = useList<any>({
  doctype: 'Security Alert',
  fields: ['name', 'alert_type', 'severity', 'subject', 'user', 'ip_address', 'creation', 'acknowledged'],
  filters: () => ({
    ...(tab.value === 'open' ? { acknowledged: 0 } : tab.value === 'checked' ? { acknowledged: 1 } : {}),
    ...(severity.value ? { severity: severity.value } : {}),
  }),
  orderBy: 'creation desc',
  limit: 50,
})

const rows = computed(() => {
  const q = query.value.trim().toLowerCase()
  return (alerts.data || []).filter((a: any) => !q || `${a.subject} ${a.alert_type}`.toLowerCase().includes(q))
})
const openOnPage = computed(() => rows.value.filter((a: any) => !a.acknowledged))

const ack = useAction('api.dashboard.acknowledge')
async function acknowledge(names: string[]) {
  await ack.submit({ names })
  await Promise.all([alerts.reload(), dashboard.reload()])
  toast.success(names.length === 1 ? 'Marked as checked' : `${names.length} alerts marked as checked`)
}
</script>
