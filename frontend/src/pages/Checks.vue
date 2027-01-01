<template>
  <PageHeader>
    <PageHeaderTitle title="Security checks" />
    <div class="flex items-center gap-2">
      <span v-if="scan" class="text-sm text-ink-gray-5 max-sm:hidden">Score {{ scan.score }}%, {{ scan.rating }}</span>
      <Button label="Run scan" variant="solid" icon-left="lucide-scan-line" :loading="runScan.loading" @click="rescan" />
    </div>
  </PageHeader>

  <div class="mx-auto flex w-full max-w-4xl flex-col gap-4 p-5">
    <div class="flex flex-wrap items-center gap-2">
      <TabButtons v-model="tab" :options="tabs" />
      <FormControl v-model="query" type="text" placeholder="Search checks" class="w-56">
        <template #prefix><span class="lucide-search size-4 text-ink-gray-5" aria-hidden="true" /></template>
      </FormControl>
      <Button v-if="category" :label="category" icon-right="lucide-x" variant="subtle" aria-label="Show every category" @click="clearCategory" />
    </div>

    <div v-if="dashboard.loading && !scan" class="flex justify-center py-16">
      <LoadingIndicator class="size-6 text-ink-gray-5" />
    </div>
    <div v-else-if="!scan" class="rounded-xl border border-outline-gray-2 p-10 text-center text-base text-ink-gray-6">
      No scan yet. Press Run scan to check this site.
    </div>
    <div v-else-if="!rows.length" class="flex flex-col items-center gap-2 rounded-xl border border-outline-gray-2 p-10 text-center">
      <span class="lucide-shield-check size-6 text-ink-green-5" aria-hidden="true" />
      <p class="text-base text-ink-gray-7">{{ tab === 'todo' && !query ? 'Every check passes. Nothing to fix.' : 'No checks match.' }}</p>
    </div>
    <div v-else class="-mx-2 flex flex-col divide-y divide-outline-gray-1">
      <FixItem v-for="item in rows" :key="item.check" :item="item" />
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, inject, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { Button, FormControl, LoadingIndicator, PageHeader, PageHeaderTitle, TabButtons, toast } from 'frappe-ui'
import FixItem from '@/components/FixItem.vue'
import { useAction } from '@/data/api'

const dashboard: any = inject('dashboard')
const scan = computed(() => dashboard.data?.scan)

const tab = ref('todo')
const tabs = [
  { value: 'todo', label: 'To fix' },
  { value: 'passing', label: 'Passing' },
  { value: 'all', label: 'All' },
]
const query = ref('')
// ?category=Login narrows the list, as the alert page's Respond step links here.
const route = useRoute()
const router = useRouter()
const category = computed(() => (route.query.category as string) || '')
const clearCategory = () => router.replace({ query: {} })
const order: Record<string, number> = { Fail: 0, Warn: 1, Pass: 2 }
const sev: Record<string, number> = { Critical: 0, High: 1, Medium: 2, Low: 3 }
const rows = computed(() => {
  const q = query.value.trim().toLowerCase()
  return (scan.value?.items || [])
    .filter((i: any) => (tab.value === 'all' ? true : tab.value === 'passing' ? i.status === 'Pass' : i.status !== 'Pass'))
    .filter((i: any) => !category.value || i.category === category.value)
    .filter((i: any) => !q || `${i.check} ${i.category} ${i.detail}`.toLowerCase().includes(q))
    .sort((a: any, b: any) => order[a.status] - order[b.status] || sev[a.severity] - sev[b.severity])
})

const runScan = useAction('tasks.scan_now')
async function rescan() {
  await runScan.submit()
  await dashboard.reload()
  toast.success(`Scan done: ${scan.value?.score}%`)
}
</script>
