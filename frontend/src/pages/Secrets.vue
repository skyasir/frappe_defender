<template>
  <PageHeader>
    <PageHeaderTitle title="Secrets" />
    <Button label="Refresh" icon-left="lucide-refresh-cw" :loading="refresh.loading" @click="refreshNow" />
  </PageHeader>

  <div class="mx-auto flex w-full max-w-7xl flex-col gap-4 p-5">
    <p class="text-base text-ink-gray-6">
      Frappe Defender tracks when each key was last changed. It keeps only a salted fingerprint and never reads or shows the
      values. Rotate a key at its provider first, then paste the new value into Frappe.
    </p>

    <div v-if="secrets.loading && !secrets.data" class="flex justify-center py-16">
      <LoadingIndicator class="size-6 text-ink-gray-5" />
    </div>
    <div v-else-if="!secrets.data?.length" class="rounded-7 border border-outline-gray-2 p-10 text-center text-ink-gray-6">
      No stored secrets found yet. Press Refresh to look again.
    </div>
    <div v-else class="overflow-x-auto">
      <table class="w-full text-left">
        <thead>
          <tr class="border-b border-outline-gray-1 text-sm text-ink-gray-5">
            <th class="py-2 pr-4 font-normal">Secret</th>
            <th class="py-2 pr-4 font-normal">Status</th>
            <th class="py-2 text-right font-normal">Last changed</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="s in sorted" :key="s.name" class="border-b border-outline-gray-1">
            <td class="py-2.5 pr-4">
              <div class="flex min-w-0 items-center gap-3">
                <span class="flex size-8 shrink-0 items-center justify-center rounded-6 bg-surface-gray-2 text-ink-gray-6">
                  <span class="lucide-key-round size-4" aria-hidden="true" />
                </span>
                <div class="flex min-w-0 flex-col">
                  <span class="break-all font-mono text-sm text-ink-gray-9">{{ s.location }}</span>
                  <span v-if="s.note" class="text-sm text-ink-gray-5">{{ s.note }}</span>
                </div>
              </div>
            </td>
            <td class="py-2.5 pr-4"><Badge :theme="statusTheme[s.status]" :label="s.status" /></td>
            <td class="whitespace-nowrap py-2.5 text-right text-sm" :class="s.status === 'Rotate Now' ? 'text-ink-red-5' : 'text-ink-gray-6'">
              {{ s.last_changed ? timeAgo(s.last_changed) : `Seen since ${timeAgo(s.first_seen)}` }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { Badge, Button, LoadingIndicator, PageHeader, PageHeaderTitle, toast, useList } from 'frappe-ui'
import { useAction } from '@/data/api'
import { statusTheme, timeAgo } from '@/data/format'

const secrets = useList<any>({
  doctype: 'Stored Secret',
  fields: ['name', 'location', 'status', 'note', 'last_changed', 'first_seen'],
  filters: { still_present: 1 },
  limit: 200,
})
const rank: Record<string, number> = { 'Rotate Now': 0, 'Rotate Soon': 1, 'Not Tracked Yet': 2, OK: 3 }
const sorted = computed(() => [...(secrets.data || [])].sort((a: any, b: any) => (rank[a.status] ?? 9) - (rank[b.status] ?? 9)))

const refresh = useAction('secret_inventory.refresh_now')
async function refreshNow() {
  await refresh.submit()
  toast.info('Refreshing in the background. This takes a few seconds.')
  setTimeout(() => secrets.reload(), 4000)
}
</script>
