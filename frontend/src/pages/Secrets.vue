<template>
  <PageHeader>
    <PageHeaderTitle title="Secrets" />
    <Button label="Refresh" icon-left="lucide-refresh-cw" :loading="refresh.loading" @click="refreshNow" />
  </PageHeader>

  <div class="mx-auto flex w-full max-w-5xl flex-col gap-4 p-5">
    <Alert
      theme="gray"
      icon="lucide-lock-keyhole"
      title="Values are never stored or shown"
      description="Watchtower keeps only a salted fingerprint of each secret, so it can tell when one was rotated. Rotate a key at its provider first, then paste the new value into Frappe."
    />

    <div v-if="secrets.loading && !secrets.data" class="flex justify-center py-16">
      <LoadingIndicator class="size-6 text-ink-gray-5" />
    </div>
    <div v-else-if="!secrets.data?.length" class="rounded-xl border border-outline-gray-2 p-10 text-center text-ink-gray-6">
      No stored secrets found yet. Press Refresh to look again.
    </div>
    <div v-else class="divide-y divide-outline-gray-1 overflow-hidden rounded-xl border border-outline-gray-2">
      <div v-for="s in secrets.data" :key="s.name" class="flex flex-col gap-1.5 p-4 sm:flex-row sm:items-start sm:gap-4">
        <div class="shrink-0 sm:w-36"><Badge :theme="statusTheme[s.status]" :label="s.status" /></div>
        <div class="flex min-w-0 flex-1 flex-col gap-1">
          <span class="break-all font-mono text-sm text-ink-gray-9">{{ s.location }}</span>
          <span class="text-sm text-ink-gray-6">{{ s.note }}</span>
        </div>
        <span class="shrink-0 text-sm text-ink-gray-5">
          {{ s.last_changed ? `Changed ${timeAgo(s.last_changed)}` : `Seen since ${timeAgo(s.first_seen)}` }}
        </span>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { Alert, Badge, Button, LoadingIndicator, PageHeader, PageHeaderTitle, toast, useList } from 'frappe-ui'
import { useAction } from '@/data/api'
import { statusTheme, timeAgo } from '@/data/format'

const secrets = useList<any>({
  doctype: 'Stored Secret',
  fields: ['name', 'location', 'status', 'note', 'last_changed', 'first_seen'],
  filters: { still_present: 1 },
  orderBy: 'status asc',
  limit: 200,
})

const refresh = useAction('secret_inventory.refresh_now')
async function refreshNow() {
  await refresh.submit()
  toast.info('Refreshing in the background. This takes a few seconds.')
  setTimeout(() => secrets.reload(), 4000)
}
</script>
