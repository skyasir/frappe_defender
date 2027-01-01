<template>
  <PageHeader>
    <div class="flex min-w-0 items-center gap-1 text-lg">
      <router-link :to="{ name: 'Alerts' }" class="text-ink-gray-5 hover:text-ink-gray-7">Alerts</router-link>
      <span class="text-ink-gray-4">/</span>
      <span class="truncate font-semibold text-ink-gray-9">{{ alert?.alert_type || 'Alert' }}</span>
    </div>
    <div v-if="alert" class="flex items-center gap-2">
      <Button
        v-if="!alert.acknowledged"
        class="max-sm:hidden"
        label="Mark as checked"
        icon-left="lucide-check"
        :loading="ack.loading"
        @click="acknowledge"
      />
      <Button
        v-if="onFrappeCloud"
        :label="alert.reported_on ? 'Reported' : 'Report to Frappe'"
        icon-left="lucide-life-buoy"
        :variant="alert.reported_on ? 'subtle' : 'solid'"
        @click="openReport(alert.name)"
      />
    </div>
  </PageHeader>

  <div v-if="res.loading && !alert" class="flex justify-center py-20">
    <LoadingIndicator class="size-6 text-ink-gray-5" />
  </div>
  <div v-else-if="!alert" class="mx-auto max-w-xl p-10 text-center text-base text-ink-gray-6">
    This alert was not found. It may have been deleted.
  </div>

  <div v-else class="mx-auto grid w-full max-w-7xl gap-8 p-5 lg:grid-cols-3">
    <div class="flex min-w-0 flex-col gap-8 lg:col-span-2">
      <!-- Header -->
      <div class="flex flex-col gap-3">
        <div class="flex items-start gap-4">
          <span class="flex size-14 shrink-0 items-center justify-center rounded-xl" :class="severityTile[alert.severity]">
            <span class="size-6" :class="alertIcon[alert.alert_type] || 'lucide-bell'" aria-hidden="true" />
          </span>
          <div class="flex min-w-0 flex-col gap-2">
            <h1 class="text-xl font-semibold text-ink-gray-9">{{ alert.subject }}</h1>
            <div class="flex flex-wrap items-center gap-2">
              <Badge :theme="severityTheme[alert.severity]" :label="alert.severity" />
              <Badge :theme="alert.acknowledged ? 'gray' : 'red'" :label="alert.acknowledged ? 'Checked' : 'Open'" />
              <span class="text-sm text-ink-gray-5">{{ timeAgo(alert.creation) }}</span>
              <span v-if="ip" class="font-mono text-sm text-ink-gray-5">· {{ ip }}</span>
            </div>
          </div>
        </div>
        <p v-if="parsed.summary" class="text-base text-ink-gray-7">{{ parsed.summary }}</p>
      </div>

      <!-- Timeline -->
      <section class="flex flex-col gap-3">
        <div class="flex flex-col gap-0.5">
          <h2 class="text-lg font-semibold text-ink-gray-9">What happened, minute by minute</h2>
          <p class="text-sm text-ink-gray-5">{{ timeline.length > 1 ? `${timeline.length} changes${ip ? ` from ${ip}` : ''}` : 'One change' }}</p>
        </div>
        <ol class="flex flex-col">
          <li v-for="(step, i) in timeline" :key="i" class="relative flex gap-3 pb-5 last:pb-0">
            <span v-if="i < timeline.length - 1" class="absolute left-4 top-9 h-[calc(100%-2.25rem)] w-px bg-surface-gray-3" />
            <span class="flex size-8 shrink-0 items-center justify-center rounded-lg" :class="severityTile[severityOf(step.type)]">
              <span class="size-4" :class="alertIcon[step.type] || 'lucide-dot'" aria-hidden="true" />
            </span>
            <div class="flex min-w-0 flex-1 flex-col gap-0.5 pt-1">
              <div class="flex items-start justify-between gap-3">
                <span class="text-base text-ink-gray-9">{{ step.text }}</span>
                <span v-if="step.time" class="shrink-0 font-mono text-sm text-ink-gray-5">{{ step.time }}</span>
              </div>
              <span class="text-sm text-ink-gray-5">{{ [step.type, step.meta].filter(Boolean).join(' · ') }}</span>
            </div>
          </li>
        </ol>
      </section>

      <!-- Do this now, or the plain details -->
      <section v-if="parsed.steps.length" class="flex flex-col gap-3">
        <div class="flex flex-col gap-0.5">
          <h2 class="text-lg font-semibold text-ink-gray-9">Do this now</h2>
          <p class="text-sm text-ink-gray-5">In this order</p>
        </div>
        <ol class="flex flex-col divide-y divide-outline-gray-1">
          <li v-for="(s, i) in parsed.steps" :key="i" class="flex gap-4 py-3">
            <span class="w-5 shrink-0 text-base font-medium text-ink-gray-5">{{ i + 1 }}</span>
            <span class="text-base text-ink-gray-8">{{ s }}</span>
          </li>
        </ol>
      </section>
    </div>

    <!-- Facts -->
    <aside class="flex flex-col gap-4 lg:border-l lg:border-outline-gray-1 lg:pl-8">
      <h2 class="text-base font-semibold text-ink-gray-9">Details</h2>
      <dl class="flex flex-col gap-3">
        <div v-for="f in facts" :key="f.label" class="flex items-start gap-3">
          <span class="mt-0.5 size-4 shrink-0 text-ink-gray-5" :class="f.icon" aria-hidden="true" />
          <dt class="w-24 shrink-0 text-sm text-ink-gray-5">{{ f.label }}</dt>
          <dd class="min-w-0 flex-1 break-words text-sm text-ink-gray-9">
            <a v-if="f.href" :href="f.href" class="text-ink-blue-5 hover:underline">{{ f.value }}</a>
            <template v-else>{{ f.value }}</template>
          </dd>
        </div>
      </dl>
      <Button
        v-if="!alert.acknowledged"
        class="sm:hidden"
        label="Mark as checked"
        icon-left="lucide-check"
        :loading="ack.loading"
        @click="acknowledge"
      />
    </aside>
  </div>
</template>

<script setup lang="ts">
import { computed, inject } from 'vue'
import { useRoute } from 'vue-router'
import { Badge, Button, LoadingIndicator, PageHeader, toast, useList } from 'frappe-ui'
import { boot, useAction } from '@/data/api'
import { alertIcon, clock, deskSlug, parseDetails, severityTheme, severityTile, timeAgo } from '@/data/format'

const route = useRoute()
const dashboard: any = inject('dashboard')
const openReport = inject('openReport') as (name: string) => void

const res = useList<any>({
  doctype: 'Security Alert',
  fields: ['name', 'alert_type', 'severity', 'subject', 'details', 'user', 'ip_address', 'creation', 'acknowledged', 'reference_doctype', 'reference_name', 'reported_on'],
  filters: () => ({ name: route.params.name as string }),
  limit: 1,
})
const alert = computed(() => res.data?.[0])
const parsed = computed(() => parseDetails(alert.value?.details))

// An attack lists its own changes; any other alert is one change.
const timeline = computed(() => {
  const a = alert.value
  if (!a) return []
  if (parsed.value.happened.length) return parsed.value.happened
  const meta = [a.user, a.ip_address && `IP ${a.ip_address}`].filter(Boolean).join(', ')
  return [{ time: clock(a.creation), type: a.alert_type, text: a.subject, meta }]
})
const ip = computed(() => {
  const ips = new Set(timeline.value.map((t) => t.meta.match(/IP ([0-9a-fA-F.:]+)/)?.[1]).filter(Boolean))
  return ips.size === 1 ? ([...ips][0] as string) : alert.value?.ip_address || ''
})
const severityOf = (type: string) =>
  ({ 'Privileged Role': 'Critical', 'Possible Attack': 'Critical', 'Settings Weakened': 'Critical' } as Record<string, string>)[type] ||
  (type === alert.value?.alert_type ? alert.value.severity : 'High')

const facts = computed(() => {
  const a = alert.value
  const doc = a.reference_doctype && a.reference_name
  return [
    { label: 'Type', icon: 'lucide-tag', value: a.alert_type },
    { label: 'Severity', icon: 'lucide-gauge', value: a.severity },
    { label: 'Done by', icon: 'lucide-user', value: a.user || 'System' },
    { label: 'IP address', icon: 'lucide-globe', value: ip.value || 'Not recorded' },
    {
      label: 'Document',
      icon: 'lucide-file',
      value: doc ? `${a.reference_doctype} · ${a.reference_name}` : timeline.value.length > 1 ? 'Several' : 'None',
      href: doc ? `/desk/${deskSlug(a.reference_doctype)}/${encodeURIComponent(a.reference_name)}` : '',
    },
    { label: 'Site', icon: 'lucide-server', value: boot.site },
  ]
})

const onFrappeCloud = computed(() => !!dashboard.data?.on_frappe_cloud)

const ack = useAction('api.dashboard.acknowledge')
async function acknowledge() {
  await ack.submit({ names: [alert.value.name] })
  await Promise.all([res.reload(), dashboard.reload()])
  toast.success('Marked as checked')
}
</script>
