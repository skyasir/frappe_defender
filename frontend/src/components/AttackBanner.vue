<template>
  <!-- Calm: one quiet line. -->
  <div
    v-if="threat.level === 'Calm'"
    class="flex items-center gap-3 rounded-7 border border-outline-gray-2 px-4 py-3"
  >
    <span class="lucide-shield-check size-5 text-ink-green-5" aria-hidden="true" />
    <p class="flex-1 text-base text-ink-gray-7">
      <span class="font-medium text-ink-gray-9">All quiet.</span>
      No risky changes in the last 24 hours. Frappe Defender is watching logins, access, settings, scripts and integrations.
    </p>
    <span class="flex items-center gap-1.5 text-sm text-ink-gray-5 max-sm:hidden">
      <span class="size-1.5 rounded-full" style="background: var(--ink-green-5)" /> Live
    </span>
  </div>

  <!-- Under attack or suspicious: the headline, the facts and what to do. -->
  <section
    v-else
    class="flex flex-col gap-4 rounded-7 border p-5"
    :class="attack ? 'border-outline-red-2' : 'border-outline-amber-2'"
  >
    <div class="flex flex-col gap-4 lg:flex-row lg:items-start">
      <div class="flex flex-1 items-start gap-4">
        <span
          class="relative flex size-14 shrink-0 items-center justify-center rounded-7"
          :class="attack ? 'bg-surface-red-2 text-ink-red-5' : 'bg-surface-amber-2 text-ink-amber-5'"
        >
          <span class="size-6" :class="attack ? 'lucide-siren' : 'lucide-shield-alert'" aria-hidden="true" />
        </span>
        <div class="flex flex-col gap-1">
          <span class="flex items-center gap-1.5 text-sm text-ink-gray-7">
            <span class="size-1.5 animate-pulse rounded-full" :style="{ background: attack ? 'var(--ink-red-5)' : 'var(--ink-amber-5)' }" />
            Live
          </span>
          <h2 class="text-xl font-semibold text-ink-gray-9">
            {{ attack ? 'Possible attack in progress' : 'Suspicious activity' }}
          </h2>
          <p class="text-base text-ink-gray-6">
            {{
              attack
                ? `${changes || 'Several'} different risky changes close together${ip ? ', from one IP' : ''}. That is what a site takeover looks like. Act now.`
                : 'There are High or Critical alerts from the last 24 hours that nobody has checked yet.'
            }}
          </p>
        </div>
      </div>
      <dl class="flex gap-8 lg:pl-4">
        <div v-for="fact in facts" :key="fact.label" class="flex flex-col gap-1">
          <dt class="text-sm text-ink-gray-5">{{ fact.label }}</dt>
          <dd class="text-lg font-semibold text-ink-gray-9">{{ fact.value }}</dd>
        </div>
      </dl>
    </div>
    <div>
      <Button
        v-if="attack"
        label="See what happened"
        variant="solid"
        theme="red"
        :route="{ name: 'Alert', params: { name: attack.name } }"
      />
      <Button v-else label="See alerts" variant="solid" :route="{ name: 'Alerts' }" />
    </div>
  </section>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { Button } from 'frappe-ui'
import { clock, parseDetails, timeAgo } from '@/data/format'

const props = defineProps<{ threat: any }>()

const attack = computed(() => props.threat?.attack)
const happened = computed(() => parseDetails(attack.value?.details).happened)
const changes = computed(() => happened.value.length)
const ip = computed(() => {
  const ips = new Set(happened.value.map((h) => h.meta.match(/IP ([0-9a-fA-F.:]+)/)?.[1]).filter(Boolean))
  return ips.size === 1 ? [...ips][0] : attack.value?.ip_address || ''
})
const facts = computed(() => {
  const t = props.threat
  if (attack.value) {
    const list = [{ label: 'Started', value: happened.value[0]?.time || clock(attack.value.creation) }]
    if (ip.value) list.push({ label: 'From IP', value: ip.value })
    list.push({ label: 'Critical or High', value: String(t.serious_24h) })
    return list
  }
  return [
    { label: 'Alerts, 24 h', value: String(t.alerts_24h) },
    { label: 'High or Critical', value: String(t.serious_24h) },
    { label: 'Last alert', value: t.last_alert ? timeAgo(t.last_alert) : 'None' },
  ]
})
</script>
