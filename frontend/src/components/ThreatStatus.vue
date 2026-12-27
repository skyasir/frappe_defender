<template>
  <section class="flex flex-col gap-4 rounded-xl border p-5 sm:flex-row sm:items-center" :class="look.card">
    <div class="flex flex-1 items-center gap-4">
      <span class="relative flex size-12 shrink-0 items-center justify-center rounded-full" :class="look.iconBg">
        <span v-if="threat.level !== 'Calm'" class="absolute inset-0 animate-ping rounded-full opacity-30" :class="look.iconBg" />
        <span class="size-6" :class="[look.icon, look.iconColor]" />
      </span>
      <div class="flex flex-col gap-0.5">
        <div class="flex items-center gap-2">
          <h2 class="text-xl font-semibold text-ink-gray-9">{{ look.title }}</h2>
          <span class="flex items-center gap-1 text-xs text-ink-gray-5">
            <span class="size-1.5 rounded-full" style="background: var(--ink-green-5)" /> Live
          </span>
        </div>
        <p class="text-base text-ink-gray-6">{{ look.text }}</p>
      </div>
    </div>
    <div class="flex items-center gap-6">
      <div class="flex flex-col">
        <span class="text-xs text-ink-gray-5">Alerts, 24 h</span>
        <span class="text-lg font-semibold text-ink-gray-9">{{ threat.alerts_24h }}</span>
      </div>
      <div class="flex flex-col">
        <span class="text-xs text-ink-gray-5">High or Critical</span>
        <span class="text-lg font-semibold" :class="threat.serious_24h ? 'text-ink-red-5' : 'text-ink-gray-9'">{{ threat.serious_24h }}</span>
      </div>
      <div class="flex flex-col">
        <span class="text-xs text-ink-gray-5">Last alert</span>
        <span class="text-lg font-semibold text-ink-gray-9">{{ threat.last_alert ? timeAgo(threat.last_alert) : 'None' }}</span>
      </div>
      <Button v-if="threat.attack" label="See what happened" variant="solid" theme="red" icon-left="lucide-siren" @click="emit('open-attack')" />
    </div>
  </section>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { Button } from 'frappe-ui'
import { timeAgo } from '@/data/format'

const props = defineProps<{ threat: any }>()
const emit = defineEmits<{ 'open-attack': [] }>()

const looks: Record<string, any> = {
  Calm: {
    title: 'All quiet',
    text: 'No risky changes in the last 24 hours. Watchtower is watching logins, access, settings, scripts, integrations and data.',
    card: 'border-outline-gray-2',
    iconBg: 'bg-surface-green-2',
    icon: 'lucide-shield-check',
    iconColor: 'text-ink-green-5',
  },
  Suspicious: {
    title: 'Suspicious activity',
    text: 'There are High or Critical alerts from the last 24 hours that nobody has checked yet.',
    card: 'border-outline-amber-2 bg-surface-amber-1',
    iconBg: 'bg-surface-amber-2',
    icon: 'lucide-shield-alert',
    iconColor: 'text-ink-amber-5',
  },
  'Under Attack': {
    title: 'Possible attack in progress',
    text: 'Several different risky changes happened close together. That is what a site takeover looks like. Act now.',
    card: 'border-outline-red-2 bg-surface-red-1',
    iconBg: 'bg-surface-red-2',
    icon: 'lucide-siren',
    iconColor: 'text-ink-red-5',
  },
}
const look = computed(() => looks[props.threat?.level] || looks.Calm)
</script>
