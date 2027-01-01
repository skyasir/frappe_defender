<template>
  <PageHeader>
    <div class="flex min-w-0 items-center gap-1 text-lg">
      <router-link :to="{ name: 'Alerts' }" class="text-ink-gray-5 hover:text-ink-gray-7">Alerts</router-link>
      <span class="text-ink-gray-4">/</span>
      <span class="truncate font-semibold text-ink-gray-9">{{ alert?.alert_type || 'Alert' }}</span>
    </div>
    <div v-if="alert" class="flex items-center gap-2">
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

  <div v-else class="mx-auto flex w-full max-w-4xl flex-col gap-6 p-5">
    <!-- The three steps -->
    <nav class="flex items-center gap-1 overflow-x-auto" aria-label="Steps">
      <template v-for="(s, i) in steps" :key="s.value">
        <span v-if="i" class="lucide-chevron-right size-4 shrink-0 text-ink-gray-4" aria-hidden="true" />
        <button
          class="flex shrink-0 items-center gap-2 rounded-lg px-3 py-2 text-base"
          :class="step === s.value ? 'bg-surface-gray-3 font-medium text-ink-gray-9' : 'text-ink-gray-6 hover:bg-surface-gray-2'"
          :aria-current="step === s.value ? 'step' : undefined"
          @click="go(s.value)"
        >
          <span
            class="flex size-5 items-center justify-center rounded-full text-xs font-semibold"
            :class="s.done ? 'bg-surface-green-3 text-ink-green-6' : step === s.value ? 'bg-surface-gray-7 text-ink-white' : 'bg-surface-gray-3 text-ink-gray-6'"
          >
            <span v-if="s.done" class="lucide-check size-3" aria-hidden="true" />
            <template v-else>{{ i + 1 }}</template>
          </span>
          <span :class="step !== s.value && 'max-sm:hidden'">{{ s.label }}</span>
        </button>
      </template>
    </nav>

    <!-- What to do on this step, in one line -->
    <div class="flex items-start gap-3 rounded-lg bg-surface-gray-2 px-4 py-3">
      <span class="mt-0.5 size-4 shrink-0 text-ink-gray-6" :class="guide.icon" aria-hidden="true" />
      <p class="text-base text-ink-gray-8">{{ guide.text }}</p>
    </div>

    <!-- 1. What happened -->
    <template v-if="step === 'alert'">
      <div class="grid gap-4 sm:grid-cols-2">
        <StatTile
          :icon="alertIcon[alert.alert_type] || 'lucide-bell'"
          :tone="severityTile[alert.severity]"
          :value="changes.length"
          :label="changes.length === 1 ? 'Risky change' : 'Risky changes'"
        />
        <StatTile
          icon="lucide-clock"
          tone="bg-surface-gray-2 text-ink-gray-6"
          :value="timeAgo(alert.creation)"
          :label="alert.acknowledged ? 'Checked' : 'Not checked yet'"
        />
      </div>

      <article class="flex flex-col gap-4 rounded-lg border p-5" :class="alertBorder">
        <div class="flex items-start justify-between gap-4 max-sm:flex-col">
          <div class="flex min-w-0 flex-1 flex-col gap-2">
            <div class="flex flex-wrap items-center gap-2">
              <Badge :theme="severityTheme[alert.severity]" :label="alert.severity" />
              <Badge :theme="alert.acknowledged ? 'gray' : 'red'" :label="alert.acknowledged ? 'Checked' : 'Open'" />
            </div>
            <h1 class="text-xl font-semibold text-ink-gray-9">{{ alert.subject }}</h1>
            <p v-if="parsed.summary" class="text-base text-ink-gray-7">{{ parsed.summary }}</p>
          </div>
          <Button class="shrink-0" label="Investigate" icon-right="lucide-arrow-right" variant="solid" :theme="alert.severity === 'Critical' ? 'red' : 'gray'" @click="go('investigate')" />
        </div>

        <div v-if="ip" class="flex items-center gap-2 text-base">
          <span class="text-ink-gray-6">Coming from</span>
          <span class="font-mono font-medium text-ink-red-6">{{ ip }}</span>
          <Button icon="lucide-copy" variant="ghost" tooltip="Copy IP" aria-label="Copy IP" @click="copy(ip)" />
        </div>

        <div class="flex flex-wrap gap-2">
          <span v-for="t in tags" :key="t.label" class="flex items-center gap-1.5 rounded-md border border-outline-gray-2 px-2 py-1 text-sm text-ink-gray-7">
            <span class="size-3.5 text-ink-gray-5" :class="t.icon" aria-hidden="true" />
            <a v-if="t.href" :href="t.href" class="hover:underline">{{ t.label }}</a>
            <template v-else>{{ t.label }}</template>
          </span>
        </div>
      </article>
    </template>

    <!-- 2. Investigate -->
    <template v-else-if="step === 'investigate'">
      <div class="grid gap-4 sm:grid-cols-3">
        <StatTile icon="lucide-list" tone="bg-surface-red-2 text-ink-red-6" :value="changes.length" label="Changes made" />
        <StatTile icon="lucide-timer" tone="bg-surface-gray-2 text-ink-gray-6" :value="span" label="From first to last" />
        <StatTile icon="lucide-globe" tone="bg-surface-gray-2 text-ink-gray-6" :value="ips.length || '?'" :label="ips.length === 1 ? 'IP address' : 'IP addresses'" />
      </div>

      <section class="flex flex-col gap-3 rounded-lg border border-outline-gray-2 p-5">
        <h2 class="flex items-center gap-2 text-base font-semibold text-ink-gray-9">
          <span class="lucide-list size-4 text-ink-gray-5" aria-hidden="true" />
          Every change, newest first
        </h2>
        <ol class="flex flex-col gap-2">
          <li
            v-for="(c, i) in newestFirst"
            :key="i"
            class="flex items-center gap-3 rounded-lg border px-4 py-3"
            :class="i === 0 ? 'border-outline-gray-4 bg-surface-gray-1' : 'border-outline-gray-2'"
          >
            <span class="flex size-8 shrink-0 items-center justify-center rounded-lg" :class="severityTile[severityOf(c.type)]">
              <span class="size-4" :class="alertIcon[c.type] || 'lucide-dot'" aria-hidden="true" />
            </span>
            <div class="flex min-w-0 flex-1 flex-col gap-0.5">
              <span class="text-base text-ink-gray-9">{{ c.text }}</span>
              <span class="text-sm text-ink-gray-5">{{ [c.type, c.meta].filter(Boolean).join(' · ') }}</span>
            </div>
            <Badge v-if="i === 0 && newestFirst.length > 1" theme="blue" label="Most recent" class="max-sm:hidden" />
            <span v-if="c.time" class="shrink-0 font-mono text-sm text-ink-gray-5">{{ c.time }}</span>
          </li>
        </ol>
      </section>

      <div class="flex justify-end">
        <Button label="Respond" icon-right="lucide-arrow-right" variant="solid" @click="go('respond')" />
      </div>
    </template>

    <!-- 3. Respond -->
    <template v-else>
      <div class="flex items-center gap-4 rounded-lg border border-outline-gray-2 px-5 py-4">
        <div class="h-2 flex-1 overflow-hidden rounded-full bg-surface-gray-3">
          <div class="h-full rounded-full bg-surface-green-5 transition-all" :style="{ width: `${(doneCount / actions.length) * 100}%` }" />
        </div>
        <span class="shrink-0 text-base text-ink-gray-7">{{ doneCount }} / {{ actions.length }} done</span>
      </div>

      <ol class="flex flex-col gap-3">
        <li
          v-for="(a, i) in actions"
          :key="i"
          class="flex flex-wrap items-center gap-4 rounded-lg border px-5 py-4"
          :class="isDone(i) ? 'border-outline-green-2 bg-surface-green-1' : 'border-outline-gray-2'"
        >
          <span
            class="flex size-10 shrink-0 items-center justify-center rounded-lg"
            :class="isDone(i) ? 'bg-surface-green-3 text-ink-green-6' : 'bg-surface-gray-2 text-ink-gray-6'"
          >
            <span class="size-5" :class="isDone(i) ? 'lucide-check' : a.icon" aria-hidden="true" />
          </span>
          <div class="flex min-w-0 flex-1 flex-col gap-0.5">
            <span class="text-base font-medium text-ink-gray-9" :class="isDone(i) && 'line-through decoration-ink-gray-4'">{{ a.title }}</span>
            <span v-if="a.text" class="text-sm text-ink-gray-6">{{ a.text }}</span>
          </div>
          <div class="flex shrink-0 items-center gap-2">
            <Button v-if="a.report && onFrappeCloud" :label="alert.reported_on ? 'Reported' : 'Report to Frappe'" icon-left="lucide-life-buoy" @click="openReport(alert.name)" />
            <Button v-else-if="a.href" :label="a.hrefLabel" icon-right="lucide-arrow-up-right" @click="open(a.href)" />
            <Button
              :label="a.autoDone ? 'Done' : isDone(i) ? 'Done' : 'Mark done'"
              :icon-left="isDone(i) ? 'lucide-check' : undefined"
              :variant="isDone(i) ? 'subtle' : i === nextStep ? 'solid' : 'subtle'"
              :theme="isDone(i) ? 'green' : 'gray'"
              :disabled="a.autoDone"
              :tooltip="a.autoDone ? 'Watchtower sees this is done' : undefined"
              @click="toggle(i)"
            />
          </div>
        </li>
      </ol>

      <div v-if="doneCount === actions.length" class="flex flex-wrap items-center gap-4 rounded-lg bg-surface-green-1 px-5 py-4">
        <span class="lucide-shield-check size-5 text-ink-green-6" aria-hidden="true" />
        <p class="flex-1 text-base text-ink-gray-8">
          {{ alert.acknowledged ? 'All done, and this alert is checked.' : 'All done. Mark the alert as checked so the dashboard calms down.' }}
        </p>
        <Button v-if="!alert.acknowledged" label="Mark as checked" variant="solid" :loading="ack.loading" @click="acknowledge" />
      </div>
    </template>
  </div>
</template>

<script setup lang="ts">
import { computed, defineComponent, h, inject, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { Badge, Button, LoadingIndicator, PageHeader, toast, useList } from 'frappe-ui'
import { boot, useAction } from '@/data/api'
import { alertIcon, clock, deskSlug, parseDetails, severityTheme, severityTile, timeAgo } from '@/data/format'

// A number with its label and an icon tile: the quick facts at the top of each step.
const StatTile = defineComponent({
  props: { icon: String, tone: String, value: [String, Number], label: String },
  setup: (p) => () =>
    h('div', { class: 'flex items-center gap-4 rounded-lg border border-outline-gray-2 p-4' }, [
      h('span', { class: `flex size-11 shrink-0 items-center justify-center rounded-lg ${p.tone}` }, [
        h('span', { class: `size-5 ${p.icon}`, 'aria-hidden': 'true' }),
      ]),
      h('div', { class: 'flex min-w-0 flex-col gap-0.5' }, [
        h('span', { class: 'truncate text-xl font-semibold text-ink-gray-9' }, String(p.value)),
        h('span', { class: 'truncate text-sm text-ink-gray-6' }, p.label),
      ]),
    ]),
})

const route = useRoute()
const router = useRouter()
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

// ----- Steps -----
type Step = 'alert' | 'investigate' | 'respond'
const step = computed<Step>(() => (['investigate', 'respond'].includes(route.query.step as string) ? (route.query.step as Step) : 'alert'))
const visited = ref(new Set<Step>(['alert']))
watch(step, (s) => visited.value.add(s), { immediate: true })
const go = (s: Step) => router.replace({ query: { ...route.query, step: s === 'alert' ? undefined : s } })

const steps = computed(() => [
  { value: 'alert' as Step, label: 'What happened', done: step.value !== 'alert' },
  { value: 'investigate' as Step, label: 'Investigate', done: visited.value.has('respond') || (visited.value.has('investigate') && step.value === 'respond') },
  { value: 'respond' as Step, label: 'Respond', done: actions.value.length > 0 && doneCount.value === actions.value.length },
])

const guide = computed(() => {
  const many = changes.value.length > 1
  return {
    alert: {
      icon: 'lucide-siren',
      text: many
        ? `Someone made ${changes.value.length} risky changes in a short time. Start here, then look at what they touched.`
        : 'Watchtower caught a risky change. Check whether it was you or someone you trust.',
    },
    investigate: {
      icon: 'lucide-search',
      text: many ? 'Here is every change they made, newest first. Note the accounts, keys and scripts they touched.' : 'Here is the change. Open it in Desk if you are not sure what it is.',
    },
    respond: { icon: 'lucide-shield', text: 'Now stop them. Work through these in order and tick each one off.' },
  }[step.value]
})

// ----- What happened -----
const changes = computed(() => {
  const a = alert.value
  if (!a) return []
  if (parsed.value.happened.length) return parsed.value.happened
  const meta = [a.user, a.ip_address && `IP ${a.ip_address}`].filter(Boolean).join(', ')
  return [{ time: clock(a.creation), type: a.alert_type, text: a.subject, meta }]
})
const newestFirst = computed(() => [...changes.value].reverse())
const ips = computed(() => [...new Set(changes.value.map((c) => c.meta.match(/IP ([0-9a-fA-F.:]+)/)?.[1]).filter(Boolean) as string[])])
const ip = computed(() => (ips.value.length === 1 ? ips.value[0] : alert.value?.ip_address || ''))
const span = computed(() => {
  const mins = changes.value.map((c) => c.time).filter(Boolean).map((t) => +t.split(':')[0] * 60 + +t.split(':')[1])
  if (mins.length < 2) return 'One change'
  const d = Math.max(...mins) - Math.min(...mins)
  return d < 1 ? 'Under a minute' : `${d} min`
})
const severityOf = (type: string) =>
  ({ 'Privileged Role': 'Critical', 'Possible Attack': 'Critical', 'Settings Weakened': 'Critical' } as Record<string, string>)[type] ||
  (type === alert.value?.alert_type ? alert.value.severity : 'High')
const alertBorder = computed(() =>
  ({ Critical: 'border-outline-red-2 border-l-4 border-l-outline-red-4', High: 'border-outline-amber-2 border-l-4 border-l-outline-amber-4' } as Record<string, string>)[
    alert.value?.severity
  ] || 'border-outline-gray-2',
)

const docHref = computed(() => {
  const a = alert.value
  return a?.reference_doctype && a.reference_name ? `/desk/${deskSlug(a.reference_doctype)}/${encodeURIComponent(a.reference_name)}` : ''
})
const tags = computed(() => {
  const a = alert.value
  return [
    { icon: 'lucide-tag', label: a.alert_type },
    a.user && { icon: 'lucide-user', label: a.user },
    docHref.value && { icon: 'lucide-file', label: `${a.reference_doctype} · ${a.reference_name}`, href: docHref.value },
    { icon: 'lucide-server', label: boot.site },
  ].filter(Boolean) as { icon: string; label: string; href?: string }[]
})

// ----- Respond -----
type Action = { title: string; text?: string; icon: string; href?: string; hrefLabel?: string; report?: boolean; autoDone?: boolean }

// Where each kind of step is done in Desk.
const PLACES: [RegExp, Omit<Action, 'title'>][] = [
  [/report to frappe/i, { icon: 'lucide-life-buoy', report: true }],
  [/api key/i, { icon: 'lucide-key-round', href: '/desk/user', hrefLabel: 'Users with keys' }],
  [/user|role/i, { icon: 'lucide-user-x', href: '/desk/user?enabled=1', hrefLabel: 'Open users' }],
  [/script|webhook|oauth/i, { icon: 'lucide-webhook', href: '/desk/webhook', hrefLabel: 'Open webhooks' }],
  [/password|2fa/i, { icon: 'lucide-lock', href: '/watchtower/checks?category=Login', hrefLabel: 'Login checks' }],
  [/rotate|encryption/i, { icon: 'lucide-refresh-cw', href: '/watchtower/secrets', hrefLabel: 'Open Secrets' }],
]

// Single alerts carry no steps of their own: undo the one change.
const UNDO: Record<string, string> = {
  'New User': 'If you do not know this user, disable them',
  'Privileged Role': 'If you did not grant this role, remove it',
  'API Key': 'If you did not create this API key, delete it',
  'Server Script': 'If you did not add this script, disable it',
  'Client Script': 'If you did not add this script, disable it',
  'Integration Change': 'If you did not add this, disable it',
  'Settings Weakened': 'Turn the setting back on',
  'Permission Change': 'If you did not make this change, undo it',
  'Failed Logins': 'Block the IP at your firewall or in Frappe Cloud',
  'Password Spraying': 'Block the IP at your firewall or in Frappe Cloud',
}

// Live progress the scan can see (admins who changed their password, keys rotated, API keys left).
// A step whose every live part is done ticks itself.
const recovery = computed<any[]>(() => dashboard.data?.recovery?.steps || [])
const LIVE: [RegExp, RegExp][] = [
  [/api key/i, /api key/i],
  [/password/i, /password/i],
  [/rotate/i, /rotate/i],
]
function withLive(a: Action): Action {
  const match = LIVE.find(([re]) => re.test(a.title))
  const live = match ? recovery.value.filter((r) => match[1].test(r.label)) : []
  if (!live.length) return a
  return {
    ...a,
    text: [a.text, ...live.map((r) => r.detail)].filter(Boolean).map((t) => (/[.!?]$/.test(t) ? t : `${t}.`)).join(' '),
    autoDone: live.every((r) => r.status === 'done'),
  }
}

const actions = computed<Action[]>(() => {
  const a = alert.value
  if (!a) return []
  if (parsed.value.steps.length) {
    return parsed.value.steps.map((s) => {
      const [title, ...rest] = s.split(/(?<=\.)\s+|\s+\((?=.*\)\.?$)/)
      const place = PLACES.find(([re]) => re.test(s))?.[1] || { icon: 'lucide-circle-dot' }
      const text = rest.join(' ').replace(/\)\.?$/, '').trim()
      return withLive({ title: title.replace(/\.$/, ''), text: text ? text[0].toUpperCase() + text.slice(1) : undefined, ...place })
    })
  }
  return [
    { title: 'Check whether this was you or someone you trust', text: a.user ? `Done by ${a.user}` : undefined, icon: 'lucide-search', href: docHref.value || undefined, hrefLabel: 'Open in Desk' },
    { title: UNDO[a.alert_type] || 'If nobody you trust made this change, undo it', icon: 'lucide-undo-2', href: docHref.value || undefined, hrefLabel: 'Open in Desk' },
    ...(['Critical', 'High'].includes(a.severity)
      ? [withLive({ title: 'If it was not you, change the admin passwords and turn on 2FA', icon: 'lucide-lock', href: '/watchtower/checks?category=Login', hrefLabel: 'Login checks' })]
      : []),
  ]
})

// Ticks are kept per alert in this browser.
const key = computed(() => `watchtower_done_${alert.value?.name}`)
const done = ref<boolean[]>([])
watch(key, (k) => (done.value = JSON.parse(localStorage.getItem(k) || '[]')), { immediate: true })
const isDone = (i: number) => !!(done.value[i] || actions.value[i]?.autoDone)
const nextStep = computed(() => actions.value.findIndex((_, i) => !isDone(i)))
const doneCount = computed(() => actions.value.filter((_, i) => isDone(i)).length)
function toggle(i: number) {
  const next = [...done.value]
  next[i] = !next[i]
  done.value = next
  localStorage.setItem(key.value, JSON.stringify(next))
}

function open(href: string) {
  if (href.startsWith('/watchtower/')) router.push(href.slice('/watchtower'.length))
  else window.open(href, '_blank')
}
async function copy(text: string) {
  await navigator.clipboard.writeText(text)
  toast.success('IP copied')
}

const onFrappeCloud = computed(() => !!dashboard.data?.on_frappe_cloud)

const ack = useAction('api.dashboard.acknowledge')
async function acknowledge() {
  await ack.submit({ names: [alert.value.name] })
  await Promise.all([res.reload(), dashboard.reload()])
  toast.success('Marked as checked')
}
</script>
