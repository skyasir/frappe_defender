<template>
  <PageHeader>
    <div class="flex min-w-0 items-center gap-1 text-lg">
      <router-link :to="{ name: 'Alerts' }" class="text-ink-gray-5 hover:text-ink-gray-7">Alerts</router-link>
      <span class="text-ink-gray-4">/</span>
      <span class="truncate font-semibold text-ink-gray-9">{{ alert?.alert_type || 'Alert' }}</span>
    </div>
    <div v-if="alert" class="flex items-center gap-2">
      <Select
        class="w-36 max-sm:hidden"
        aria-label="Incident status"
        :model-value="status"
        :options="['Open', 'Investigating', 'Resolved']"
        @update:model-value="(v) => changeStatus(v as string)"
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

  <div v-else class="mx-auto flex w-full max-w-4xl flex-col gap-6 p-5">
    <!-- The three steps -->
    <nav class="flex items-center gap-1 overflow-x-auto" aria-label="Steps">
      <template v-for="(s, i) in steps" :key="s.value">
        <span v-if="i" class="lucide-chevron-right size-4 shrink-0 text-ink-gray-4" aria-hidden="true" />
        <button
          class="flex shrink-0 items-center gap-2 rounded-5 px-3 py-2 text-base"
          :class="step === s.value ? 'bg-surface-gray-3 font-medium text-ink-gray-9' : 'text-ink-gray-6 hover:bg-surface-gray-2'"
          :aria-current="step === s.value ? 'step' : undefined"
          @click="go(s.value)"
        >
          <span
            class="flex size-5 items-center justify-center rounded-full text-xs font-semibold"
            :class="s.done ? 'bg-surface-green-3 text-ink-green-6' : step === s.value ? 'bg-surface-gray-7 text-ink-gray-1' : 'bg-surface-gray-3 text-ink-gray-6'"
          >
            <span v-if="s.done" class="lucide-check size-3" aria-hidden="true" />
            <template v-else>{{ i + 1 }}</template>
          </span>
          <span :class="step !== s.value && 'max-sm:hidden'">{{ s.label }}</span>
        </button>
      </template>
    </nav>

    <!-- What to do on this step, in one line -->
    <div class="flex items-start gap-3 rounded-5 bg-surface-gray-2 px-4 py-3">
      <span class="mt-0.5 size-4 shrink-0 text-ink-gray-6" :class="guide.icon" aria-hidden="true" />
      <p class="text-base text-ink-gray-8">{{ guide.text }}</p>
    </div>

    <!-- 1. What happened -->
    <template v-if="step === 'alert'">
      <article class="flex flex-col gap-4 rounded-7 border p-5" :class="alertBorder">
        <div class="flex items-start justify-between gap-4 max-sm:flex-col">
          <div class="flex min-w-0 flex-1 flex-col gap-2">
            <div class="flex flex-wrap items-center gap-2">
              <Badge :theme="severityTheme[alert.severity]" :label="alert.severity" />
              <Badge :theme="statusTheme[status]" :label="status" />
            </div>
            <h1 class="text-xl font-semibold text-ink-gray-9">{{ alert.subject }}</h1>
            <p class="text-sm text-ink-gray-5">{{ timeAgo(alert.creation) }} · {{ alert.acknowledged ? 'checked' : 'not checked yet' }}</p>
            <p v-if="parsed.summary" class="whitespace-pre-line text-base text-ink-gray-7">{{ parsed.summary }}</p>
          </div>
          <Button class="shrink-0" label="Investigate" icon-right="lucide-arrow-right" variant="solid" :theme="alert.severity === 'Critical' ? 'red' : 'gray'" @click="go('investigate')" />
        </div>

        <div v-if="ip" class="flex items-center gap-2 text-base">
          <span class="text-ink-gray-6">Coming from</span>
          <span class="font-mono font-medium text-ink-red-6">{{ ip }}</span>
          <Button icon="lucide-copy" variant="ghost" tooltip="Copy IP" aria-label="Copy IP" @click="copy(ip)" />
        </div>

        <div class="flex flex-wrap gap-2">
          <span v-for="t in tags" :key="t.label" class="flex items-center gap-1.5 rounded-5 border border-outline-gray-2 px-2 py-1 text-sm text-ink-gray-7">
            <span class="size-3.5 text-ink-gray-5" :class="t.icon" aria-hidden="true" />
            <a v-if="t.href" :href="t.href" class="hover:underline">{{ t.label }}</a>
            <template v-else>{{ t.label }}</template>
          </span>
        </div>
      </article>
    </template>

    <!-- 2. Investigate -->
    <template v-else-if="step === 'investigate'">
      <section class="flex flex-col gap-3">
        <div class="flex flex-col gap-0.5">
          <h2 class="text-lg font-semibold text-ink-gray-9">Every change, newest first</h2>
          <p class="text-sm text-ink-gray-5">{{ investigateSub }}</p>
        </div>
        <ol class="flex flex-col">
          <li v-for="(c, i) in newestFirst" :key="i" class="flex items-center gap-3 border-b border-outline-gray-1 py-3 last:border-b-0">
            <span class="flex size-8 shrink-0 items-center justify-center rounded-6" :class="severityTile[severityOf(c.type)]">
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
      <div class="flex items-center gap-4">
        <div class="h-2 flex-1 overflow-hidden rounded-full bg-surface-gray-3">
          <div class="h-full rounded-full bg-surface-green-5 transition-all" :style="{ width: `${total ? (doneCount / total) * 100 : 0}%` }" />
        </div>
        <span class="shrink-0 text-base text-ink-gray-7">{{ doneCount }} of {{ total }} done</span>
      </div>

      <!-- Their changes, each with a one-click undo -->
      <Panel v-if="undoable.length" title="Undo their changes" :sub="`${undone} of ${undoable.length} undone`" flush>
        <template #actions>
          <Button v-if="undone < undoable.length" label="Undo all" theme="red" variant="subtle" icon-left="lucide-shield-x" @click="undoAll" />
        </template>
        <ul class="flex flex-col">
          <li v-for="c in undoable" :key="c.name" class="flex items-center gap-3 rounded-5 px-2 py-2.5">
            <span
              class="flex size-8 shrink-0 items-center justify-center rounded-6"
              :class="c.undo.done ? 'bg-surface-green-2 text-ink-green-5' : severityTile[c.severity]"
            >
              <span class="size-4" :class="c.undo.done ? 'lucide-circle-check' : alertIcon[c.alert_type] || 'lucide-dot'" aria-hidden="true" />
            </span>
            <div class="flex min-w-0 flex-1 flex-col gap-0.5">
              <span class="text-base" :class="c.undo.done ? 'text-ink-gray-6' : 'text-ink-gray-9'">{{ c.subject }}</span>
              <span class="text-sm text-ink-gray-5">{{ c.alert_type }}</span>
            </div>
            <Badge v-if="c.undo.done" theme="green" label="Undone" />
            <Button v-else :label="c.undo.action" :loading="busy === c.name" @click="undoOne(c)" />
          </li>
        </ul>
      </Panel>

      <!-- The rest, in order, ticked off by hand or by the scan -->
      <Panel :title="undoable.length ? 'Then lock the site down' : 'What to do'" sub="In this order, tick each one off" flush>
        <ul class="flex flex-col">
          <li v-for="(a, i) in actions" :key="a.title" class="flex items-center gap-3 rounded-5 px-2 py-2.5">
            <Checkbox :model-value="isDone(i)" :disabled="a.autoDone" :aria-label="a.title" @update:model-value="(v) => tick(i, !!v)" />
            <div class="flex min-w-0 flex-1 flex-col gap-0.5">
              <span class="text-base" :class="isDone(i) ? 'text-ink-gray-5 line-through decoration-ink-gray-4' : 'text-ink-gray-9'">{{ a.title }}</span>
              <span v-if="a.text" class="text-sm text-ink-gray-5">{{ a.text }}</span>
            </div>
            <Tooltip v-if="a.autoDone" text="Watchtower sees this is done">
              <Badge theme="green" label="Done" />
            </Tooltip>
            <Button v-if="a.report && onFrappeCloud" :label="alert.reported_on ? 'Reported' : 'Report to Frappe'" icon-left="lucide-life-buoy" variant="subtle" @click="openReport(alert.name)" />
            <Button v-else-if="a.href" :label="a.hrefLabel" icon-right="lucide-arrow-up-right" variant="subtle" @click="open(a.href)" />
          </li>
        </ul>
      </Panel>

      <div v-if="total && doneCount === total" class="flex flex-wrap items-center gap-4 rounded-7 bg-surface-green-1 px-5 py-4">
        <span class="lucide-shield-check size-5 text-ink-green-6" aria-hidden="true" />
        <p class="flex-1 text-base text-ink-gray-8">
          {{ status === 'Resolved' ? 'All done, and this incident is resolved.' : 'All done. Mark the incident resolved so the dashboard calms down.' }}
        </p>
        <Button v-if="status !== 'Resolved'" label="Mark resolved" variant="solid" @click="changeStatus('Resolved')" />
      </div>

      <!-- Who did what, kept with the alert -->
      <Panel title="Incident log" sub="Who did what, kept with the alert">
        <ol class="flex flex-col">
          <li v-for="(e, i) in log" :key="i" class="relative flex gap-3 pb-4 last:pb-0">
            <span v-if="i < log.length - 1" class="absolute left-3 top-7 h-[calc(100%-1.75rem)] w-px bg-outline-gray-2" aria-hidden="true" />
            <span class="flex size-6 shrink-0 items-center justify-center rounded-full bg-surface-gray-2 text-ink-gray-6">
              <span class="size-3.5" :class="e.icon" aria-hidden="true" />
            </span>
            <div class="flex min-w-0 flex-1 items-baseline justify-between gap-3 pt-0.5">
              <span class="text-base text-ink-gray-8">
                {{ e.text }}<span v-if="e.by" class="text-ink-gray-5"> by {{ e.by }}</span>
              </span>
              <span class="shrink-0 text-sm text-ink-gray-5" :title="e.at">{{ timeAgo(e.at) }}</span>
            </div>
          </li>
        </ol>
      </Panel>
    </template>
  </div>
</template>

<script setup lang="ts">
import { computed, inject, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { Badge, Button, Checkbox, LoadingIndicator, PageHeader, Select, Tooltip, dialog, toast, useList } from 'frappe-ui'
import Panel from '@/components/Panel.vue'
import { boot, useAction, useIncident } from '@/data/api'
import { alertIcon, clock, deskSlug, parseDetails, severityTheme, severityTile, timeAgo } from '@/data/format'

const statusTheme: Record<string, 'red' | 'amber' | 'green'> = { Open: 'red', Investigating: 'amber', Resolved: 'green' }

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

// The incident: the changes and how to undo them, the status, the ticks and the log.
const incident = useIncident(() => route.params.name as string)
watch(
  () => route.params.name,
  (name) => name && incident.reload(),
)
const status = computed<string>(() => incident.data?.status || 'Open')
const log = computed<any[]>(() => incident.data?.log || [])

// ----- Steps -----
type Step = 'alert' | 'investigate' | 'respond'
const step = computed<Step>(() => (['investigate', 'respond'].includes(route.query.step as string) ? (route.query.step as Step) : 'alert'))
const order: Step[] = ['alert', 'investigate', 'respond']
const go = (s: Step) => router.replace({ query: { ...route.query, step: s === 'alert' ? undefined : s } })

const steps = computed(() =>
  [
    { value: 'alert' as Step, label: 'What happened' },
    { value: 'investigate' as Step, label: 'Investigate' },
    { value: 'respond' as Step, label: 'Respond' },
  ].map((s, i) => ({ ...s, done: s.value === 'respond' ? total.value > 0 && doneCount.value === total.value : order.indexOf(step.value) > i })),
)

const guide = computed(() => {
  const many = changes.value.length > 1
  return {
    alert: {
      icon: 'lucide-siren',
      text:
        alert.value?.alert_type === 'App Code'
          ? 'New code on this site has patterns that often turn into security holes. Look at each one before someone else finds it.'
          : alert.value?.alert_type === 'Injection Attempt'
            ? 'Someone sent attack input to one of your custom app methods. Watchtower logged it but did not stop it. If the method has an open finding, block it now.'
            : alert.value?.alert_type === 'Blocked Call'
              ? 'Someone called a method you blocked, and Watchtower refused it. They know about the hole: deploy the fix soon.'
              : many
            ? `Someone made ${changes.value.length} risky changes in a short time. Start here, then look at what they touched.`
            : 'Watchtower caught a risky change. Check whether it was you or someone you trust.',
    },
    investigate: {
      icon: 'lucide-search',
      text: many ? 'Here is every change they made, newest first. Note the accounts, keys and scripts they touched.' : 'Here is the change. Open it in Desk if you are not sure what it is.',
    },
    respond: {
      icon: 'lucide-shield',
      text: undoable.value.length ? 'Now stop them. Undo their changes, then work through the rest in order.' : 'Now work through these in order and tick each one off.',
    },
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
  if (mins.length < 2) return ''
  const d = Math.max(...mins) - Math.min(...mins)
  return d < 1 ? 'under a minute' : d === 1 ? '1 minute' : `${d} minutes`
})
const investigateSub = computed(() => {
  const n = changes.value.length
  if (n === 1) return ip.value ? `One change, from ${ip.value}` : 'One change'
  const from = ips.value.length === 1 ? `, all from ${ips.value[0]}` : ips.value.length > 1 ? `, from ${ips.value.length} IP addresses` : ''
  return `${n} changes${span.value ? ` in ${span.value}` : ''}${from}`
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

// ----- Respond: undo their changes -----
const undoable = computed<any[]>(() => (incident.data?.changes || []).filter((c: any) => c.undo))
const undone = computed(() => undoable.value.filter((c) => c.undo.done).length)
const busy = ref('')
const undoCall = useAction<string | null>('api.incident.undo')
const undoAllCall = useAction<string[]>('api.incident.undo_all')

function undoOne(c: any) {
  dialog.confirm({
    title: `${c.undo.action}?`,
    message: `${c.subject}. This takes effect at once and goes in the incident log. You can put it back from Desk.`,
    confirmLabel: c.undo.action,
    theme: 'red',
    onConfirm: async () => {
      busy.value = c.name
      try {
        const result = await undoCall.submit({ name: alert.value.name, change: c.name })
        toast.success(result || 'Already undone')
        await incident.reload()
      } finally {
        busy.value = ''
      }
    },
  })
}
function undoAll() {
  const left = undoable.value.filter((c) => !c.undo.done)
  dialog.confirm({
    title: `Undo all ${left.length} changes?`,
    message: left.map((c) => `${c.undo.action}: ${c.subject}`).join('. ') + '. Each goes in the incident log.',
    confirmLabel: 'Undo all',
    theme: 'red',
    onConfirm: async () => {
      const done = await undoAllCall.submit({ name: alert.value.name })
      toast.success(`${done.length} ${done.length === 1 ? 'change' : 'changes'} undone`)
      await incident.reload()
    },
  })
}

// ----- Respond: lock the site down -----
type Action = { title: string; text?: string; icon: string; href?: string; hrefLabel?: string; report?: boolean; autoDone?: boolean }

// Where each kind of step is done.
const PLACES: [RegExp, Omit<Action, 'title'>][] = [
  [/report to frappe/i, { icon: 'lucide-life-buoy', report: true }],
  [/api key/i, { icon: 'lucide-key-round', href: '/watchtower/access', hrefLabel: 'Users with keys' }],
  [/user|role/i, { icon: 'lucide-user-x', href: '/watchtower/access', hrefLabel: 'Open Access' }],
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

// Steps the undo buttons already cover are left out.
const covered = computed(() => {
  const kinds = new Set(undoable.value.map((c) => c.alert_type))
  return { users: kinds.has('New User') || kinds.has('Privileged Role'), keys: kinds.has('API Key') }
})

const actions = computed<Action[]>(() => {
  const a = alert.value
  if (!a) return []
  if (parsed.value.steps.length) {
    return parsed.value.steps
      .filter((s) => !(covered.value.keys && /api key/i.test(s)) && !(covered.value.users && /user you do not recognise/i.test(s)))
      .map((s) => {
        const [title, ...rest] = s.split(/(?<=\.)\s+|\s+\((?=.*\)\.?$)/)
        const place = PLACES.find(([re]) => re.test(s))?.[1] || { icon: 'lucide-circle-dot' }
        const text = rest.join(' ').replace(/\)\.?$/, '').trim()
        return withLive({ title: title.replace(/\.$/, ''), text: text ? text[0].toUpperCase() + text.slice(1) : undefined, ...place })
      })
  }
  if (a.alert_type === 'Injection Attempt' || a.alert_type === 'Blocked Call') {
    const finding = a.reference_doctype === 'App Code Finding' ? `/watchtower/code/${encodeURIComponent(a.reference_name)}` : '/watchtower/code'
    const blocked = a.alert_type === 'Blocked Call'
    return [
      blocked
        ? { title: 'Deploy the fix, then unblock the method', text: 'The finding shows the line and the change to make.', icon: 'lucide-wrench', href: finding, hrefLabel: 'Open the finding' }
        : { title: 'Block the method until it is fixed', text: 'Calls get 403 and raise an alert. Anything on the site that uses the method stops too.', icon: 'lucide-shield-ban', href: finding, hrefLabel: 'Open the finding' },
      { title: 'Block the IP at your firewall or CDN', text: a.ip_address ? `IP ${a.ip_address}` : 'Frappe cannot block an IP for the whole site.', icon: 'lucide-ban' },
      { title: 'Check whether the attack got through', text: 'Look for new users, API keys and changed records since the first attempt.', icon: 'lucide-search', href: '/watchtower/alerts', hrefLabel: 'Recent alerts' },
      ...(!blocked ? [{ title: 'Fix the code and deploy', text: 'The next scan marks the finding Fixed.', icon: 'lucide-rocket' }] : []),
    ]
  }
  if (a.alert_type === 'App Code') {
    return [
      { title: 'Read each finding on App code', text: 'Each one shows the line, why it is risky and how to write it safely.', icon: 'lucide-file-code', href: '/watchtower/code', hrefLabel: 'Open App code' },
      { title: 'Fix the code, or ignore a finding you have checked', text: 'Send the list to whoever maintains the app. Fix Critical and High first.', icon: 'lucide-wrench' },
      { title: 'Deploy the fix', text: 'The next scan marks fixed findings as Fixed, and alerts again only on new ones.', icon: 'lucide-rocket' },
    ]
  }
  const canUndo = undoable.value.length > 0
  return [
    { title: 'Check whether this was you or someone you trust', text: a.user ? `Done by ${a.user}` : undefined, icon: 'lucide-search', href: docHref.value || undefined, hrefLabel: 'Open in Desk' },
    ...(canUndo ? [] : [{ title: UNDO[a.alert_type] || 'If nobody you trust made this change, undo it', icon: 'lucide-undo-2', href: docHref.value || undefined, hrefLabel: 'Open in Desk' }]),
    ...(['Critical', 'High'].includes(a.severity)
      ? [withLive({ title: 'If it was not you, change the admin passwords and turn on 2FA', icon: 'lucide-lock', href: '/watchtower/checks?category=Login', hrefLabel: 'Login checks' })]
      : []),
  ]
})

// Ticks are kept on the alert, so everyone on the team sees the same list.
const ticked = ref<string[]>([])
watch(
  () => incident.data?.steps_done,
  (v) => (ticked.value = v || []),
  { immediate: true },
)
const isDone = (i: number) => !!(actions.value[i]?.autoDone || ticked.value.includes(actions.value[i]?.title))
const total = computed(() => undoable.value.length + actions.value.length)
const doneCount = computed(() => undone.value + actions.value.filter((_, i) => isDone(i)).length)
const tickCall = useAction<string[]>('api.incident.tick')
async function tick(i: number, value: boolean) {
  const title = actions.value[i].title
  ticked.value = value ? [...ticked.value, title] : ticked.value.filter((t) => t !== title)
  ticked.value = await tickCall.submit({ name: alert.value.name, step: title, done: value ? 1 : 0 })
  incident.reload()
}

// ----- Status -----
const statusCall = useAction<string>('api.incident.set_status')
async function changeStatus(value: string) {
  if (!value || value === status.value) return
  await statusCall.submit({ name: alert.value.name, status: value })
  await Promise.all([incident.reload(), res.reload(), dashboard.reload()])
  toast.success(`Incident marked ${value.toLowerCase()}`)
}
watch(doneCount, (n, before) => {
  if (total.value && n === total.value && before < n && status.value !== 'Resolved') toast.success('All done. Mark the incident resolved when you are happy.')
})

function open(href: string) {
  if (href.startsWith('/watchtower/')) router.push(href.slice('/watchtower'.length))
  else window.open(href, '_blank')
}
async function copy(text: string) {
  await navigator.clipboard.writeText(text)
  toast.success('IP copied')
}

const onFrappeCloud = computed(() => !!dashboard.data?.on_frappe_cloud)
</script>
