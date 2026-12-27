<template>
  <PageHeader>
    <PageHeaderTitle title="Dashboard" />
    <div class="flex items-center gap-2">
      <span v-if="scan" class="hidden text-sm text-ink-gray-5 sm:inline">Last scan {{ timeAgo(scan.scanned_on) }}</span>
      <Button
        label="Run scan"
        variant="solid"
        icon-left="lucide-scan-search"
        :loading="runScan.loading"
        @click="rescan"
      />
    </div>
  </PageHeader>

  <div class="mx-auto flex w-full max-w-6xl flex-col gap-6 p-5">
    <div v-if="dashboard.loading && !data" class="flex justify-center py-20">
      <LoadingIndicator class="size-6 text-ink-gray-5" />
    </div>

    <template v-else-if="data">
      <!-- Live threat status -->
      <ThreatStatus :threat="data.threat" @open-attack="openAttack()" />

      <CautionBanner :caution="data.caution" @fix="scrollToFixes" />

      <!-- Score and KPIs -->
      <section class="grid gap-4 lg:grid-cols-3">
        <div class="flex flex-col items-center justify-center gap-3 rounded-xl border border-outline-gray-2 p-5 text-center">
          <ScoreRing v-if="scan" :score="scan.score" :rating="scan.rating" />
          <div class="flex items-center gap-2">
            <h2 class="text-xl font-semibold text-ink-gray-9">{{ scan ? scan.rating : 'No scan yet' }}</h2>
            <Badge v-if="scan" :theme="ratingTheme[scan.rating]" size="md" :label="`${scan.failed} failing`" />
          </div>
          <p class="text-sm text-ink-gray-6">
            <template v-if="scan">
              {{ scan.passed }} pass, {{ scan.warnings }} need a look, {{ scan.failed }} fail.
              <span v-if="scoreDelta" :class="scoreDelta > 0 ? 'text-ink-green-5' : 'text-ink-red-5'">
                {{ scoreDelta > 0 ? '+' : '' }}{{ scoreDelta }}% since last scan.
              </span>
            </template>
            <template v-else>Run your first scan to see how well this site is locked down.</template>
          </p>
        </div>
        <div class="grid grid-cols-2 gap-4 lg:col-span-2">
          <NumberCard
            title="Logins, 14 days"
            :value="data.activity.success_total"
            :sparkline="spark(data.activity.logins.map((d: any) => d.Successful))"
          />
          <NumberCard
            title="Failed logins, 14 days"
            :value="data.activity.failed_total"
            :sparkline="spark(data.activity.logins.map((d: any) => d.Failed))"
            :color="data.activity.failed_total ? 'var(--ink-red-5)' : undefined"
          />
          <NumberCard
            title="Open alerts"
            :value="data.alerts.open"
            :sparkline="spark(alertsPerDay)"
          />
          <NumberCard
            title="Secrets to rotate"
            :value="data.secrets.rotate_now"
            :progress="data.secrets.total ? { value: rotatedShare } : undefined"
          />
        </div>
      </section>

      <!-- Activity charts -->
      <section class="grid gap-4 lg:grid-cols-3">
        <div class="h-80 rounded-xl border border-outline-gray-2 p-4 lg:col-span-2">
          <BarChart
            title="Logins"
            subtitle="Last 14 days"
            :data="data.activity.logins"
            x="date"
            :y="['Successful', 'Failed']"
            stacked
            :series-config="{ Successful: { color: 'var(--ink-green-5)' }, Failed: { color: 'var(--ink-red-5)' } }"
          />
        </div>
        <div class="h-80 rounded-xl border border-outline-gray-2 p-4">
          <DonutChart
            v-if="scan"
            title="Checks"
            subtitle="Latest scan"
            :data="checkShares"
            category="status"
            value="count"
            center-label="checks"
            order="rows"
            :colors="{ Pass: 'var(--ink-green-5)', Warn: 'var(--ink-amber-5)', Fail: 'var(--ink-red-5)' }"
          />
        </div>
      </section>

      <section class="grid gap-4 lg:grid-cols-2">
        <div class="h-72 rounded-xl border border-outline-gray-2 p-4">
          <BarChart
            title="Alerts by severity"
            subtitle="Last 14 days"
            :data="data.activity.alerts"
            x="date"
            :y="['Critical', 'High', 'Medium', 'Low']"
            stacked
            :series-config="{
              Critical: { color: 'var(--ink-red-5)' },
              High: { color: 'var(--ink-amber-5)' },
              Medium: { color: 'var(--ink-amber-3)' },
              Low: { color: 'var(--ink-blue-5)' },
            }"
          />
        </div>
        <div class="h-72 rounded-xl border border-outline-gray-2 p-4">
          <LineChart v-if="data.history.length > 1" title="Score over time" subtitle="Every scan" :data="data.history" x="date" y="score" />
          <div v-else class="flex h-full items-center justify-center text-sm text-ink-gray-5">The score trend appears after the second scan.</div>
        </div>
      </section>

      <!-- Attack surface -->
      <section class="flex flex-col gap-3">
        <div class="flex flex-col gap-0.5">
          <h3 class="text-lg font-semibold text-ink-gray-9">Attack surface</h3>
          <p class="text-sm text-ink-gray-5">The ways attackers get in and stay in on Frappe sites. Fewer is safer.</p>
        </div>
        <div class="grid grid-cols-2 gap-4 lg:grid-cols-4">
          <a
            v-for="door in data.surface"
            :key="door.label"
            :href="door.route"
            class="flex flex-col gap-2 rounded-xl border border-outline-gray-2 p-4 transition-colors hover:bg-surface-gray-1"
          >
            <span class="size-5 text-ink-gray-5" :class="doorIcons[door.label] || 'lucide-shield'" />
            <span class="text-2xl font-semibold text-ink-gray-9">{{ door.value }}</span>
            <span class="text-base font-medium text-ink-gray-8">{{ door.label }}</span>
            <span class="text-sm text-ink-gray-5">{{ door.hint }}</span>
          </a>
        </div>
      </section>

      <!-- Recovery and login activity -->
      <section class="grid gap-4 lg:grid-cols-2">
        <RecoveryChecklist :recovery="data.recovery" />

        <div class="flex flex-col gap-4">
          <div class="flex flex-col gap-3 rounded-xl border border-outline-gray-2 p-5">
            <div class="flex flex-col gap-0.5">
              <h3 class="text-lg font-semibold text-ink-gray-9">Password guessing</h3>
              <p class="text-sm text-ink-gray-5">IPs with the most failed logins, last 7 days.</p>
            </div>
            <div v-if="!data.top_ips.length" class="flex items-center gap-2 py-2 text-sm text-ink-gray-6">
              <span class="lucide-circle-check-big size-4 text-ink-green-5" /> No failed logins this week.
            </div>
            <div v-for="row in data.top_ips" :key="row.ip" class="flex items-center gap-3">
              <span class="w-36 shrink-0 font-mono text-sm text-ink-gray-8">{{ row.ip }}</span>
              <div class="h-2 flex-1 overflow-hidden rounded-full bg-surface-gray-2">
                <div class="h-full rounded-full" :style="{ background: 'var(--ink-red-5)', width: `${(row.attempts / maxAttempts) * 100}%` }" />
              </div>
              <span class="w-24 shrink-0 text-right text-sm text-ink-gray-6">{{ row.attempts }} tries</span>
            </div>
          </div>

          <div class="flex flex-1 flex-col gap-3 rounded-xl border border-outline-gray-2 p-5">
            <div class="flex items-center justify-between">
              <h3 class="text-lg font-semibold text-ink-gray-9">Recent logins</h3>
              <Button label="Activity Log" variant="ghost" size="sm" icon-right="lucide-arrow-up-right" href="/desk/activity-log" />
            </div>
            <div class="flex flex-col divide-y divide-outline-gray-1">
              <div v-for="(login, i) in data.recent_logins" :key="i" class="flex items-center gap-3 py-2">
                <span class="size-4 shrink-0" :class="login.ok ? 'lucide-log-in text-ink-green-5' : 'lucide-ban text-ink-red-5'" />
                <span class="flex-1 truncate text-sm text-ink-gray-8">{{ login.user }}</span>
                <span class="hidden font-mono text-xs text-ink-gray-5 sm:inline">{{ login.ip }}</span>
                <span class="w-20 shrink-0 text-right text-xs text-ink-gray-5">{{ timeAgo(login.creation) }}</span>
              </div>
            </div>
          </div>
        </div>
      </section>

      <!-- What to fix -->
      <section ref="fixes" class="flex flex-col gap-3">
        <h3 class="text-lg font-semibold text-ink-gray-9">What to fix</h3>
        <div v-if="!todo.length" class="rounded-xl border border-outline-gray-2 p-6 text-center text-ink-gray-6">
          Every check passes. Nice work.
        </div>
        <div v-else class="divide-y divide-outline-gray-1 overflow-hidden rounded-xl border border-outline-gray-2">
          <div v-for="item in todo" :key="item.check" class="flex flex-col gap-1.5 p-4 sm:flex-row sm:items-start sm:gap-4">
            <div class="flex shrink-0 gap-2 sm:w-36">
              <Badge :theme="statusTheme[item.status]" :label="item.status" />
              <Badge variant="outline" :label="item.severity" />
            </div>
            <div class="flex flex-1 flex-col gap-1">
              <span class="text-base font-medium text-ink-gray-9">{{ item.check }}</span>
              <span class="text-sm text-ink-gray-6">{{ item.detail }}</span>
              <span class="text-sm text-ink-gray-5">{{ item.how_to_fix }}</span>
            </div>
            <Button v-if="item.fix_route" label="Fix it" icon-right="lucide-arrow-up-right" :href="item.fix_route" />
          </div>
        </div>
      </section>

      <!-- Recent alerts -->
      <section v-if="data.alerts.recent.length" class="flex flex-col gap-3">
        <div class="flex items-center justify-between">
          <h3 class="text-lg font-semibold text-ink-gray-9">Recent alerts</h3>
          <Button label="All alerts" variant="ghost" :route="{ name: 'Alerts' }" />
        </div>
        <div class="divide-y divide-outline-gray-1 overflow-hidden rounded-xl border border-outline-gray-2">
          <div v-for="alert in data.alerts.recent" :key="alert.name" class="flex items-center gap-3 p-4">
            <Badge :theme="severityTheme[alert.severity]" :label="alert.severity" />
            <span class="flex-1 truncate text-base text-ink-gray-8">{{ alert.subject }}</span>
            <span class="shrink-0 text-sm text-ink-gray-5">{{ timeAgo(alert.creation) }}</span>
            <Button
              v-if="data.on_frappe_cloud && ['High', 'Critical'].includes(alert.severity)"
              :label="alert.reported_on ? 'Reported' : 'Report to Frappe'"
              icon-left="lucide-life-buoy"
              size="sm"
              :variant="alert.reported_on ? 'ghost' : 'subtle'"
              @click="openReport(alert.name)"
            />
          </div>
        </div>
      </section>
    </template>
  </div>
</template>

<script setup lang="ts">
import { computed, inject, ref } from 'vue'
import { Badge, Button, LoadingIndicator, PageHeader, PageHeaderTitle, toast } from 'frappe-ui'
import { BarChart, DonutChart, LineChart, NumberCard } from 'frappe-ui/charts'
import CautionBanner from '@/components/CautionBanner.vue'
import RecoveryChecklist from '@/components/RecoveryChecklist.vue'
import ScoreRing from '@/components/ScoreRing.vue'
import ThreatStatus from '@/components/ThreatStatus.vue'
import { useAction } from '@/data/api'
import { ratingTheme, severityTheme, statusTheme, timeAgo } from '@/data/format'

const dashboard: any = inject('dashboard')
const openReport = inject('openReport') as (name: string) => void
const openAttack = inject('openAttack') as () => void

const data = computed(() => dashboard.data)
const scan = computed(() => data.value?.scan)
const todo = computed(() => (scan.value?.items || []).filter((i: any) => i.status !== 'Pass'))
const scoreDelta = computed(() => {
  const h = data.value?.history || []
  return h.length > 1 ? h[h.length - 1].score - h[h.length - 2].score : null
})
const alertsPerDay = computed(() =>
  (data.value?.activity?.alerts || []).map((d: any) => d.Critical + d.High + d.Medium + d.Low),
)
// A sparkline of only zeros draws as full bars, so leave it out until there is something to show.
function spark(values: number[]) {
  return values.some((v) => v) ? { data: values, type: 'bar' as const } : undefined
}
const rotatedShare = computed(() => {
  const s = data.value?.secrets
  return s?.total ? Math.round(((s.total - s.rotate_now) / s.total) * 100) : 0
})
const checkShares = computed(() => [
  { status: 'Pass', count: scan.value?.passed || 0 },
  { status: 'Warn', count: scan.value?.warnings || 0 },
  { status: 'Fail', count: scan.value?.failed || 0 },
])
const doorIcons: Record<string, string> = {
  Admins: 'lucide-shield',
  'Users with API keys': 'lucide-key-round',
  'Active Server Scripts': 'lucide-file-code-2',
  'Unused accounts': 'lucide-user-x',
  'Active Webhooks': 'lucide-webhook',
  'Client Scripts': 'lucide-square-code',
  'Other ways to sign in': 'lucide-log-in',
  'Open to Guest': 'lucide-globe-lock',
}
const maxAttempts = computed(() => Math.max(1, ...(data.value?.top_ips || []).map((r: any) => r.attempts)))

const runScan = useAction('tasks.scan_now')
async function rescan() {
  await runScan.submit()
  await dashboard.reload()
  toast.success(`Scan done: ${scan.value?.score}%`)
}

const fixes = ref<HTMLElement>()
function scrollToFixes() {
  fixes.value?.scrollIntoView({ behavior: 'smooth' })
}
</script>
