<!-- A System Manager opens this to know whether the site is safe right now and what to do next.
     The attack banner leads when there is one; otherwise the score and what to fix. -->
<template>
  <PageHeader>
    <PageHeaderTitle title="Dashboard" />
    <div class="flex items-center gap-2">
      <span v-if="scan" class="text-sm text-ink-gray-5 max-sm:hidden">Last scan {{ timeAgo(scan.scanned_on) }}</span>
      <Button label="Run scan" variant="solid" icon-left="lucide-scan-line" :loading="runScan.loading" @click="rescan" />
    </div>
  </PageHeader>

  <div class="mx-auto flex w-full max-w-7xl flex-col gap-6 p-5">
    <div v-if="dashboard.loading && !data" class="flex justify-center py-20">
      <LoadingIndicator class="size-6 text-ink-gray-5" />
    </div>

    <template v-else-if="data">
      <AttackBanner :threat="data.threat" />

      <div class="grid gap-6 lg:grid-cols-3">
        <!-- Main column -->
        <div class="flex min-w-0 flex-col gap-6 lg:col-span-2">
          <div class="grid gap-6 md:grid-cols-5">
            <Panel title="Security score" :sub="scan ? `${scan.items.length} checks, latest scan` : 'No scan yet'" class="md:col-span-2">
              <div class="flex flex-col items-center gap-3 py-2 text-center">
                <template v-if="scan">
                  <ScoreRing :score="scan.score" :rating="scan.rating" />
                  <Badge :theme="ratingTheme[scan.rating]" size="md" :label="scan.rating" />
                  <p class="text-sm text-ink-gray-6">
                    {{ scan.passed }} pass · {{ scan.warnings }} need a look · {{ scan.failed }} fail
                  </p>
                </template>
                <p v-else class="py-8 text-sm text-ink-gray-6">Run your first scan to see how well this site is locked down.</p>
              </div>
            </Panel>
            <Panel title="Score over time" sub="Every scan" class="md:col-span-3">
              <template v-if="data.history.length > 1">
                <p class="flex items-baseline gap-2">
                  <span class="text-2xl font-semibold text-ink-gray-9">{{ scan?.score }}%</span>
                  <span v-if="scoreDelta" class="text-sm" :class="scoreDelta > 0 ? 'text-ink-green-5' : 'text-ink-red-5'">
                    {{ scoreDelta > 0 ? 'Up' : 'Down' }} {{ Math.abs(scoreDelta) }} points since the last scan
                  </span>
                </p>
                <div class="h-48">
                  <AreaChart :data="data.history" x="date" :y="['score']" :y-axis="{ min: 0, max: 100 }" />
                </div>
              </template>
              <div v-else class="flex h-48 items-center justify-center text-sm text-ink-gray-5">
                The trend appears after the second scan.
              </div>
            </Panel>
          </div>

          <Panel
            title="What to fix"
            :sub="todo.length ? `${scan.failed} failing, ${scan.warnings} to look at, worst first` : 'Every check passes'"
            to="/checks"
          >
            <div v-if="todo.length" class="-mx-2 flex flex-col">
              <FixItem v-for="item in todo.slice(0, 4)" :key="item.check" :item="item" compact />
            </div>
            <div v-else class="flex flex-col items-center gap-2 py-6 text-center">
              <span class="lucide-shield-check size-6 text-ink-green-5" aria-hidden="true" />
              <p class="text-base font-medium text-ink-gray-9">Nothing to fix</p>
              <p class="text-sm text-ink-gray-5">Every check passes. Watchtower scans again every day.</p>
            </div>
          </Panel>

          <Panel title="Logins" :sub="loginCaption">
            <div class="h-56">
              <BarChart
                :data="data.activity.logins"
                x="date"
                :y="['Successful', 'Failed']"
                stacked
                :series-config="{ Successful: { color: 'var(--ink-green-5)' }, Failed: { color: 'var(--ink-red-5)' } }"
              />
            </div>
          </Panel>
        </div>

        <!-- Side column -->
        <div class="flex min-w-0 flex-col gap-6">
          <Panel title="Recent alerts" to="/alerts" flush>
            <div v-if="data.alerts.recent.length" class="flex flex-col">
              <AlertRow v-for="alert in data.alerts.recent" :key="alert.name" :alert="alert" />
            </div>
            <p v-else class="px-2 pb-3 text-sm text-ink-gray-5">No unchecked alerts. All quiet.</p>
          </Panel>

          <RecoveryChecklist v-if="data.threat.level !== 'Calm'" :recovery="data.recovery" />

          <Panel title="Attack surface" sub="Fewer is safer" flush>
            <a
              v-for="door in data.surface"
              :key="door.label"
              :href="door.route"
              class="flex items-center gap-3 rounded-lg px-2 py-2 transition-colors hover:bg-surface-gray-2"
            >
              <span class="size-4 shrink-0 text-ink-gray-5" :class="doorIcons[door.label] || 'lucide-shield'" aria-hidden="true" />
              <span class="flex-1 text-base text-ink-gray-7">{{ door.label }}</span>
              <span class="text-base font-medium text-ink-gray-9">{{ door.value }}</span>
            </a>
          </Panel>
        </div>
      </div>
    </template>
  </div>
</template>

<script setup lang="ts">
import { computed, inject } from 'vue'
import { Badge, Button, LoadingIndicator, PageHeader, PageHeaderTitle, toast } from 'frappe-ui'
import { AreaChart, BarChart } from 'frappe-ui/charts'
import AlertRow from '@/components/AlertRow.vue'
import AttackBanner from '@/components/AttackBanner.vue'
import FixItem from '@/components/FixItem.vue'
import Panel from '@/components/Panel.vue'
import RecoveryChecklist from '@/components/RecoveryChecklist.vue'
import ScoreRing from '@/components/ScoreRing.vue'
import { useAction } from '@/data/api'
import { ratingTheme, timeAgo } from '@/data/format'

const dashboard: any = inject('dashboard')

const data = computed(() => dashboard.data)
const scan = computed(() => data.value?.scan)
const order: Record<string, number> = { Fail: 0, Warn: 1, Pass: 2 }
const sev: Record<string, number> = { Critical: 0, High: 1, Medium: 2, Low: 3 }
const todo = computed(() =>
  (scan.value?.items || [])
    .filter((i: any) => i.status !== 'Pass')
    .sort((a: any, b: any) => order[a.status] - order[b.status] || sev[a.severity] - sev[b.severity]),
)
const scoreDelta = computed(() => {
  const h = data.value?.history || []
  return h.length > 1 ? h[h.length - 1].score - h[h.length - 2].score : 0
})
const loginCaption = computed(() => {
  const a = data.value?.activity
  if (!a) return 'Last 14 days'
  const worst = [...a.logins].sort((x: any, y: any) => y.Failed - x.Failed)[0]
  return a.failed_total
    ? `Last 14 days · ${a.failed_total} failed, most on ${worst.date}`
    : `Last 14 days · ${a.success_total} logins, none failed`
})
const doorIcons: Record<string, string> = {
  Admins: 'lucide-shield',
  'Users with API keys': 'lucide-key-round',
  'Active Server Scripts': 'lucide-square-terminal',
  'Unused accounts': 'lucide-user-x',
  'Active Webhooks': 'lucide-webhook',
  'Client Scripts': 'lucide-file-code-2',
  'Other ways to sign in': 'lucide-log-in',
  'Open to Guest': 'lucide-globe',
}

const runScan = useAction('tasks.scan_now')
async function rescan() {
  await runScan.submit()
  await dashboard.reload()
  toast.success(`Scan done: ${scan.value?.score}%`)
}
</script>
