<template>
  <PageHeader>
    <PageHeaderTitle title="Dashboard" />
    <div class="flex items-center gap-2">
      <span v-if="scan" class="text-sm text-ink-gray-5">Last scan {{ timeAgo(scan.scanned_on) }}</span>
      <Button
        label="Run scan"
        variant="solid"
        icon-left="lucide-scan-search"
        :loading="runScan.loading"
        @click="rescan"
      />
    </div>
  </PageHeader>

  <div class="mx-auto flex w-full max-w-5xl flex-col gap-6 p-5">
    <CautionBanner
      :caution="data?.caution"
      :reportable="!!(data?.on_frappe_cloud && criticalAlert)"
      @fix="scrollToFixes"
      @report="openReport(criticalAlert.name)"
    />

    <div v-if="dashboard.loading && !data" class="flex justify-center py-20">
      <LoadingIndicator class="size-6 text-ink-gray-5" />
    </div>

    <template v-else-if="data">
      <!-- Score -->
      <section class="flex flex-col gap-6 rounded-xl border border-outline-gray-2 bg-surface-base p-6 sm:flex-row sm:items-center">
        <ScoreRing v-if="scan" :score="scan.score" :rating="scan.rating" />
        <div class="flex flex-1 flex-col gap-2">
          <div class="flex items-center gap-2">
            <h2 class="text-xl font-semibold text-ink-gray-9">
              {{ scan ? scan.rating : 'No scan yet' }}
            </h2>
            <Badge v-if="scan" :theme="ratingTheme[scan.rating]" size="md" :label="`${scan.failed} failing`" />
          </div>
          <p class="text-base text-ink-gray-6">
            <template v-if="scan">
              {{ scan.passed }} checks pass, {{ scan.warnings }} need a look and {{ scan.failed }} fail. Fix the
              red ones first: they are what attackers try first.
            </template>
            <template v-else>Run your first scan to see how well this site is locked down.</template>
          </p>
        </div>
      </section>

      <!-- KPI cards -->
      <section class="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <NumberCard title="Security score" :value="scan?.score ?? null" suffix="%" :delta="scoreDelta" delta-suffix="%" delta-caption="since last scan" />
        <NumberCard title="Failing checks" :value="scan?.failed ?? 0" />
        <NumberCard title="Open alerts" :value="data.alerts.open" />
        <NumberCard title="Secrets to rotate" :value="data.secrets.rotate_now" />
      </section>

      <!-- Score over time -->
      <section v-if="data.history.length > 1" class="h-64 rounded-xl border border-outline-gray-2 p-4">
        <LineChart title="Score over time" :data="data.history" x="date" y="score" />
      </section>

      <!-- What to fix -->
      <section ref="fixes" class="flex flex-col gap-3">
        <h3 class="text-lg font-semibold text-ink-gray-9">What to fix</h3>
        <div v-if="!todo.length" class="rounded-xl border border-outline-gray-2 p-6 text-center text-ink-gray-6">
          Every check passes. Nice work.
        </div>
        <div class="divide-y divide-outline-gray-1 overflow-hidden rounded-xl border border-outline-gray-2">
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

  <ReportDialog v-model:open="reportOpen" :alert="reportAlert" @reported="dashboard.reload()" />
</template>

<script setup lang="ts">
import { computed, inject, ref } from 'vue'
import { Badge, Button, LoadingIndicator, PageHeader, PageHeaderTitle, toast } from 'frappe-ui'
import { LineChart, NumberCard } from 'frappe-ui/charts'
import CautionBanner from '@/components/CautionBanner.vue'
import ReportDialog from '@/components/ReportDialog.vue'
import ScoreRing from '@/components/ScoreRing.vue'
import { useAction } from '@/data/api'
import { ratingTheme, severityTheme, statusTheme, timeAgo } from '@/data/format'

const dashboard: any = inject('dashboard')
const data = computed(() => dashboard.data)
const scan = computed(() => data.value?.scan)
const todo = computed(() => (scan.value?.items || []).filter((i: any) => i.status !== 'Pass'))
const scoreDelta = computed(() => {
  const h = data.value?.history || []
  return h.length > 1 ? h[h.length - 1].score - h[h.length - 2].score : null
})

const runScan = useAction('tasks.scan_now')
async function rescan() {
  await runScan.submit()
  await dashboard.reload()
  toast.success(`Scan done: ${scan.value?.score}%`)
}

const criticalAlert = computed(() => (data.value?.alerts?.recent || []).find((a: any) => a.severity === 'Critical'))
const reportOpen = ref(false)
const reportAlert = ref<string | null>(null)
function openReport(name: string) {
  reportAlert.value = name
  reportOpen.value = true
}

const fixes = ref<HTMLElement>()
function scrollToFixes() {
  fixes.value?.scrollIntoView({ behavior: 'smooth' })
}
</script>
