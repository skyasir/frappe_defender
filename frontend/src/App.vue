<template>
  <FrappeUIProvider>
    <DesktopShell>
      <template #sidebar>
        <Sidebar aria-label="Watchtower">
          <SidebarHeader title="Watchtower" :subtitle="boot.site" logo="/assets/watchtower/images/logo.svg" />
          <SidebarItem label="Dashboard" icon="lucide-layout-dashboard" :route="{ name: 'Dashboard' }" />
          <SidebarItem
            label="Alerts"
            icon="lucide-bell-ring"
            :route="{ name: 'Alerts' }"
            :suffix="openAlerts ? String(openAlerts) : undefined"
          />
          <SidebarItem
            label="What to fix"
            icon="lucide-list-checks"
            :route="{ name: 'Checks' }"
            :suffix="toFix ? String(toFix) : undefined"
          />
          <SidebarItem
            label="Secrets"
            icon="lucide-key-round"
            :route="{ name: 'Secrets' }"
            :suffix="toRotate ? String(toRotate) : undefined"
          />
          <SidebarItem label="Settings" icon="lucide-settings" :route="{ name: 'Settings' }" />
          <div class="flex-1" />
          <SidebarItem
            :label="resolvedColorScheme === 'dark' ? 'Light theme' : 'Dark theme'"
            :icon="resolvedColorScheme === 'dark' ? 'lucide-sun' : 'lucide-moon'"
            @click="toggleColorScheme"
          />
          <SidebarItem label="Back to Desk" icon="lucide-arrow-left" href="/desk" />
        </Sidebar>
      </template>
      <router-view />
    </DesktopShell>
    <AttackDialog
      v-model:open="attackOpen"
      :alert="attackAlert"
      :reportable="!!dashboard.data?.on_frappe_cloud"
      @report="openReport"
      @checked="dashboard.reload()"
    />
    <ReportDialog v-model:open="reportOpen" :alert="reportAlert" @reported="dashboard.reload()" />
  </FrappeUIProvider>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, provide, ref, watch } from 'vue'
import { DesktopShell, FrappeUIProvider, Sidebar, SidebarHeader, SidebarItem, toast, useColorScheme } from 'frappe-ui'
import AttackDialog from '@/components/AttackDialog.vue'
import ReportDialog from '@/components/ReportDialog.vue'
import { boot, useDashboard } from '@/data/api'

const POLL_MS = 20_000
const SEEN_KEY = 'watchtower_seen_attack'

const { resolvedColorScheme, toggleColorScheme } = useColorScheme()

const dashboard = useDashboard()
provide('dashboard', dashboard)
const openAlerts = computed(() => dashboard.data?.alerts?.open || 0)
const toFix = computed(() => (dashboard.data?.scan?.items || []).filter((i: any) => i.status !== 'Pass').length)
const toRotate = computed(() => dashboard.data?.secrets?.rotate_now || 0)

// Report to Frappe can be opened from any page.
const reportOpen = ref(false)
const reportAlert = ref<string | null>(null)
function openReport(name: string) {
  reportAlert.value = name
  reportOpen.value = true
}
provide('openReport', openReport)

// The attack pop-up: shown on any page, once per attack update.
const attackOpen = ref(false)
const attackAlert = ref<any>(null)
function openAttack(alert: any) {
  attackAlert.value = alert
  attackOpen.value = true
  sessionStorage.setItem(SEEN_KEY, `${alert.name}|${alert.subject}`)
}
provide('openAttack', () => dashboard.data?.threat?.attack && openAttack(dashboard.data.threat.attack))

// Live updates: reload every 20 seconds and announce alerts that are new since the last look.
let known: Set<string> | null = null
watch(
  () => dashboard.data,
  (data) => {
    if (!data) return
    const recent = data.alerts?.recent || []
    if (known) {
      for (const alert of recent.filter((a: any) => !known!.has(a.name)).reverse()) {
        if (alert.alert_type === 'Possible Attack') continue
        const notify = ['High', 'Critical'].includes(alert.severity) ? toast.error : toast.warning
        notify(`${alert.severity}: ${alert.subject}`)
      }
    }
    known = new Set(recent.map((a: any) => a.name))

    const attack = data.threat?.attack
    if (attack && sessionStorage.getItem(SEEN_KEY) !== `${attack.name}|${attack.subject}`) openAttack(attack)
  },
)

let timer: number | undefined
onMounted(() => {
  timer = window.setInterval(() => {
    if (document.visibilityState === 'visible') dashboard.reload()
  }, POLL_MS)
})
onBeforeUnmount(() => window.clearInterval(timer))
</script>
