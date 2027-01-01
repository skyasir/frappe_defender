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
            label="Security checks"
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
          <Dropdown :options="profileMenu" side="top" align="start" match-trigger-width>
            <template #default="{ open }">
              <button
                class="flex h-12 w-full items-center gap-2 rounded-4 px-1.5 text-start"
                :class="open ? 'bg-surface-elevation-2 shadow-sm' : 'hover:bg-surface-gray-3'"
              >
                <Avatar :label="boot.user || boot.email" :image="boot.image || undefined" size="lg" />
                <div class="min-w-0 flex-1">
                  <div class="truncate text-base-medium text-ink-gray-8">{{ boot.user || boot.email }}</div>
                  <div class="mt-0.5 truncate text-sm text-ink-gray-6">{{ boot.email }}</div>
                </div>
                <span class="lucide-chevrons-up-down size-4 shrink-0 text-ink-gray-6" />
              </button>
            </template>
          </Dropdown>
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
import { computed, h, onBeforeUnmount, onMounted, provide, ref, watch } from 'vue'
import { Avatar, DesktopShell, Dropdown, FrappeUIProvider, Sidebar, SidebarHeader, SidebarItem, toast, useColorScheme } from 'frappe-ui'
import AttackDialog from '@/components/AttackDialog.vue'
import ReportDialog from '@/components/ReportDialog.vue'
import { boot, useDashboard } from '@/data/api'

const POLL_MS = 20_000
const SEEN_KEY = 'watchtower_seen_attack'

const { colorScheme, setColorScheme } = useColorScheme()

// The profile menu at the foot of the sidebar: theme, Desk and log out.
const themes = [
  { value: 'light', label: 'Light', icon: 'lucide-sun' },
  { value: 'dark', label: 'Dark', icon: 'lucide-moon' },
  { value: 'system', label: 'System', icon: 'lucide-monitor' },
] as const
const profileMenu = computed(() => [
  {
    group: 'Appearance',
    hideLabel: true,
    options: [
      {
        label: 'Theme',
        icon: themes.find((t) => t.value === colorScheme.value)?.icon || 'lucide-sun-moon',
        submenu: themes.map((t) => ({
          label: t.label,
          icon: t.icon,
          selected: colorScheme.value === t.value,
          slots: {
            suffix: ({ selected }: { selected: boolean }) =>
              selected ? h('span', { class: 'lucide-check size-4 shrink-0 text-ink-gray-7' }) : null,
          },
          onClick: () => setColorScheme(t.value),
        })),
      },
    ],
  },
  {
    group: 'Account',
    hideLabel: true,
    options: [
      { label: 'Back to Desk', icon: 'lucide-arrow-left', onClick: () => (window.location.href = '/desk') },
      { label: 'Log out', icon: 'lucide-log-out', onClick: logout },
    ],
  },
])

async function logout() {
  await fetch('/api/method/logout', { method: 'POST', headers: { 'X-Frappe-CSRF-Token': (window as any).csrf_token } })
  window.location.href = '/login'
}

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
