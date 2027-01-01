<template>
  <FrappeUIProvider>
    <DesktopShell>
      <template #sidebar>
        <Sidebar aria-label="Frappe Defender">
          <SidebarHeader title="Frappe Defender" :subtitle="boot.site" logo="/assets/frappe_defender/images/logo.svg" />
          <SidebarItem label="Search" icon="lucide-search" @click="searching = true">
            <template #suffix><KeyboardShortcut combo="Mod+K" class="mr-1" /></template>
          </SidebarItem>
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
            label="Access"
            icon="lucide-users"
            :route="{ name: 'Access' }"
            :suffix="flagged ? String(flagged) : undefined"
          />
          <SidebarItem
            label="App code"
            icon="lucide-file-code"
            :route="{ name: 'Code' }"
            :suffix="risky ? String(risky) : undefined"
          />
          <SidebarItem
            label="Secrets"
            icon="lucide-key-round"
            :route="{ name: 'Secrets' }"
            :suffix="toRotate ? String(toRotate) : undefined"
          />
          <div class="flex-1" />
          <Dropdown :options="profileMenu" side="top" align="start" match-trigger-width>
            <template #default="{ open }">
              <button
                class="flex h-12 w-full items-center gap-2 rounded-4 px-1.5 text-start"
                :class="open ? 'bg-surface-elevation-2 shadow-sm' : route.name === 'Settings' ? 'bg-surface-gray-3' : 'hover:bg-surface-gray-3'"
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
    <ScanDialog ref="scanDialog" @done="dashboard.reload()" />
    <CommandPalette v-model:open="searching" @select="(to) => goTo(to as string)">
      <CommandPaletteInput placeholder="Go to a page" />
      <CommandPaletteList>
        <CommandPaletteGroup label="Pages">
          <CommandPaletteItem v-for="p in pages" :key="p.name" :value="p.name">
            <span class="size-4 text-ink-gray-6" :class="p.icon" aria-hidden="true" />
            {{ p.label }}
          </CommandPaletteItem>
        </CommandPaletteGroup>
      </CommandPaletteList>
      <CommandPaletteEmpty>No page matches</CommandPaletteEmpty>
    </CommandPalette>
  </FrappeUIProvider>
</template>

<script setup lang="ts">
import { computed, h, onBeforeUnmount, onMounted, provide, ref, watch } from 'vue'
import {
  Avatar,
  DesktopShell,
  Dropdown,
  FrappeUIProvider,
  KeyboardShortcut,
  Sidebar,
  SidebarHeader,
  SidebarItem,
  toast,
  useColorScheme,
  useKeyboardShortcut,
} from 'frappe-ui'
import {
  CommandPalette,
  CommandPaletteEmpty,
  CommandPaletteGroup,
  CommandPaletteInput,
  CommandPaletteItem,
  CommandPaletteList,
} from 'frappe-ui/experimental'
import { useRoute, useRouter } from 'vue-router'
import AttackDialog from '@/components/AttackDialog.vue'
import ReportDialog from '@/components/ReportDialog.vue'
import ScanDialog from '@/components/ScanDialog.vue'
import { boot, useAccess, useCode, useDashboard } from '@/data/api'

const POLL_MS = 20_000
const SEEN_KEY = 'frappe_defender_seen_attack'

const { colorScheme, setColorScheme } = useColorScheme()
const route = useRoute()
const router = useRouter()

// Search: jump to any page with Mod+K.
const searching = ref(false)
useKeyboardShortcut({ combo: 'Mod+K', allowInInput: true, handler: () => (searching.value = true) })
const pages = [
  { name: 'Dashboard', label: 'Dashboard', icon: 'lucide-layout-dashboard' },
  { name: 'Alerts', label: 'Alerts', icon: 'lucide-bell-ring' },
  { name: 'Checks', label: 'Security checks', icon: 'lucide-list-checks' },
  { name: 'Access', label: 'Access', icon: 'lucide-users' },
  { name: 'Code', label: 'App code', icon: 'lucide-file-code' },
  { name: 'Secrets', label: 'Secrets', icon: 'lucide-key-round' },
  { name: 'Settings', label: 'Settings', icon: 'lucide-settings' },
]
function goTo(name: string) {
  searching.value = false
  router.push({ name })
}

// The profile menu at the foot of the sidebar: theme, settings, Desk and log out.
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
      { label: 'Settings', icon: 'lucide-settings', onClick: () => router.push({ name: 'Settings' }) },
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
const access = useAccess()
const flagged = computed(() => (access.data?.people || []).filter((p: any) => p.flag).length)
const code = useCode()
provide('code', code)
const risky = computed(
  () => (code.data?.findings || []).filter((f: any) => f.status === 'Open' && ['Critical', 'High'].includes(f.severity)).length,
)

// Report to Frappe can be opened from any page.
const reportOpen = ref(false)
const reportAlert = ref<string | null>(null)
function openReport(name: string) {
  reportAlert.value = name
  reportOpen.value = true
}
provide('openReport', openReport)

// Run scan, from any page: the live scan view.
const scanDialog = ref<InstanceType<typeof ScanDialog> | null>(null)
provide('startScan', () => scanDialog.value?.start())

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
