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
          <SidebarItem label="Secrets" icon="lucide-key-round" :route="{ name: 'Secrets' }" />
          <SidebarItem label="Settings" icon="lucide-settings" :route="{ name: 'Settings' }" />
          <div class="flex-1" />
          <SidebarItem label="Back to Desk" icon="lucide-arrow-left" href="/desk" />
        </Sidebar>
      </template>
      <router-view />
    </DesktopShell>
  </FrappeUIProvider>
</template>

<script setup lang="ts">
import { computed, provide } from 'vue'
import { DesktopShell, FrappeUIProvider, Sidebar, SidebarHeader, SidebarItem } from 'frappe-ui'
import { boot, useDashboard } from '@/data/api'

const dashboard = useDashboard()
provide('dashboard', dashboard)
const openAlerts = computed(() => dashboard.data?.alerts?.open || 0)
</script>
