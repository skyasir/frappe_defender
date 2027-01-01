<template>
  <PageHeader>
    <PageHeaderTitle title="Access" />
    <Button
      v-if="access.data && !access.data.two_fa_required"
      label="Require 2FA for admins"
      icon-left="lucide-shield-check"
      variant="solid"
      @click="require2fa"
    />
  </PageHeader>

  <div class="mx-auto flex w-full max-w-7xl flex-col gap-4 p-5">
    <p class="text-base text-ink-gray-6">
      Everyone who can sign in to Desk. People who were made, given an admin role or an API key in the last week come first.
    </p>

    <div class="flex flex-wrap items-center justify-between gap-3">
      <TabButtons v-model="tab" :options="tabs" />
      <TextInput v-model="query" class="w-64 max-sm:w-full" placeholder="Search people" type="search">
        <template #prefix><span class="lucide-search size-4 text-ink-gray-5" aria-hidden="true" /></template>
      </TextInput>
    </div>

    <div v-if="access.loading && !access.data" class="flex justify-center py-16">
      <LoadingIndicator class="size-6 text-ink-gray-5" />
    </div>
    <div v-else-if="!rows.length" class="rounded-7 border border-outline-gray-2 p-10 text-center text-base text-ink-gray-6">
      {{ tab === 'Flagged' && !query ? 'Nobody needs a look right now.' : 'Nobody matches.' }}
    </div>
    <div v-else class="overflow-x-auto">
      <table class="w-full text-left">
        <thead>
          <tr class="border-b border-outline-gray-1 text-sm text-ink-gray-5">
            <th class="py-2 pr-4 font-normal">Person</th>
            <th class="py-2 pr-4 font-normal">Status</th>
            <th class="py-2 pr-4 font-normal max-md:hidden">Roles</th>
            <th class="py-2 pr-4 font-normal">2FA</th>
            <th class="py-2 pr-4 font-normal max-md:hidden">API key</th>
            <th class="py-2 pr-4 font-normal max-md:hidden">Last login</th>
            <th class="py-2 font-normal"><span class="sr-only">Actions</span></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="p in rows" :key="p.name" class="border-b border-outline-gray-1">
            <td class="py-2.5 pr-4">
              <div class="flex min-w-0 items-center gap-3">
                <Avatar :label="p.full_name" :image="p.image || undefined" size="lg" />
                <div class="flex min-w-0 flex-col">
                  <a :href="`/desk/user/${encodeURIComponent(p.name)}`" target="_blank" class="truncate text-base text-ink-gray-9 hover:underline">{{ p.full_name }}</a>
                  <span class="truncate text-sm" :class="p.flag ? 'text-ink-red-5' : 'text-ink-gray-5'">{{ p.flag || p.name }}</span>
                </div>
              </div>
            </td>
            <td class="py-2.5 pr-4">
              <Badge :theme="p.flag ? 'red' : 'green'" :label="p.flag ? 'Look at this' : 'OK'" />
            </td>
            <td class="py-2.5 pr-4 max-md:hidden">
              <div class="flex max-w-xs flex-wrap gap-1">
                <Badge v-for="(r, i) in p.roles.slice(0, 2)" :key="r" :label="r" variant="outline" :theme="p.admin && i === 0 ? 'red' : 'gray'" />
                <Badge v-if="p.roles.length > 2" :label="`+${p.roles.length - 2} more`" variant="outline" :tooltip="p.roles.slice(2).join(', ')" />
              </div>
            </td>
            <td class="py-2.5 pr-4 text-sm" :class="p.two_fa ? 'text-ink-gray-7' : p.admin ? 'text-ink-red-5' : 'text-ink-gray-5'">
              {{ p.two_fa ? 'On' : 'Off' }}
            </td>
            <td class="py-2.5 pr-4 text-sm text-ink-gray-7 max-md:hidden">{{ p.api_key ? 'Yes' : 'No' }}</td>
            <td class="whitespace-nowrap py-2.5 pr-4 text-sm text-ink-gray-6 max-md:hidden">
              {{ p.last_login ? timeAgo(p.last_login) : 'Never' }}<span v-if="p.last_ip" class="text-ink-gray-5"> · {{ p.last_ip }}</span>
            </td>
            <td class="py-2.5 text-right">
              <Button v-if="p.can_disable && p.flag" label="Disable" theme="red" variant="subtle" @click="disable(p)" />
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { Avatar, Badge, Button, LoadingIndicator, PageHeader, PageHeaderTitle, TabButtons, TextInput, dialog, toast } from 'frappe-ui'
import { useAccess, useAction } from '@/data/api'
import { timeAgo } from '@/data/format'

const access = useAccess()
onMounted(() => access.reload())
const people = computed<any[]>(() => access.data?.people || [])

const tab = ref('Flagged')
const query = ref('')
const counts = computed(() => ({ flagged: people.value.filter((p) => p.flag).length, admins: people.value.filter((p) => p.admin).length }))
const tabs = computed(() => [
  { label: `Flagged (${counts.value.flagged})`, value: 'Flagged' },
  { label: `Admins (${counts.value.admins})`, value: 'Admins' },
  { label: `Everyone (${people.value.length})`, value: 'All' },
])
// Open on Everyone when nobody is flagged.
watch(
  () => access.data,
  (d, before) => {
    if (d && !before && !counts.value.flagged) tab.value = 'All'
  },
)
const rows = computed(() => {
  const q = query.value.toLowerCase()
  return people.value
    .filter((p) => (tab.value === 'Flagged' ? p.flag : tab.value === 'Admins' ? p.admin : true))
    .filter((p) => `${p.full_name} ${p.name}`.toLowerCase().includes(q))
})

const disableCall = useAction('api.incident.disable')
function disable(p: any) {
  dialog.confirm({
    title: `Disable ${p.full_name}?`,
    message: 'They are signed out everywhere and cannot sign in again. You can enable them later from Desk.',
    confirmLabel: 'Disable',
    theme: 'red',
    onConfirm: async () => {
      await disableCall.submit({ user: p.name })
      toast.success(`${p.full_name} disabled and signed out`)
      await access.reload()
    },
  })
}

const twoFaCall = useAction<string[]>('api.incident.require_2fa_for_admins')
function require2fa() {
  dialog.confirm({
    title: 'Require 2FA for admins?',
    message:
      'Turns on two-factor login for the site and requires it for every admin role. Admins set up an authenticator the next time they sign in.',
    confirmLabel: 'Require 2FA',
    onConfirm: async () => {
      await twoFaCall.submit({})
      toast.success('2FA is now required for admins')
      await access.reload()
    },
  })
}
</script>
