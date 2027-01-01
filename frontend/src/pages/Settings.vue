<template>
  <PageHeader>
    <PageHeaderTitle title="Settings" />
    <div class="flex gap-2">
      <Button label="Send test alert" icon-left="lucide-send" :loading="test.loading" @click="sendTest" />
      <Button label="Save" variant="solid" :loading="save.loading" :disabled="!form" @click="saveForm" />
    </div>
  </PageHeader>

  <div v-if="form" class="mx-auto flex w-full max-w-3xl flex-col gap-8 p-5">
    <section class="flex flex-col gap-4">
      <h3 class="text-lg font-semibold text-ink-gray-9">Where alerts go</h3>
      <FormControl
        v-model="form.alert_email_recipients"
        type="textarea"
        label="Email recipients"
        description="One email per line. Leave empty to alert every System Manager."
      />
      <div class="grid gap-4 sm:grid-cols-2">
        <FormControl
          v-model="form.raven_bot"
          label="Raven bot"
          description="Create a bot in Raven under Bots. Needs the Raven app on this site."
        />
        <FormControl v-model="form.raven_channel" label="Raven channel" description="The channel's name or ID." />
      </div>
      <div class="grid gap-4 sm:grid-cols-2">
        <FormControl
          v-model="form.telegram_bot_token"
          type="password"
          label="Telegram bot token"
          :description="form.has_telegram_bot_token ? 'Saved. Type a new token to replace it.' : 'Not set.'"
        />
        <FormControl v-model="form.telegram_chat_id" label="Telegram chat ID" />
      </div>
    </section>

    <section class="flex flex-col gap-3">
      <h3 class="text-lg font-semibold text-ink-gray-9">Live pop-ups</h3>
      <Switch
        v-model="flags.show_desk_popups"
        label="Show pop-ups in the desk"
        description="Every System Manager who is signed in sees a pop-up the moment an alert is raised."
      />
      <FormControl
        v-model="form.attack_window_minutes"
        type="number"
        label="Attack pattern window (minutes)"
        description="Two or more different risky changes inside this window raise one Critical &quot;Possible attack in progress&quot; alert."
      />
    </section>

    <section class="flex flex-col gap-3">
      <h3 class="text-lg font-semibold text-ink-gray-9">What to watch</h3>
      <p class="text-p-sm text-ink-gray-6">
        Switching any of these off sends a Critical alert to every channel, in case it was not you.
      </p>
      <Switch v-for="t in toggles" :key="t.field" v-model="flags[t.field]" :label="t.label" :description="t.description" />
      <div class="grid gap-4 sm:grid-cols-2">
        <FormControl v-model="form.failed_login_threshold" type="number" label="Failed logins before an alert" />
        <FormControl v-model="form.failed_login_window" type="number" label="Within (minutes)" />
      </div>
      <FormControl
        v-model="form.privileged_roles"
        type="textarea"
        label="Privileged roles"
        description="One role per line. Granting any of these sends a Critical alert."
      />
    </section>

    <section class="flex flex-col gap-3">
      <h3 class="text-lg font-semibold text-ink-gray-9">App code</h3>
      <Switch
        v-model="flags.code_scan_frappe_apps"
        label="Also scan apps made by Frappe"
        description="ERPNext, HRMS and other Frappe apps are reviewed by Frappe's own security team, so they are skipped by default."
      />
    </section>

    <section class="flex flex-col gap-4">
      <h3 class="text-lg font-semibold text-ink-gray-9">Secret rotation</h3>
      <div class="grid gap-4 sm:grid-cols-2">
        <FormControl v-model="form.rotation_days" type="number" label="Rotate every (days)" />
        <FormControl
          v-model="form.rotate_if_unchanged_since"
          type="date"
          label="Flag secrets unchanged since"
          description="For example the date of a suspected breach. The breach checklist on the dashboard also counts from this date."
        />
      </div>
    </section>
  </div>
</template>

<script setup lang="ts">
import { reactive, ref, watch } from 'vue'
import { Button, FormControl, PageHeader, PageHeaderTitle, Switch, toast, useCall } from 'frappe-ui'
import { useAction } from '@/data/api'

const toggles = [
  { field: 'alert_on_new_user', label: 'New user created' },
  { field: 'alert_on_privileged_role', label: 'Privileged role granted' },
  { field: 'alert_on_api_key', label: 'API key or secret generated' },
  { field: 'alert_on_server_script', label: 'Server Script added or changed' },
  { field: 'alert_on_failed_logins', label: 'Burst of failed logins from one IP' },
  { field: 'alert_on_new_ip_login', label: 'Admin logs in from a new IP' },
  { field: 'alert_on_password_spraying', label: 'Failed logins on many accounts at once' },
  { field: 'alert_on_settings_change', label: 'Security settings weakened (2FA off, password policy relaxed, signup opened)' },
  { field: 'alert_on_integrations', label: 'Webhooks, OAuth clients, social login or LDAP added or changed' },
  { field: 'alert_on_client_script', label: 'Client Scripts or website JavaScript added or changed' },
  { field: 'alert_on_permissions', label: 'Guest or All given access to a DocType' },
  { field: 'alert_on_impersonation', label: 'A user is impersonated' },
  { field: 'alert_on_data_exfiltration', label: 'Bulk exports or bulk deletions' },
  { field: 'alert_on_risky_files', label: 'Public HTML, SVG, JavaScript or script files uploaded' },
  { field: 'alert_on_automation_burst', label: 'One user changing documents faster than a person can' },
  { field: 'alert_on_injection', label: 'Injection attempts on custom app methods (SQL, Python code, path tricks)' },
].map((t) => ({ ...t, description: '' }))
const allToggles = [...toggles, { field: 'show_desk_popups', label: '', description: '' }, { field: 'code_scan_frappe_apps', label: '', description: '' }]

const form = ref<any>(null)
const flags = reactive<Record<string, boolean>>({})

const settings = useCall<any>({ url: '/api/v2/method/frappe_defender.api.dashboard.get_settings_form', method: 'GET' })
watch(
  () => settings.data,
  (value) => {
    if (!value) return
    form.value = { ...value, telegram_bot_token: '' }
    for (const t of allToggles) flags[t.field] = !!value[t.field]
  },
  { immediate: true },
)

const save = useAction('api.dashboard.save_settings')
async function saveForm() {
  const values = { ...form.value }
  for (const t of allToggles) values[t.field] = flags[t.field] ? 1 : 0
  await save.submit({ values })
  await settings.reload()
  toast.success('Settings saved')
}

const test = useAction('api.dashboard.send_test_alert')
async function sendTest() {
  await test.submit()
  toast.success('Test alert sent to your channels')
}
</script>
