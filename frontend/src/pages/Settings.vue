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
      <FormControl
        v-model="form.slack_webhook_url"
        type="password"
        label="Slack webhook URL"
        :description="form.has_slack_webhook_url ? 'Saved. Type a new URL to replace it.' : 'Not set.'"
      />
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
      <h3 class="text-lg font-semibold text-ink-gray-9">What to watch</h3>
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

    <section class="flex flex-col gap-4">
      <h3 class="text-lg font-semibold text-ink-gray-9">Secret rotation</h3>
      <div class="grid gap-4 sm:grid-cols-2">
        <FormControl v-model="form.rotation_days" type="number" label="Rotate every (days)" />
        <FormControl
          v-model="form.rotate_if_unchanged_since"
          type="date"
          label="Flag secrets unchanged since"
          description="For example 2026-12-23, the Frappe Cloud incident."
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
].map((t) => ({ ...t, description: '' }))

const form = ref<any>(null)
const flags = reactive<Record<string, boolean>>({})

const settings = useCall<any>({ url: '/api/v2/method/watchtower.api.dashboard.get_settings_form', method: 'GET' })
watch(
  () => settings.data,
  (value) => {
    if (!value) return
    form.value = { ...value, slack_webhook_url: '', telegram_bot_token: '' }
    for (const t of toggles) flags[t.field] = !!value[t.field]
  },
  { immediate: true },
)

const save = useAction('api.dashboard.save_settings')
async function saveForm() {
  const values = { ...form.value }
  for (const t of toggles) values[t.field] = flags[t.field] ? 1 : 0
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
