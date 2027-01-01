<!-- One finding, for deciding what to do now: who can reach it and what an attacker gets, the code
and the fix, and Block this method right there. Calls Watchtower logs arrive live. -->
<template>
  <PageHeader>
    <div class="flex min-w-0 items-center gap-1 text-lg">
      <router-link :to="{ name: 'Code' }" class="text-ink-gray-5 hover:text-ink-gray-7">App code</router-link>
      <span class="text-ink-gray-4">/</span>
      <span class="truncate font-semibold text-ink-gray-9">{{ rule.title || 'Finding' }}</span>
    </div>
    <div v-if="f" class="flex items-center gap-2">
      <Button
        v-if="f.status !== 'Fixed'"
        :label="f.status === 'Ignored' ? 'Reopen' : 'Ignore'"
        variant="ghost"
        @click="setStatus(f.status === 'Ignored' ? 'Open' : 'Ignored')"
      />
      <Button v-if="data.fix?.length" label="Copy fix" icon-left="lucide-copy" class="max-sm:hidden" @click="copyFix" />
      <template v-if="data.can_block">
        <Button v-if="!data.blocked" label="Block this method" icon-left="lucide-shield-ban" theme="red" variant="solid" @click="block" />
        <Button v-else label="Unblock" icon-left="lucide-shield-check" :loading="unblockCall.loading" @click="unblock" />
      </template>
    </div>
  </PageHeader>

  <div v-if="res.loading && !res.data" class="flex justify-center py-20">
    <LoadingIndicator class="size-6 text-ink-gray-5" />
  </div>
  <div v-else-if="!f" class="mx-auto max-w-xl p-10 text-center text-base text-ink-gray-6">
    This finding was not found. A scan may have removed it.
  </div>

  <div v-else class="mx-auto flex w-full max-w-4xl flex-col gap-5 p-5">
    <div class="flex flex-wrap items-center gap-2 text-sm text-ink-gray-6">
      <Badge :theme="severityTheme[f.severity]" :label="f.severity" />
      <Badge v-if="data.blocked" theme="green" label="Blocked" />
      <Badge v-if="f.status !== 'Open'" theme="gray" :label="f.status" />
      <span class="font-mono text-ink-gray-7">{{ f.path }}:{{ f.line }}</span>
      <span v-if="f.function">· {{ f.function }}()</span>
      <span>· {{ f.app }}</span>
      <span v-if="f.first_seen">· found {{ timeAgo(f.first_seen) }}</span>
    </div>

    <!-- Blocked: what happens now, and what it stopped -->
    <section v-if="data.blocked" class="flex flex-col gap-3 rounded-7 border border-outline-green-2 bg-surface-green-1 p-4">
      <div class="flex items-start gap-3">
        <span class="lucide-shield-check mt-0.5 size-5 shrink-0 text-ink-green-6" aria-hidden="true" />
        <div class="flex min-w-0 flex-col gap-1">
          <p class="text-base font-medium text-ink-gray-9">
            Blocked {{ timeAgo(data.blocked.blocked_on) }}. Calls now get 403 and raise an alert.
          </p>
          <p class="text-sm text-ink-gray-6">Deploy the fix below, then unblock. The next scan marks this finding Fixed.</p>
        </div>
      </div>
    </section>

    <!-- Who can reach it, and what they get -->
    <section class="grid gap-4 md:grid-cols-2">
      <div class="flex flex-col gap-2 rounded-7 border border-outline-gray-2 p-4">
        <p class="text-sm text-ink-gray-5">Who can reach it</p>
        <p class="flex items-center gap-2 text-base font-medium" :class="toneText[reach.tone]">
          <span class="size-4" :class="reach.icon" aria-hidden="true" /> {{ reach.label }}
        </p>
        <p class="text-sm text-ink-gray-6">{{ reach.note }}</p>
        <code v-if="data.endpoint" class="truncate rounded-4 bg-surface-gray-2 px-2 py-1 font-mono text-sm text-ink-gray-7">{{ data.endpoint }}</code>
      </div>
      <div class="flex flex-col gap-2 rounded-7 border border-outline-gray-2 p-4">
        <p class="text-sm text-ink-gray-5">What an attacker could do</p>
        <p class="text-base text-ink-gray-8">{{ data.impact }}</p>
        <p v-if="f.detail" class="text-sm text-ink-gray-6">{{ f.detail }}.</p>
      </div>
    </section>

    <!-- Calls Watchtower saw -->
    <section v-if="data.can_block" class="flex flex-col gap-2">
      <h2 class="flex items-center gap-2 text-lg font-semibold text-ink-gray-8">
        Calls Watchtower saw
        <span v-if="data.attempt_count" class="text-base font-normal text-ink-gray-5">{{ data.attempt_count }}</span>
      </h2>
      <p v-if="!attempts.length" class="flex items-center gap-2 text-sm text-ink-gray-5">
        <span class="size-2 animate-pulse rounded-full bg-surface-green-5" aria-hidden="true" />
        Watching {{ f.function }}() for attacks and blocked calls…
      </p>
      <div v-else class="flex flex-col divide-y divide-outline-gray-1 rounded-7 border border-outline-gray-2">
        <div
          v-for="a in attempts"
          :key="a.name"
          class="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2 text-sm transition-colors duration-700"
          :class="fresh.has(a.name) ? 'bg-surface-red-1' : ''"
        >
          <Tooltip :text="a.stopped ? 'Refused with 403' : 'Seen, not stopped'">
            <span class="size-4 shrink-0" :class="a.stopped ? 'lucide-ban text-ink-red-5' : 'lucide-syringe text-ink-amber-5'" aria-hidden="true" />
          </Tooltip>
          <span class="text-ink-gray-9">{{ a.signal || a.kind }}</span>
          <span class="text-ink-gray-6">{{ a.who || a.user || 'Signed-out visitor' }}</span>
          <span class="font-mono text-ink-gray-6">{{ a.ip_address }}</span>
          <span class="min-w-0 flex-1 truncate font-mono text-ink-gray-7" :title="a.payload">{{ a.payload }}</span>
          <span class="shrink-0 text-ink-gray-5">{{ timeAgo(a.creation) }}</span>
        </div>
      </div>
    </section>

    <!-- The code, with the line -->
    <section class="flex flex-col gap-2">
      <h2 class="text-lg font-semibold text-ink-gray-8">The code</h2>
      <div v-if="data.context?.length" class="overflow-x-auto rounded-7 bg-surface-gray-1 py-2 font-mono text-sm">
        <div v-for="l in data.context" :key="l.line" class="flex gap-4 px-4 py-0.5" :class="l.hit && 'bg-surface-red-1'">
          <span class="w-8 shrink-0 select-none text-right text-ink-gray-4">{{ l.line }}</span>
          <span class="whitespace-pre" :class="l.hit ? 'text-ink-red-6' : 'text-ink-gray-7'">{{ tabs(l.text) }}</span>
        </div>
      </div>
      <pre v-else class="overflow-x-auto rounded-7 bg-surface-gray-1 px-4 py-2 font-mono text-sm text-ink-gray-8">{{ f.snippet }}</pre>
      <p class="text-p-sm text-ink-gray-6">{{ rule.why }}</p>
    </section>

    <!-- The fix, as a diff, the way Frappe's guidelines say -->
    <section class="flex flex-col gap-2">
      <h2 class="text-lg font-semibold text-ink-gray-8">The fix</h2>
      <div v-if="data.guideline" class="flex items-start gap-3 rounded-7 bg-surface-gray-2 px-4 py-3">
        <span class="lucide-book-check mt-0.5 size-4 shrink-0 text-ink-gray-6" aria-hidden="true" />
        <div class="flex min-w-0 flex-1 flex-col gap-0.5">
          <span class="text-base text-ink-gray-9">Frappe guideline: {{ data.guideline.title }}</span>
          <span class="text-sm text-ink-gray-6">{{ data.guideline.text }}</span>
        </div>
        <a :href="data.guideline.source" target="_blank" rel="noopener" class="shrink-0 text-sm text-ink-gray-7 underline">Frappe's guide</a>
      </div>
      <div v-if="data.fix?.length" class="overflow-x-auto rounded-7 border border-outline-gray-2 py-2 font-mono text-sm">
        <div
          v-for="(l, i) in data.fix"
          :key="i"
          class="flex gap-3 px-4 py-0.5"
          :class="l.type === '-' ? 'bg-surface-red-1 text-ink-red-6' : l.type === '+' ? 'bg-surface-green-1 text-ink-green-6' : 'text-ink-gray-6'"
        >
          <span class="w-3 shrink-0 select-none">{{ l.type }}</span>
          <span class="whitespace-pre">{{ tabs(l.text) }}</span>
        </div>
      </div>
      <p class="text-p-sm text-ink-gray-6">{{ rule.fix }}</p>
    </section>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { Badge, Button, dialog, LoadingIndicator, PageHeader, toast, Tooltip } from 'frappe-ui'
import { useAction, useFinding } from '@/data/api'
import { reachInfo, severityTheme, timeAgo, toneText } from '@/data/format'
import { getSocket } from '@/data/socket'

const route = useRoute()
const res = useFinding(() => route.params.name as string)
const data = computed<any>(() => res.data || {})
const f = computed<any>(() => res.data?.finding)
const rule = computed<any>(() => res.data?.rule || {})
const reach = computed(() => reachInfo[f.value?.reach || 'none'] || reachInfo.none)
const tabs = (text: string) => text.replace(/\t/g, '    ')

// Calls to this method arrive over the socket as Watchtower logs them.
const attempts = ref<any[]>([])
const fresh = reactive(new Set<string>())
watch(
  () => res.data?.attempts,
  (v) => (attempts.value = [...(v || [])]),
  { immediate: true },
)
function onAttempt(a: any) {
  if (!f.value?.method || a.method !== f.value.method || attempts.value.some((x) => x.name === a.name)) return
  attempts.value.unshift(a)
  if (res.data) res.data.attempt_count = (res.data.attempt_count || 0) + 1
  fresh.add(a.name)
  window.setTimeout(() => fresh.delete(a.name), 2500)
  const fn = `${f.value.function}()`
  if (a.stopped) toast.error(`Stopped a call to ${fn} from ${a.ip_address || 'an unknown IP'}`)
  else toast.warning(`${a.signal} attempt on ${fn} from ${a.ip_address || 'an unknown IP'}`)
}
onMounted(() => getSocket().on('watchtower_attempt', onAttempt))
onBeforeUnmount(() => getSocket().off('watchtower_attempt', onAttempt))

const blockCall = useAction('code_scan.block_method')
const unblockCall = useAction('code_scan.unblock_method')
function block() {
  const fn = `${f.value.function}()`
  dialog.confirm({
    title: `Block ${fn}?`,
    message:
      'Every call to this method gets "403 Blocked by Watchtower" and raises an alert, until you unblock it. Anything on your site that uses it stops working too.',
    confirmLabel: 'Block method',
    theme: 'red',
    onConfirm: async () => {
      await blockCall.submit({ finding: f.value.name })
      await res.reload()
      toast.success(`${fn} is blocked`)
    },
  })
}
async function unblock() {
  await unblockCall.submit({ method: f.value.method })
  await res.reload()
  toast.success(`${f.value.function}() is open again`)
}

const statusCall = useAction('code_scan.set_status')
async function setStatus(status: string) {
  await statusCall.submit({ name: f.value.name, status })
  await res.reload()
  toast.success(status === 'Ignored' ? 'Finding ignored' : 'Finding reopened')
}

async function copyFix() {
  const lines = (data.value.fix || []).map((l: any) => `${l.type} ${l.text}`)
  await navigator.clipboard.writeText([`${f.value.app}/${f.value.path}:${f.value.line}`, ...lines, '', rule.value.fix].join('\n'))
  toast.success('Fix copied for your developer')
}
</script>
