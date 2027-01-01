<template>
  <PageHeader>
    <PageHeaderTitle title="App code" />
    <Button label="Scan code" icon-left="lucide-scan-line" variant="solid" @click="scan" />
  </PageHeader>
  <CodeScanDialog ref="scanDialog" :rules="code.data?.rules || {}" @done="scanned" />

  <div class="mx-auto flex w-full max-w-7xl flex-col gap-4 p-5">
    <p class="text-base text-ink-gray-6">
      Watchtower reads the Python in your custom apps and checks it against Frappe's own coding guidelines: the ORM
      instead of raw SQL, permission checks, type hints, no code run from requests and no secrets in the code. It runs
      after every deploy and alerts you when new code opens a hole.
      <span v-if="code.data" class="text-ink-gray-5">
        Scanned {{ code.data.scanned_on ? timeAgo(code.data.scanned_on) : 'never' }}:
        {{ code.data.apps.length ? code.data.apps.join(', ') : 'no custom apps' }}.
      </span>
    </p>

    <!-- The four numbers that say how exposed the site is, and what Watchtower is doing about it -->
    <div v-if="facts" class="grid grid-cols-2 gap-3 md:grid-cols-4">
      <div v-for="x in factTiles" :key="x.label" class="flex flex-col gap-1 rounded-7 border border-outline-gray-2 px-4 py-3">
        <span class="flex items-center gap-1.5 text-sm text-ink-gray-5">
          <span class="size-3.5" :class="x.icon" aria-hidden="true" />{{ x.label }}
        </span>
        <span class="text-2xl font-semibold tabular-nums" :class="x.value ? x.tone : 'text-ink-gray-9'">{{ x.value }}</span>
        <span class="text-sm text-ink-gray-5">{{ x.sub }}</span>
      </div>
    </div>

    <!-- Frappe's own coding guidelines, and whether the apps follow each one -->
    <section v-if="guidelines.length" class="flex flex-col gap-2">
      <div class="flex flex-wrap items-baseline justify-between gap-2">
        <h2 class="text-lg font-semibold text-ink-gray-8">Frappe coding guidelines</h2>
        <span class="text-sm text-ink-gray-5">
          {{ followed }} of {{ guidelines.length }} followed · every scan checks your apps against Frappe's security guidelines
        </span>
      </div>
      <div class="grid gap-2 md:grid-cols-2">
        <button
          v-for="g in guidelines"
          :key="g.id"
          class="flex items-start gap-3 rounded-7 border px-4 py-3 text-start transition-colors hover:bg-surface-gray-1"
          :class="guideline === g.id ? 'border-outline-gray-4 bg-surface-gray-1' : 'border-outline-gray-2'"
          :aria-pressed="guideline === g.id"
          @click="guideline = guideline === g.id ? '' : g.id"
        >
          <span
            class="mt-0.5 size-4 shrink-0"
            :class="!g.open ? 'lucide-circle-check text-ink-green-5' : g.serious ? 'lucide-circle-x text-ink-red-5' : 'lucide-circle-alert text-ink-amber-5'"
            aria-hidden="true"
          />
          <span class="flex min-w-0 flex-1 flex-col gap-0.5">
            <span class="text-base text-ink-gray-9">{{ g.title }}</span>
            <span class="text-sm text-ink-gray-5">{{ g.text }}</span>
          </span>
          <span class="shrink-0 text-sm" :class="!g.open ? 'text-ink-green-6' : g.serious ? 'text-ink-red-6' : 'text-ink-amber-6'">
            {{ g.open ? `${g.open} place${g.open === 1 ? '' : 's'}` : 'Followed' }}
          </span>
        </button>
      </div>
    </section>

    <div class="flex flex-wrap items-center gap-3">
      <TabButtons v-model="tab" :options="tabs" />
      <Button
        v-if="guideline"
        :label="`Only: ${guidelines.find((g) => g.id === guideline)?.title}`"
        icon-right="lucide-x"
        variant="subtle"
        @click="guideline = ''"
      />
    </div>

    <div v-if="code.loading && !code.data" class="flex justify-center py-16">
      <LoadingIndicator class="size-6 text-ink-gray-5" />
    </div>
    <div v-else-if="!groups.length" class="rounded-7 border border-outline-gray-2 p-10 text-center text-base text-ink-gray-6">
      {{ emptyText }}
    </div>

    <section v-for="g in groups" :key="g.app" class="flex flex-col gap-2">
      <h2 class="flex items-center gap-2 text-lg-medium text-ink-gray-8">
        <span class="lucide-package size-4 text-ink-gray-5" aria-hidden="true" />
        {{ g.app }}
        <span class="text-base text-ink-gray-5">{{ g.rows.length }}</span>
      </h2>
      <div class="flex flex-col divide-y divide-outline-gray-1 rounded-7 border border-outline-gray-2">
        <article v-for="f in g.rows" :key="f.name">
          <div class="flex items-center gap-2 px-4 py-3">
            <button
              class="flex size-6 shrink-0 items-center justify-center rounded-4 text-ink-gray-5 hover:bg-surface-gray-2"
              :aria-expanded="open.has(f.name)"
              :aria-label="open.has(f.name) ? 'Hide details' : 'Show details'"
              @click="toggle(f.name)"
            >
              <span class="lucide-chevron-right size-4 transition-transform" :class="open.has(f.name) && 'rotate-90'" aria-hidden="true" />
            </button>
            <router-link :to="{ name: 'CodeFinding', params: { name: f.name } }" class="group flex min-w-0 flex-1 items-center gap-3">
              <Badge class="w-16 shrink-0 justify-center" :theme="severityTheme[f.severity]" :label="f.severity" />
              <span class="min-w-0 flex-1">
                <span class="block truncate text-base text-ink-gray-9 group-hover:underline">{{ rule(f).title }}</span>
                <span class="block truncate text-sm text-ink-gray-5">
                  <span class="font-mono">{{ f.path }}:{{ f.line }}</span><span v-if="f.function"> · {{ f.function }}()</span>
                </span>
              </span>
              <Badge v-if="f.blocked" theme="green" label="Blocked" class="shrink-0" />
              <span
                v-if="f.reach && f.reach !== 'none'"
                class="flex shrink-0 items-center gap-1 text-sm max-md:hidden"
                :class="reachInfo[f.reach].tone === 'red' ? 'text-ink-red-5' : reachInfo[f.reach].tone === 'amber' ? 'text-ink-amber-5' : 'text-ink-gray-5'"
              >
                <span class="size-3.5" :class="reachInfo[f.reach].icon" aria-hidden="true" />{{ reachInfo[f.reach].short }}
              </span>
            </router-link>
            <span v-if="f.status === 'Fixed' && f.fixed_on" class="shrink-0 text-sm text-ink-gray-5">Fixed {{ timeAgo(f.fixed_on) }}</span>
            <Button
              v-else
              :label="f.status === 'Open' ? 'Ignore' : 'Reopen'"
              variant="ghost"
              @click="setStatus(f, f.status === 'Open' ? 'Ignored' : 'Open')"
            />
          </div>
          <div v-if="open.has(f.name)" class="flex flex-col gap-2 pb-4 pl-11 pr-4">
            <pre
              v-if="f.snippet"
              class="overflow-x-auto rounded-5 bg-surface-gray-2 px-3 py-2 font-mono text-sm text-ink-gray-8"
            >{{ f.snippet }}</pre>
            <p v-if="f.detail" class="text-p-sm text-ink-gray-6">{{ f.detail }}.</p>
            <p class="text-p-sm text-ink-gray-7"><span class="text-ink-gray-9">Why it matters: </span>{{ rule(f).why }}</p>
            <p class="text-p-sm text-ink-gray-7"><span class="text-ink-gray-9">How to fix: </span>{{ rule(f).fix }}</p>
            <router-link :to="{ name: 'CodeFinding', params: { name: f.name } }" class="self-start text-sm text-ink-gray-7 underline">
              See the code, the fix and who can reach it
            </router-link>
          </div>
        </article>
      </div>
    </section>
  </div>
</template>

<script setup lang="ts">
import { computed, inject, onMounted, reactive, ref, watch } from 'vue'
import { Badge, Button, LoadingIndicator, PageHeader, PageHeaderTitle, TabButtons, toast } from 'frappe-ui'
import CodeScanDialog from '@/components/CodeScanDialog.vue'
import { useAction, useCode } from '@/data/api'
import { reachInfo, severityTheme, timeAgo } from '@/data/format'

// The sidebar count reads the same list, so both update together.
const code = inject<ReturnType<typeof useCode>>('code') || useCode()
onMounted(() => code.reload())
const findings = computed<any[]>(() => code.data?.findings || [])
const rule = (f: any) => code.data?.rules?.[f.rule] || { title: f.rule, why: '', fix: '' }

const tab = ref('Open')
const guideline = ref('')
const guidelines = computed<any[]>(() => code.data?.guidelines || [])
const followed = computed(() => guidelines.value.filter((g) => !g.open).length)
// The worst finding starts open; the rest open on click.
const open = reactive(new Set<string>())
function toggle(name: string) {
  open.has(name) ? open.delete(name) : open.add(name)
}
watch(
  () => code.data,
  (d, before) => {
    const first = d?.findings?.find((f: any) => f.status === 'Open')
    if (first && !before) open.add(first.name)
  },
  { immediate: true },
)
const count = (status: string) => findings.value.filter((f) => f.status === status).length
const tabs = computed(() => ['Open', 'Ignored', 'Fixed'].map((s) => ({ label: `${s} (${count(s)})`, value: s })))
const groups = computed(() => {
  const byApp: Record<string, any[]> = {}
  const of = code.data?.guideline_of || {}
  for (const f of findings.value.filter((f) => f.status === tab.value && (!guideline.value || of[f.rule] === guideline.value)))
    (byApp[f.app] ||= []).push(f)
  return Object.entries(byApp).map(([app, rows]) => ({ app, rows }))
})
const emptyText = computed(() =>
  guideline.value && tab.value === 'Open'
    ? 'Your apps follow this guideline.'
    : tab.value === 'Open'
    ? 'Nothing risky found in your custom apps.'
    : tab.value === 'Ignored'
      ? 'No ignored findings.'
      : 'Findings you fix in the code show up here after the next scan.',
)

const facts = computed<any>(() => code.data?.facts)
const factTiles = computed(() => {
  const x = facts.value || {}
  return [
    { label: 'Open to the internet', icon: 'lucide-globe', value: x.open_to_internet || 0, tone: 'text-ink-red-6', sub: 'Risky methods anyone can call' },
    { label: 'Critical or High', icon: 'lucide-triangle-alert', value: x.serious || 0, tone: 'text-ink-red-6', sub: 'Open findings to fix first' },
    { label: 'Blocked', icon: 'lucide-shield-ban', value: x.blocked || 0, tone: 'text-ink-green-6', sub: 'Methods refused until fixed' },
    { label: 'Attacks seen', icon: 'lucide-syringe', value: x.attempts || 0, tone: 'text-ink-amber-6', sub: `${x.stopped || 0} stopped with 403` },
  ]
})

const scanDialog = ref<InstanceType<typeof CodeScanDialog> | null>(null)
function scan() {
  scanDialog.value?.start(count('Open'))
}
function scanned() {
  code.reload()
}

const statusCall = useAction('code_scan.set_status')
async function setStatus(f: any, status: string) {
  await statusCall.submit({ name: f.name, status })
  toast.success(status === 'Ignored' ? 'Finding ignored' : 'Finding reopened')
  await code.reload()
}
</script>
