<!-- The live code scan: each file appears as Watchtower reads it on the server, with how many API
methods it has and what it found. Files come over the realtime socket; the reply fills any gaps. -->
<template>
  <Dialog v-model:open="open" :title="finished ? 'Code scan done' : 'Reading your custom apps'" icon="lucide-file-search" size="xl" :dismissible="finished || !!error">
    <div class="flex flex-col gap-4">
      <div class="grid grid-cols-2 gap-2 sm:grid-cols-4">
        <div v-for="s in stats" :key="s.label" class="rounded-5 bg-surface-gray-2 px-3 py-2">
          <p class="text-xs text-ink-gray-5">{{ s.label }}</p>
          <p class="text-xl font-semibold tabular-nums" :class="s.red && s.value ? 'text-ink-red-6' : 'text-ink-gray-9'">{{ s.value }}</p>
        </div>
      </div>

      <p class="flex items-center gap-2 text-sm text-ink-gray-6">
        <span class="lucide-book-check size-4 shrink-0" aria-hidden="true" />
        Checking each file against Frappe's coding guidelines: ORM over raw SQL, permission checks, type hints and more.
      </p>

      <ol ref="list" class="flex max-h-80 flex-col overflow-y-auto font-mono text-sm" aria-live="polite">
        <li v-for="r in shown" :key="r.index" class="flex flex-col gap-1 border-b border-outline-gray-1 py-2 last:border-b-0">
          <span class="flex items-center gap-2">
            <span
              class="size-4 shrink-0"
              :class="r.findings.length ? 'lucide-file-warning text-ink-red-5' : 'lucide-file-check text-ink-green-5'"
              aria-hidden="true"
            />
            <span class="min-w-0 flex-1 truncate text-ink-gray-8">{{ r.path }}</span>
            <span v-if="r.methods" class="shrink-0 font-sans text-ink-gray-5">{{ r.methods }} API method{{ r.methods === 1 ? '' : 's' }}</span>
          </span>
          <span v-for="(f, i) in r.findings" :key="i" class="ml-6 flex items-center gap-2 font-sans">
            <Badge :theme="severityTheme[f.severity]" :label="f.severity" />
            <span class="truncate text-ink-gray-7">{{ rules[f.rule]?.title || f.rule }}, line {{ f.line }}<span v-if="f.function"> in {{ f.function }}()</span></span>
          </span>
        </li>
        <li v-if="!finished && !error" class="flex items-center gap-2 py-2 font-sans text-ink-gray-5">
          <LoadingIndicator class="size-3.5" /> {{ shown.length ? 'Reading the next file…' : 'Starting the scan…' }}
        </li>
      </ol>

      <div v-if="finished && result" class="flex flex-col gap-3 rounded-5 bg-surface-gray-2 px-4 py-3">
        <p class="text-base text-ink-gray-8">{{ summary }}</p>
        <ul v-if="result.guidelines?.length" class="grid gap-x-4 gap-y-1 sm:grid-cols-2">
          <li v-for="g in result.guidelines" :key="g.id" class="flex items-center gap-2 text-sm">
            <span
              class="size-3.5 shrink-0"
              :class="!g.open ? 'lucide-circle-check text-ink-green-5' : g.serious ? 'lucide-circle-x text-ink-red-5' : 'lucide-circle-alert text-ink-amber-5'"
              aria-hidden="true"
            />
            <span class="min-w-0 flex-1 truncate text-ink-gray-8">{{ g.title }}</span>
            <span class="shrink-0 text-ink-gray-5">{{ g.open ? g.open : '✓' }}</span>
          </li>
        </ul>
      </div>
      <ErrorMessage v-if="error" :message="error" />
    </div>
    <template #actions="{ close }">
      <div class="flex justify-end">
        <Button :label="finished || error ? 'See findings' : 'Reading…'" variant="solid" :disabled="!finished && !error" @click="close" />
      </div>
    </template>
  </Dialog>
</template>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref } from 'vue'
import { Badge, Button, Dialog, ErrorMessage, LoadingIndicator } from 'frappe-ui'
import { useAction } from '@/data/api'
import { severityTheme } from '@/data/format'
import { getSocket, whenConnected } from '@/data/socket'

type Found = { rule: string; severity: string; line: number; function: string }
type File = { index: number; app: string; path: string; methods: number; findings: Found[] }

const props = defineProps<{ rules: Record<string, any> }>()
const emit = defineEmits<{ done: [result: any] }>()
const open = ref(false)
const list = ref<HTMLElement | null>(null)

// Files arrive in bursts; they are shown one at a time so the eye can follow, faster when many wait.
const queue: File[] = []
const shown = ref<File[]>([])
const seen = new Set<number>()
const result = ref<any>(null)
const error = ref('')
const before = ref(0)
const taken = ref(0)
let timer: number | undefined

const finished = computed(() => !!result.value && shown.value.length === taken.value)
const stats = computed(() => {
  const r = result.value
  const found = shown.value.flatMap((f) => f.findings)
  return [
    { label: 'Files read', value: r && finished.value ? r.files : shown.value.length },
    { label: 'API methods', value: r && finished.value ? r.methods : shown.value.reduce((s, f) => s + f.methods, 0) },
    { label: 'Critical', value: found.filter((f) => f.severity === 'Critical').length, red: true },
    { label: 'High', value: found.filter((f) => f.severity === 'High').length, red: true },
  ]
})
const summary = computed(() => {
  const r = result.value
  const apps = r.apps?.length ? r.apps.join(', ') : 'no custom apps'
  const change = r.open - before.value
  const news = change > 0 ? `${change} new since the last scan.` : change < 0 ? `${-change} fewer than before.` : 'Nothing new since the last scan.'
  return `Read ${r.files} files and ${r.methods} API methods in ${apps}. ${r.open} open finding${r.open === 1 ? '' : 's'}. ${news}`
})

function take(file: File) {
  if (seen.has(file.index)) return
  seen.add(file.index)
  taken.value++
  queue.push(file)
  queue.sort((a, b) => a.index - b.index)
  pump()
}
function pump() {
  if (timer || !queue.length) return
  const pace = queue.length > 40 ? 15 : queue.length > 10 ? 50 : 120
  timer = window.setTimeout(async () => {
    timer = undefined
    const next = queue.shift()
    if (next) shown.value.push(next)
    await nextTick()
    list.value?.scrollTo({ top: list.value.scrollHeight })
    if (queue.length) pump()
    else if (result.value) emit('done', result.value)
  }, pace)
}

const scan = useAction<any>('code_scan.scan_code_live')
const onFile = (file: File) => take(file)

async function start(openBefore = 0) {
  queue.length = 0
  shown.value = []
  seen.clear()
  taken.value = 0
  result.value = null
  error.value = ''
  before.value = openBefore
  open.value = true
  const socket = getSocket()
  socket.on('watchtower_code_scan', onFile)
  await whenConnected()
  try {
    const res = await scan.submit()
    // Without the socket only files with findings come back; that is enough to show what matters.
    for (const file of res.files_with_findings || []) take(file)
    result.value = res
    if (!queue.length && !timer) emit('done', res)
  } catch (e: any) {
    error.value = e?.messages?.[0] || e?.message || 'The scan could not run.'
  } finally {
    socket.off('watchtower_code_scan', onFile)
  }
}

const rules = computed(() => props.rules || {})
onBeforeUnmount(() => window.clearTimeout(timer))
defineExpose({ start })
</script>
