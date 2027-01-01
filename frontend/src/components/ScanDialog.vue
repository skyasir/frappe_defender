<!-- The live scan: each check appears as Frappe Defender finishes it on the server, then the new score. -->
<template>
  <Dialog v-model:open="open" :title="finished ? 'Scan done' : `Scanning ${boot.site}`" icon="lucide-scan-line" size="xl" :dismissible="finished || !!error">
    <div class="flex flex-col gap-4">
      <!-- Progress -->
      <div class="flex flex-col gap-2">
        <div class="h-2 overflow-hidden rounded-full bg-surface-gray-3">
          <div class="h-full rounded-full transition-all duration-200" :class="finished ? 'bg-surface-green-5' : 'bg-surface-gray-7'" :style="{ width: `${percent}%` }" />
        </div>
        <div class="flex items-center justify-between gap-3 text-sm text-ink-gray-6">
          <span class="flex min-w-0 items-center gap-2">
            <LoadingIndicator v-if="!finished && !error" class="size-3.5 shrink-0" />
            <span class="truncate">{{ statusLine }}</span>
          </span>
          <span class="shrink-0 font-mono">{{ shown.length }} / {{ total || '…' }}</span>
        </div>
      </div>

      <!-- Each step, as it finishes -->
      <ol ref="list" class="flex max-h-80 flex-col overflow-y-auto" aria-live="polite">
        <li v-for="s in shown" :key="s.index" class="flex items-start gap-3 border-b border-outline-gray-1 py-2 last:border-b-0">
          <span class="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full" :class="statusTile[s.status]">
            <span class="size-3.5" :class="statusIcon[s.status]" aria-hidden="true" />
          </span>
          <div class="flex min-w-0 flex-1 flex-col">
            <span class="text-base text-ink-gray-9">{{ s.label }}</span>
            <span class="truncate text-sm text-ink-gray-5" :title="s.detail">{{ s.category }} · {{ s.detail }}</span>
          </div>
        </li>
      </ol>

      <!-- The result -->
      <div v-if="finished && result" class="flex flex-wrap items-center gap-4 rounded-7 bg-surface-gray-2 px-4 py-3">
        <span class="text-3xl font-semibold text-ink-gray-9">{{ result.score }}%</span>
        <div class="flex min-w-0 flex-1 flex-col gap-1">
          <div class="flex flex-wrap items-center gap-2">
            <Badge :theme="ratingTheme[result.rating]" :label="result.rating" />
            <span v-if="delta !== null" class="text-sm" :class="delta > 0 ? 'text-ink-green-6' : delta < 0 ? 'text-ink-red-5' : 'text-ink-gray-6'">
              {{ delta > 0 ? `Up ${delta}` : delta < 0 ? `Down ${-delta}` : 'No change' }}{{ delta ? ` point${Math.abs(delta) === 1 ? '' : 's'}` : '' }} since the last scan
            </span>
          </div>
          <span class="text-sm text-ink-gray-6">{{ result.passed }} pass · {{ result.warnings }} need a look · {{ result.failed }} fail</span>
        </div>
      </div>
      <ErrorMessage v-if="error" :message="error" />
    </div>

    <template #actions="{ close }">
      <div class="flex justify-end gap-2">
        <Button v-if="finished && result && (result.failed || result.warnings)" label="See security checks" @click="seeChecks(close)" />
        <Button :label="finished || error ? 'Done' : 'Scanning…'" variant="solid" :disabled="!finished && !error" @click="close" />
      </div>
    </template>
  </Dialog>
</template>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref } from 'vue'
import { useRouter } from 'vue-router'
import { Badge, Button, Dialog, ErrorMessage, LoadingIndicator } from 'frappe-ui'
import { boot, useAction } from '@/data/api'
import { ratingTheme, statusIcon, statusTile } from '@/data/format'
import { getSocket, whenConnected } from '@/data/socket'

type Step = { index: number; kind: string; total?: number; label?: string; category?: string; status?: string; detail?: string }

const emit = defineEmits<{ done: [result: any] }>()
const router = useRouter()
const open = ref(false)
const list = ref<HTMLElement | null>(null)

// Steps arrive from the socket in bursts; they are shown one at a time, in order, so the eye can follow.
const PACE_MS = 110
const queue = ref<Step[]>([])
const shown = ref<Step[]>([])
const seen = new Set<number>()
const total = ref(0)
const result = ref<any>(null)
const error = ref('')
let timer: number | undefined

const finished = computed(() => !!result.value && queue.value.length === 0)
const percent = computed(() => (finished.value ? 100 : total.value ? (shown.value.length / total.value) * 100 : 0))
const delta = computed(() => (result.value?.previous_score == null ? null : result.value.score - result.value.previous_score))
const statusLine = computed(() => {
  if (error.value) return 'The scan stopped'
  if (finished.value) return 'Every check has run'
  return shown.value.length ? 'Checking the next setting…' : 'Starting the scan…'
})

function take(step: Step) {
  if (seen.has(step.index)) return
  seen.add(step.index)
  if (step.kind === 'start') total.value = step.total || 0
  else queue.value.push(step)
  queue.value.sort((a, b) => a.index - b.index)
  pump()
}
function pump() {
  if (timer || !queue.value.length) return
  timer = window.setTimeout(async () => {
    timer = undefined
    const next = queue.value.shift()
    if (next) shown.value.push(next)
    await nextTick()
    list.value?.scrollTo({ top: list.value.scrollHeight, behavior: 'smooth' })
    if (queue.value.length) pump()
    else if (result.value) emit('done', result.value)
  }, PACE_MS)
}

const scan = useAction<any>('tasks.scan_live')
const onStep = (step: Step) => take(step)

async function start() {
  queue.value = []
  shown.value = []
  seen.clear()
  total.value = 0
  result.value = null
  error.value = ''
  open.value = true
  const socket = getSocket()
  socket.on('frappe_defender_scan', onStep)
  await whenConnected()
  try {
    const res = await scan.submit()
    // Anything the socket did not bring comes from the reply.
    for (const step of res.steps || []) take(step)
    result.value = res
    if (!queue.value.length && !timer) emit('done', res)
  } catch (e: any) {
    error.value = e?.messages?.[0] || e?.message || 'The scan could not run.'
  } finally {
    socket.off('frappe_defender_scan', onStep)
  }
}

function seeChecks(close: () => void) {
  close()
  router.push({ name: 'Checks' })
}

onBeforeUnmount(() => window.clearTimeout(timer))
defineExpose({ start })
</script>
