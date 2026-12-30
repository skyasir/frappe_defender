<template>
  <section class="flex flex-col rounded-xl border border-outline-gray-2" :class="flush ? '' : 'gap-4 p-4'">
    <header v-if="title" class="flex items-start justify-between gap-3" :class="flush ? 'px-4 pt-4' : ''">
      <div class="flex min-w-0 flex-col gap-0.5">
        <h3 class="text-lg font-semibold text-ink-gray-9">{{ title }}</h3>
        <p v-if="sub" class="text-sm text-ink-gray-5">{{ sub }}</p>
      </div>
      <div class="flex shrink-0 items-center gap-2">
        <slot name="actions" />
        <Button v-if="to" label="View all" variant="ghost" icon-right="lucide-chevron-right" :route="to" />
      </div>
    </header>
    <div :class="flush ? 'px-2 pb-2 pt-2' : ''">
      <slot />
    </div>
  </section>
</template>

<script setup lang="ts">
import { Button } from 'frappe-ui'

defineProps<{ title?: string; sub?: string; to?: string; flush?: boolean }>()
</script>
