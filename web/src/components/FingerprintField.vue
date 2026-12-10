<template>
  <span class="fp-inline">
    <code class="mono fp-text" :class="{ 'fp-short': short }" :title="value">{{ short ? value.slice(0, 23) : value }}</code>
    <button
      type="button"
      class="copy-btn"
      :aria-label="copied ? '已复制' : '复制'"
      @click.stop="onCopy"
    >
      <Check v-if="copied" :size="13" />
      <Copy v-else :size="13" />
    </button>
  </span>
</template>

<script setup lang="ts">
import { ref } from 'vue'
import { Check, Copy } from 'lucide-vue-next'
import { copyText } from '../api'

const props = defineProps<{
  value: string
  short?: boolean
}>()

const copied = ref(false)
async function onCopy() {
  if (await copyText(props.value)) {
    copied.value = true
    setTimeout(() => (copied.value = false), 1500)
  }
}
</script>

<style scoped>
.fp-inline {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  max-width: 100%;
  min-width: 0;
}

.fp-text {
  font-size: 12px;
  color: var(--text-secondary);
  min-width: 0;
  word-break: break-all;
  white-space: normal;
  line-height: 1.45;
}

.fp-short {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.copy-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 22px;
  height: 22px;
  flex-shrink: 0;
  border: none;
  border-radius: var(--radius-xs);
  background: transparent;
  color: var(--text-tertiary);
  cursor: pointer;
}

.copy-btn:hover {
  background: var(--bg-hover);
  color: var(--text-primary);
}
</style>
