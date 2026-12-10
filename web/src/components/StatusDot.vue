<template>
  <span class="status-dot-wrap">
    <span class="dot" :class="`dot-${tone}`" aria-hidden="true" />
    <span>{{ label }}</span>
  </span>
</template>

<script setup lang="ts">
defineProps<{
  tone: 'ok' | 'warn' | 'err' | 'muted' | 'info'
  label: string
}>()
</script>

<style scoped>
.status-dot-wrap {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  white-space: nowrap;
}

.dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  flex-shrink: 0;
}

.dot-ok {
  background: var(--status-ok);
}

.dot-warn {
  background: var(--status-warn);
}

.dot-err {
  background: var(--status-err);
}

.dot-info {
  background: var(--accent);
}

.dot-muted {
  background: var(--status-muted);
}
</style>
