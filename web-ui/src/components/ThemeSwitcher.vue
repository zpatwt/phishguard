<script setup lang="ts">
import { THEME_OPTIONS, useThemeStore } from '../stores/theme'

const { surface = 'dark' } = defineProps<{
  surface?: 'dark' | 'light'
}>()

const themeStore = useThemeStore()
</script>

<template>
  <div class="theme-switcher" :class="`on-${surface}`" role="group" aria-label="切换界面主题">
    <button
      v-for="opt in THEME_OPTIONS"
      :key="opt.id"
      type="button"
      class="ts-btn"
      :class="{ 'is-active': themeStore.current === opt.id }"
      :title="opt.name"
      @click="themeStore.setTheme(opt.id)"
    >
      {{ opt.shortLabel }}
    </button>
  </div>
</template>

<style scoped>
.theme-switcher {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  padding: 3px;
  border-radius: 10px;
}

.theme-switcher.on-dark {
  background: rgba(255, 255, 255, 0.06);
  border: 1px solid rgba(255, 255, 255, 0.1);
}

.theme-switcher.on-light {
  background: var(--surface-subtle, #f1f5f9);
  border: 1px solid var(--line, #d4dfe4);
}

.ts-btn {
  border: none;
  background: transparent;
  padding: 4px 9px;
  border-radius: 7px;
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
  transition: background-color 0.15s ease, color 0.15s ease;
}

.on-dark .ts-btn {
  color: #9cb5bc;
}

.on-dark .ts-btn:hover {
  color: #ffffff;
}

.on-dark .ts-btn.is-active {
  background: var(--teal, #0f766e);
  color: var(--on-accent, #ffffff);
}

.on-light .ts-btn {
  color: var(--muted, #5f7178);
}

.on-light .ts-btn:hover {
  color: var(--ink, #0e171a);
}

.on-light .ts-btn.is-active {
  background: var(--ink, #0e171a);
  color: var(--surface, #ffffff);
}
</style>
