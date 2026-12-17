<script setup lang="ts">
import { computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { NButton } from 'naive-ui'

const route = useRoute()
const router = useRouter()

const attemptedPath = computed(() => route.fullPath || '/')

function goHome() {
  router.replace('/dashboard')
}
</script>

<template>
  <div class="not-found" data-testid="not-found">
    <div class="nf-code" aria-hidden="true">404</div>
    <h2 class="nf-title">页面不存在</h2>
    <p class="nf-desc">
      没有找到 <span class="mono nf-path">{{ attemptedPath }}</span
      >，它可能已被下线或地址写错了。
    </p>
    <div class="nf-actions">
      <NButton type="primary" @click="goHome">返回安全总览</NButton>
      <NButton secondary @click="router.back()">回到上一页</NButton>
    </div>
  </div>
</template>

<style scoped>
.not-found {
  padding: 64px 16px;
  text-align: center;
}

.nf-code {
  font-size: clamp(56px, 9vw, 96px);
  font-weight: 800;
  line-height: 1;
  letter-spacing: -0.04em;
  color: var(--teal-bright);
  text-shadow: 0 0 32px rgba(45, 212, 191, 0.32);
}

.nf-title {
  margin: 14px 0 8px;
  font-size: 20px;
  font-weight: 700;
  color: var(--ink);
}

.nf-desc {
  margin: 0 auto 20px;
  max-width: 520px;
  color: var(--muted);
  font-size: 13px;
  line-height: 1.7;
}

.nf-path {
  color: var(--slate);
  word-break: break-all;
}

.nf-actions {
  display: flex;
  justify-content: center;
  gap: 12px;
  flex-wrap: wrap;
}
</style>
