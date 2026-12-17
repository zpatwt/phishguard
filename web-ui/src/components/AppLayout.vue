<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { NButton } from 'naive-ui'
import { useAuthStore } from '../stores/auth'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

interface NavItem {
  path: string
  label: string
  icon: 'dashboard' | 'alerts' | 'rules' | 'audit' | 'evaluation'
}

const navItems = computed<NavItem[]>(() => {
  const items: NavItem[] = [
    { path: '/dashboard', label: '安全总览', icon: 'dashboard' },
    { path: '/alerts', label: '可疑告警', icon: 'alerts' },
    {
      path: '/rules',
      label: auth.role === 'employee' ? '我的设备' : '规则与设备',
      icon: 'rules',
    },
    { path: '/evaluation', label: '评测与覆盖', icon: 'evaluation' },
  ]
  if (auth.role === 'auditor') {
    items.push({ path: '/audit', label: '审计日志', icon: 'audit' })
  }
  return items
})

const initials = computed(() =>
  (auth.user?.display_name || auth.user?.username || '?').slice(0, 1).toUpperCase()
)

const navRef = ref<HTMLElement | null>(null)
const linkRefs = ref<Record<string, HTMLElement>>({})
const clipPath = shallowRef('inset(0 100% 0 0 round 9px)')
const hasClip = shallowRef(false)
let ro: ResizeObserver | null = null

function setLinkRef(path: string, el: any) {
  const dom = el?.$el || el
  if (dom instanceof HTMLElement) {
    linkRefs.value[path] = dom
  }
}

function updateClip() {
  const nav = navRef.value
  const activeItem = navItems.value.find((n) => route.path.startsWith(n.path))
  const target = activeItem ? linkRefs.value[activeItem.path] : null
  if (!nav || !target || nav.clientWidth === 0) {
    hasClip.value = false
    return
  }
  const innerWidth = nav.clientWidth - 8
  if (innerWidth <= 0) {
    hasClip.value = false
    return
  }
  const leftPx = Math.max(0, target.offsetLeft - 4)
  const rightPx = Math.max(0, innerWidth - (leftPx + target.offsetWidth))
  const leftPct = (leftPx / innerWidth) * 100
  const rightPct = (rightPx / innerWidth) * 100
  clipPath.value = `inset(0 ${rightPct.toFixed(2)}% 0 ${leftPct.toFixed(2)}% round 9px)`
  hasClip.value = true
}

watch(
  [() => route.path, navItems],
  () => {
    nextTick(updateClip)
  },
  { flush: 'post' }
)

onMounted(() => {
  nextTick(updateClip)
  if (typeof ResizeObserver !== 'undefined' && navRef.value) {
    ro = new ResizeObserver(updateClip)
    ro.observe(navRef.value)
  }
})

onBeforeUnmount(() => {
  ro?.disconnect()
})

function logout() {
  auth.logout()
  router.replace('/login')
}
</script>

<template>
  <div class="shell">
    <div class="dock-wrap">
      <header class="dock">
        <div class="dock-brand">
          <div class="brand-mark" aria-hidden="true">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none">
              <path
                d="M12 2.8L20 6.2V12.1C20 17.2 16.6 21.3 12 22.8C7.4 21.3 4 17.2 4 12.1V6.2L12 2.8Z"
                fill="rgba(20,184,166,0.2)"
                stroke="#5EEAD4"
                stroke-width="1.7"
              />
              <path
                d="M14.2 8.2V13.6C14.2 15.1 13 16.2 11.5 16.2C10.1 16.2 9 15.1 9 13.7"
                stroke="#FB7185"
                stroke-width="1.8"
                stroke-linecap="round"
              />
              <path d="M8 16L16.2 9.4" stroke="#5EEAD4" stroke-width="1.9" stroke-linecap="round" />
            </svg>
          </div>
          <div>
            <div class="brand-title">PhishGuard</div>
            <div class="brand-sub">斩钩盾 · 邮箱反钓鱼控制台</div>
          </div>
        </div>

        <nav ref="navRef" class="dock-nav" aria-label="主导航">
          <router-link
            v-for="item in navItems"
            :key="item.path"
            :ref="(el) => setLinkRef(item.path, el)"
            :to="item.path"
            class="nav-link"
            :class="{
              'is-fallback-active': !hasClip && route.path.startsWith(item.path),
            }"
          >
            <svg v-if="item.icon === 'dashboard'" class="nav-icon" viewBox="0 0 20 20" fill="none">
              <polygon
                points="10,2.5 17.2,7.6 14.5,16.2 5.5,16.2 2.8,7.6"
                stroke="currentColor"
                stroke-width="1.6"
                stroke-linejoin="round"
              />
              <circle cx="10" cy="10.2" r="2" fill="currentColor" />
            </svg>
            <svg v-else-if="item.icon === 'alerts'" class="nav-icon" viewBox="0 0 20 20" fill="none">
              <path
                d="M10 3.2L17.5 16.2H2.5L10 3.2Z"
                stroke="currentColor"
                stroke-width="1.6"
                stroke-linejoin="round"
              />
              <path d="M10 8V11.8" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" />
              <circle cx="10" cy="14" r="0.9" fill="currentColor" />
            </svg>
            <svg v-else-if="item.icon === 'rules'" class="nav-icon" viewBox="0 0 20 20" fill="none">
              <path
                d="M4 5.5H16M4 10H16M4 14.5H10.5"
                stroke="currentColor"
                stroke-width="1.6"
                stroke-linecap="round"
              />
              <circle cx="14.5" cy="14.5" r="2.2" stroke="currentColor" stroke-width="1.6" />
            </svg>
            <svg v-else-if="item.icon === 'evaluation'" class="nav-icon" viewBox="0 0 20 20" fill="none">
              <rect x="3" y="11" width="3.2" height="6" rx="1" stroke="currentColor" stroke-width="1.6" />
              <rect x="8.4" y="7.4" width="3.2" height="9.6" rx="1" stroke="currentColor" stroke-width="1.6" />
              <rect x="13.8" y="3.4" width="3.2" height="13.6" rx="1" stroke="currentColor" stroke-width="1.6" />
            </svg>
            <svg v-else class="nav-icon" viewBox="0 0 20 20" fill="none">
              <path
                d="M6.5 8.5V6.5C6.5 4.6 8.1 3 10 3C11.9 3 13.5 4.6 13.5 6.5V8.5"
                stroke="currentColor"
                stroke-width="1.6"
                stroke-linecap="round"
              />
              <rect x="4" y="8.5" width="12" height="8.5" rx="2" stroke="currentColor" stroke-width="1.6" />
              <circle cx="10" cy="12.7" r="1" fill="currentColor" />
            </svg>
            <span>{{ item.label }}</span>
          </router-link>

          <!-- Emil Kowalski clip-path duplicated active tab layer for seamless gliding color transition -->
          <div
            v-show="hasClip"
            class="dock-nav-overlay"
            :style="{ clipPath }"
            aria-hidden="true"
          >
            <div
              v-for="item in navItems"
              :key="`ov-${item.path}`"
              class="nav-link is-overlay"
            >
              <svg v-if="item.icon === 'dashboard'" class="nav-icon" viewBox="0 0 20 20" fill="none">
                <polygon
                  points="10,2.5 17.2,7.6 14.5,16.2 5.5,16.2 2.8,7.6"
                  stroke="currentColor"
                  stroke-width="1.6"
                  stroke-linejoin="round"
                />
                <circle cx="10" cy="10.2" r="2" fill="currentColor" />
              </svg>
              <svg v-else-if="item.icon === 'alerts'" class="nav-icon" viewBox="0 0 20 20" fill="none">
                <path
                  d="M10 3.2L17.5 16.2H2.5L10 3.2Z"
                  stroke="currentColor"
                  stroke-width="1.6"
                  stroke-linejoin="round"
                />
                <path d="M10 8V11.8" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" />
                <circle cx="10" cy="14" r="0.9" fill="currentColor" />
              </svg>
              <svg v-else-if="item.icon === 'rules'" class="nav-icon" viewBox="0 0 20 20" fill="none">
                <path
                  d="M4 5.5H16M4 10H16M4 14.5H10.5"
                  stroke="currentColor"
                  stroke-width="1.6"
                  stroke-linecap="round"
                />
                <circle cx="14.5" cy="14.5" r="2.2" stroke="currentColor" stroke-width="1.6" />
              </svg>
              <svg v-else-if="item.icon === 'evaluation'" class="nav-icon" viewBox="0 0 20 20" fill="none">
                <rect x="3" y="11" width="3.2" height="6" rx="1" stroke="currentColor" stroke-width="1.6" />
                <rect x="8.4" y="7.4" width="3.2" height="9.6" rx="1" stroke="currentColor" stroke-width="1.6" />
                <rect x="13.8" y="3.4" width="3.2" height="13.6" rx="1" stroke="currentColor" stroke-width="1.6" />
              </svg>
              <svg v-else class="nav-icon" viewBox="0 0 20 20" fill="none">
                <path
                  d="M6.5 8.5V6.5C6.5 4.6 8.1 3 10 3C11.9 3 13.5 4.6 13.5 6.5V8.5"
                  stroke="currentColor"
                  stroke-width="1.6"
                  stroke-linecap="round"
                />
                <rect x="4" y="8.5" width="12" height="8.5" rx="2" stroke="currentColor" stroke-width="1.6" />
                <circle cx="10" cy="12.7" r="1" fill="currentColor" />
              </svg>
              <span>{{ item.label }}</span>
            </div>
          </div>
        </nav>

        <div class="dock-right">
          <div class="egress-badge" title="所有上报载荷经过 L1 Schema + L2 模板 + L3 敏感词三层出站门禁">
            <span class="egress-dot"></span>
            <span>原文不离端</span>
          </div>
          <div class="user-pill">
            <div class="avatar">{{ initials }}</div>
            <span class="role-chip">{{ auth.roleLabel }}</span>
            <span class="user-name-text">{{ auth.user?.display_name || auth.user?.username }}</span>
          </div>
          <NButton size="small" quaternary style="color: #cbd5e1" @click="logout">退出</NButton>
        </div>
      </header>
    </div>

    <main class="content">
      <router-view v-slot="{ Component }">
        <Transition name="pg-view" mode="out-in">
          <component :is="Component" />
        </Transition>
      </router-view>
    </main>

    <footer class="page-footer">
      <span>PhishGuard 斩钩盾 · 原文不离端 · 低危不露域 · 白盒 21 条规则 · 防篡改哈希链</span>
      <span class="mono">Hook-Breaker Security Console</span>
    </footer>
  </div>
</template>
