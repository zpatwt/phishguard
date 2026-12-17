<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, shallowRef } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { NButton, NForm, NFormItem, NInput } from 'naive-ui'
import { useAuthStore } from '../stores/auth'

interface DimSpec {
  key: string
  name: string
  rules: string
  floor: string
  summary: string
  polygon: string
  activePt: [number, number]
}

const DIMENSIONS: DimSpec[] = [
  {
    key: 'identity_auth',
    name: '身份与认证',
    rules: 'R-AUTH-001 ~ 005（5 条）',
    floor: '无底线，权重累加',
    summary: '检测 Reply-To 不一致、SPF/DKIM/DMARC 失败、头部冲突与新近域名。',
    polygon: '90,22 142,72 118,128 64,122 44,70',
    activePt: [90, 22],
  },
  {
    key: 'lookalike_domain',
    name: '形近仿冒域名',
    rules: 'R-DOM-001 ~ 003（3 条）',
    floor: 'TR39 同形字折叠 · 权重 30~45',
    summary: '识别西里尔/Unicode 同形字伪造、受保护域编辑距离仿冒与多级子域欺骗。',
    polygon: '90,40 156,64 122,126 60,122 40,70',
    activePt: [156, 64],
  },
  {
    key: 'phishing_url',
    name: '链接与 HTML 欺骗',
    rules: 'R-URL-001 ~ 005（5 条）',
    floor: 'HTML 隐藏域与短链跳转',
    summary: '提取短链跳转、IP 直连、锚文本域名错配与隐藏表单提交目标。',
    polygon: '90,42 138,72 133,140 58,120 42,72',
    activePt: [133, 140],
  },
  {
    key: 'attachment_magic',
    name: '附件魔数家族',
    rules: 'R-ATT-001 ~ 005（5 条）',
    floor: '魔数伪装底线 80 / ZIP 底线 65',
    summary: '校验文件魔数与声明后缀不符、双后缀伪装、控制字符及压缩包可疑脚本。',
    polygon: '90,42 138,72 118,126 47,140 40,72',
    activePt: [47, 140],
  },
  {
    key: 'blacklist_bait',
    name: '黑名单与诱饵内容',
    rules: 'R-BL-001~002 · R-BAIT-001（3 条）',
    floor: '命中黑名单 · 底线 85',
    summary: '匹配组织拉黑发件域/附件 SHA256 与紧急汇款、账号冻结等诱饵语义特征。',
    polygon: '90,38 140,70 120,126 58,122 24,64',
    activePt: [24, 64],
  },
]

const auth = useAuthStore()
const router = useRouter()
const route = useRoute()

const username = shallowRef('')
const password = shallowRef('')
const loading = shallowRef(false)
const error = shallowRef('')
const activeDimKey = shallowRef(DIMENSIONS[1].key)
const meshCanvas = ref<HTMLCanvasElement | null>(null)
let animFrame = 0

const activeDim = computed(
  () => DIMENSIONS.find((d) => d.key === activeDimKey.value) || DIMENSIONS[0]
)

function initMesh() {
  const canvas = meshCanvas.value
  if (!canvas) return
  const ctx = canvas.getContext('2d')
  if (!ctx) return

  const reduceMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
  let w = 0
  let h = 0
  const pointer = { x: -9999, y: -9999 }
  const nodes: { x: number; y: number; vx: number; vy: number; r: number; hot: boolean }[] = []

  function resize() {
    if (!canvas) return
    const dpr = Math.min(window.devicePixelRatio || 1, 2)
    w = canvas.clientWidth
    h = canvas.clientHeight
    canvas.width = w * dpr
    canvas.height = h * dpr
    ctx!.setTransform(dpr, 0, 0, dpr, 0, 0)
  }

  function onPointerMove(e: PointerEvent) {
    pointer.x = e.clientX
    pointer.y = e.clientY
  }

  resize()
  const count = 48
  for (let i = 0; i < count; i++) {
    nodes.push({
      x: Math.random() * (w || 1200),
      y: Math.random() * (h || 800),
      vx: (Math.random() - 0.5) * 0.45,
      vy: (Math.random() - 0.5) * 0.45,
      r: i % 7 === 0 ? 2.5 : 1.5,
      hot: i % 9 === 0,
    })
  }

  function draw() {
    if (!ctx) return
    ctx.clearRect(0, 0, w, h)
    for (let i = 0; i < nodes.length; i++) {
      const a = nodes[i]
      if (!reduceMotion) {
        a.x += a.vx
        a.y += a.vy
        if (a.x < 0 || a.x > w) a.vx *= -1
        if (a.y < 0 || a.y > h) a.vy *= -1
      }
      // Subtle cursor constellation link
      const mdx = a.x - pointer.x
      const mdy = a.y - pointer.y
      const mdist = Math.hypot(mdx, mdy)
      if (mdist < 170) {
        const mAlpha = (1 - mdist / 170) * 0.36
        ctx.strokeStyle = `rgba(94, 234, 212, ${mAlpha})`
        ctx.lineWidth = 1.1
        ctx.beginPath()
        ctx.moveTo(a.x, a.y)
        ctx.lineTo(pointer.x, pointer.y)
        ctx.stroke()
      }
      for (let j = i + 1; j < nodes.length; j++) {
        const b = nodes[j]
        const dx = a.x - b.x
        const dy = a.y - b.y
        const dist = Math.hypot(dx, dy)
        if (dist < 150) {
          const alpha = (1 - dist / 150) * 0.24
          ctx.strokeStyle = a.hot || b.hot
            ? `rgba(251, 113, 133, ${alpha * 0.78})`
            : `rgba(45, 212, 191, ${alpha})`
          ctx.lineWidth = 1
          ctx.beginPath()
          ctx.moveTo(a.x, a.y)
          ctx.lineTo(b.x, b.y)
          ctx.stroke()
        }
      }
      ctx.fillStyle = a.hot ? 'rgba(251, 113, 133, 0.78)' : 'rgba(94, 234, 212, 0.75)'
      ctx.beginPath()
      ctx.arc(a.x, a.y, a.r, 0, Math.PI * 2)
      ctx.fill()
    }
    if (!reduceMotion) {
      animFrame = requestAnimationFrame(draw)
    }
  }

  window.addEventListener('resize', resize)
  window.addEventListener('pointermove', onPointerMove, { passive: true })
  draw()
  return () => {
    window.removeEventListener('resize', resize)
    window.removeEventListener('pointermove', onPointerMove)
  }
}

let cleanupMesh: (() => void) | undefined

onMounted(() => {
  cleanupMesh = initMesh()
})

onBeforeUnmount(() => {
  if (animFrame) cancelAnimationFrame(animFrame)
  cleanupMesh?.()
})

async function submit() {
  error.value = ''
  if (!username.value || !password.value) {
    error.value = '请输入用户名与密码'
    return
  }
  loading.value = true
  try {
    await auth.login(username.value.trim(), password.value)
    const raw = typeof route.query.redirect === 'string' ? route.query.redirect : '/dashboard'
    // 仅允许站内路径，挡掉 //evil.com 这类协议相对 URL
    const redirect = raw.startsWith('/') && !raw.startsWith('//') ? raw : '/dashboard'
    await router.replace(redirect)
  } catch (e: any) {
    error.value = e?.message || '登录失败'
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="login-shell">
    <canvas ref="meshCanvas" class="mesh-bg" aria-hidden="true"></canvas>
    <div class="stage-grid" aria-hidden="true"></div>

    <section class="login-stage" aria-label="系统架构与白盒检测引擎">
      <div class="stage-inner">
        <div class="stage-brand">
          <div class="stage-mark" aria-hidden="true">
            <svg width="26" height="26" viewBox="0 0 24 24" fill="none">
              <path
                d="M12 2.8L20 6.2V12.1C20 17.2 16.6 21.3 12 22.8C7.4 21.3 4 17.2 4 12.1V6.2L12 2.8Z"
                fill="rgba(20,184,166,0.24)"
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
            <div class="stage-brand-name">PhishGuard</div>
            <div class="stage-brand-sub">斩钩盾 · 全息白盒反钓鱼指挥台</div>
          </div>
        </div>

        <h1 class="stage-headline">
          斩断钓鱼钩，<br />
          <span class="headline-glow">把邮件原文留在员工本机。</span>
        </h1>
        <p class="stage-desc">
          所有邮件正文、主题原文与明文邮箱在终端本地完成解析与三层 Egress 安检，平台仅汇聚脱敏证据链、同源战役与防篡改审计账本。
        </p>

        <div class="inspector-card card-hud">
          <div class="inspector-head">
            <span class="inspector-title">点击探索 5 维 21 条白盒规则引擎</span>
            <span class="inspector-badge">L1-L3 Zero-Egress</span>
          </div>

          <div class="dim-tabs" role="tablist" aria-label="检测维度">
            <button
              v-for="d in DIMENSIONS"
              :key="d.key"
              type="button"
              class="dim-tab"
              :class="{ 'is-active': d.key === activeDimKey }"
              @click="activeDimKey = d.key"
            >
              {{ d.name }}
            </button>
          </div>

          <div class="inspector-body">
            <div class="holo-radar-wrap" aria-hidden="true">
              <div class="radar-beam"></div>
              <svg class="radar-mini" viewBox="0 0 180 165" fill="none">
                <circle
                  cx="90"
                  cy="82"
                  r="72"
                  stroke="rgba(45,212,191,0.22)"
                  stroke-width="1"
                  stroke-dasharray="6 4 2 4"
                  class="orbit-cw"
                />
                <circle
                  cx="90"
                  cy="82"
                  r="56"
                  stroke="rgba(251,113,133,0.18)"
                  stroke-width="1"
                  stroke-dasharray="2 6"
                  class="orbit-ccw"
                />
                <polygon
                  points="90,14 160,64 133,144 47,144 20,64"
                  stroke="rgba(94,234,212,0.26)"
                  stroke-width="1.2"
                />
                <polygon
                  points="90,38 138,72 119,128 61,128 42,72"
                  stroke="rgba(94,234,212,0.18)"
                  stroke-width="1"
                />
                <line x1="90" y1="14" x2="90" y2="144" stroke="rgba(94,234,212,0.1)" />
                <line x1="20" y1="64" x2="160" y2="64" stroke="rgba(94,234,212,0.1)" />
                <polygon
                  :points="activeDim.polygon"
                  fill="rgba(20,184,166,0.28)"
                  stroke="#2DD4BF"
                  stroke-width="2"
                  class="radar-poly"
                />
                <circle
                  :key="`ping-${activeDim.key}`"
                  :cx="activeDim.activePt[0]"
                  :cy="activeDim.activePt[1]"
                  r="10"
                  stroke="#FB7185"
                  stroke-width="1.5"
                  class="sonar-ping"
                />
                <circle
                  :cx="activeDim.activePt[0]"
                  :cy="activeDim.activePt[1]"
                  r="4.5"
                  fill="#FB7185"
                  class="radar-dot"
                />
              </svg>
            </div>

            <Transition name="pg-fade" mode="out-in">
              <div :key="activeDim.key" class="inspector-info">
                <div class="info-dim-name">{{ activeDim.name }}</div>
                <div class="info-meta">
                  <span class="info-pill mono">{{ activeDim.rules }}</span>
                  <span class="info-pill is-warn">{{ activeDim.floor }}</span>
                </div>
                <p class="info-summary">{{ activeDim.summary }}</p>
              </div>
            </Transition>
          </div>
        </div>

        <div class="stage-pillars">
          <div class="pillar">
            <div class="pillar-title">原文不离端</div>
            <div class="pillar-sub">正文、附件原文与明文邮箱永不出站</div>
          </div>
          <div class="pillar">
            <div class="pillar-title">低危不露域</div>
            <div class="pillar-sub">低危仅按天上报纯数字扫描汇总</div>
          </div>
          <div class="pillar">
            <div class="pillar-title">三权分立审计</div>
            <div class="pillar-sub">SHA-256 哈希链与历史锚点防截断</div>
          </div>
        </div>
      </div>
    </section>

    <section class="login-panel">
      <div class="login-card card-hud">
        <div class="login-card-glow" aria-hidden="true"></div>
        <div class="login-head">
          <div class="login-badge">SECURITY CONSOLE</div>
          <h2 class="login-heading">登录工作台</h2>
          <p class="login-caption">输入管理员分配的账号凭据进入对应安全视图</p>
        </div>

        <NForm @submit.prevent="submit">
          <NFormItem label="用户名" :label-props="{ for: 'login-username' }">
            <NInput
              v-model:value="username"
              size="large"
              placeholder="请输入用户名"
              :input-props="{ id: 'login-username', name: 'username', autocomplete: 'username' }"
              autofocus
              @keyup.enter="submit"
            />
          </NFormItem>
          <NFormItem label="密码" :label-props="{ for: 'login-password' }">
            <NInput
              v-model:value="password"
              size="large"
              type="password"
              show-password-on="click"
              placeholder="请输入密码"
              :input-props="{ id: 'login-password', name: 'password', autocomplete: 'current-password' }"
              @keyup.enter="submit"
            />
          </NFormItem>
          <div v-if="error" class="err">{{ error }}</div>
          <NButton
            type="primary"
            size="large"
            block
            :loading="loading"
            class="login-submit"
            @click="submit"
          >
            登录
          </NButton>
        </NForm>

        <div class="login-roles">
          <div class="role-row">
            <span class="role-name">安全管理员</span>
            <span class="role-desc">全组织态势、研判处置、一键拉黑与规则发布</span>
          </div>
          <div class="role-row">
            <span class="role-name">员工</span>
            <span class="role-desc">本人风险概览、告警证据查看、误报申诉与设备绑定</span>
          </div>
          <div class="role-row">
            <span class="role-name">审计员</span>
            <span class="role-desc">全组织只读监督、审计锚点导出与哈希链校验</span>
          </div>
        </div>
      </div>
    </section>
  </div>
</template>

<style scoped>
.login-shell {
  position: relative;
  min-height: 100dvh;
  display: grid;
  grid-template-columns: 1.35fr 1fr;
  background:
    radial-gradient(880px 520px at 14% 12%, rgba(20, 184, 166, 0.22), transparent 62%),
    radial-gradient(640px 440px at 88% 88%, rgba(225, 29, 72, 0.16), transparent 62%),
    #060d10;
  overflow: hidden;
}

/* 输入框 placeholder 在两个主题底上都需 ≥4.5:1，naive-ui 默认值偏暗 */
.login-shell :deep(input::placeholder),
.login-shell :deep(textarea::placeholder) {
  color: #93b8bd !important;
  opacity: 1;
}

.mesh-bg {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  pointer-events: none;
  z-index: 0;
}

.stage-grid {
  position: absolute;
  inset: 0;
  background-image:
    linear-gradient(rgba(94, 234, 212, 0.04) 1px, transparent 1px),
    linear-gradient(90deg, rgba(94, 234, 212, 0.04) 1px, transparent 1px);
  background-size: 36px 36px;
  pointer-events: none;
  z-index: 0;
}

.login-stage {
  position: relative;
  z-index: 1;
  color: #f4f9fa;
  padding: 44px 52px;
  display: flex;
  align-items: center;
}

.stage-inner {
  max-width: 630px;
  width: 100%;
}

.stage-brand {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 24px;
}

.stage-mark {
  width: 46px;
  height: 46px;
  border-radius: 12px;
  background: linear-gradient(145deg, #0f766e, #082226);
  border: 1px solid rgba(94, 234, 212, 0.48);
  box-shadow: 0 0 28px rgba(20, 184, 166, 0.4);
  display: flex;
  align-items: center;
  justify-content: center;
}

.stage-brand-name {
  font-size: 19px;
  font-weight: 700;
  color: #ffffff;
}

.stage-brand-sub {
  font-size: 12px;
  color: #5eead4;
}

.stage-headline {
  font-size: clamp(27px, 2.8vw, 36px);
  line-height: 1.24;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: #ffffff;
  margin: 0 0 12px;
}

.headline-glow {
  background: linear-gradient(90deg, #5eead4, #2dd4bf 55%, #fda4af);
  -webkit-background-clip: text;
  background-clip: text;
  color: transparent;
}

.stage-desc {
  font-size: 14px;
  line-height: 1.68;
  color: #b8cdd1;
  margin: 0 0 22px;
  max-width: 560px;
}

.inspector-card {
  border-radius: 18px;
  border: 1px solid rgba(45, 212, 191, 0.28);
  background: rgba(9, 21, 25, 0.78);
  backdrop-filter: blur(18px);
  box-shadow:
    inset 0 1px 0 rgba(94, 234, 212, 0.16),
    0 20px 44px -20px rgba(0, 0, 0, 0.8);
  padding: 18px 20px;
  margin-bottom: 22px;
}

.inspector-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 12px;
}

.inspector-title {
  font-size: 12.5px;
  font-weight: 600;
  color: #d6ecef;
}

.inspector-badge {
  font-size: 11px;
  font-weight: 600;
  padding: 2px 9px;
  border-radius: 999px;
  background: rgba(16, 185, 129, 0.16);
  color: #6ee7b7;
  border: 1px solid rgba(52, 211, 153, 0.34);
}

.dim-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-bottom: 14px;
}

.dim-tab {
  border: 1px solid rgba(94, 234, 212, 0.2);
  background: rgba(255, 255, 255, 0.04);
  color: #9cb5bc;
  border-radius: 8px;
  padding: 5px 10px;
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  transition: background-color 0.16s ease, border-color 0.16s ease, color 0.16s ease, transform 0.14s var(--ease-out);
}

.dim-tab:hover {
  color: #ffffff;
  border-color: rgba(94, 234, 212, 0.52);
}

.dim-tab:active {
  transform: scale(0.97);
}

.dim-tab.is-active {
  background: linear-gradient(135deg, #14b8a6, #0d9488);
  border-color: #5eead4;
  color: #031513;
  font-weight: 700;
  box-shadow: 0 0 18px rgba(20, 184, 166, 0.45);
}

.inspector-body {
  display: grid;
  grid-template-columns: 176px 1fr;
  gap: 18px;
  align-items: center;
  min-height: 162px;
}

.holo-radar-wrap {
  position: relative;
  width: 176px;
  height: 162px;
  display: flex;
  align-items: center;
  justify-content: center;
  overflow: hidden;
  border-radius: 50%;
}

.radar-beam {
  position: absolute;
  width: 144px;
  height: 144px;
  border-radius: 50%;
  background: conic-gradient(
    from 0deg,
    rgba(45, 212, 191, 0.24) 0deg,
    rgba(45, 212, 191, 0) 58deg,
    transparent 360deg
  );
  animation: radarSpin 5.5s linear infinite;
  pointer-events: none;
}

@keyframes radarSpin {
  to {
    transform: rotate(360deg);
  }
}

.radar-mini {
  position: relative;
  z-index: 1;
  width: 176px;
  height: auto;
  display: block;
}

.orbit-cw {
  transform-origin: 90px 82px;
  animation: radarSpin 24s linear infinite;
}

.orbit-ccw {
  transform-origin: 90px 82px;
  animation: radarSpinReverse 18s linear infinite;
}

@keyframes radarSpinReverse {
  to {
    transform: rotate(-360deg);
  }
}

.radar-poly,
.radar-dot {
  transition: all 0.28s var(--ease-in-out);
}

.sonar-ping {
  transform-box: fill-box;
  transform-origin: center;
  animation: sonarPulse 1.4s var(--ease-out) infinite;
}

@keyframes sonarPulse {
  0% {
    transform: scale(0.55);
    opacity: 0.9;
  }
  100% {
    transform: scale(1.75);
    opacity: 0;
  }
}

.info-dim-name {
  font-size: 17.5px;
  font-weight: 700;
  color: #ffffff;
  margin-bottom: 8px;
}

.info-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-bottom: 10px;
}

.info-pill {
  font-size: 11.5px;
  padding: 2px 8px;
  border-radius: 6px;
  background: rgba(45, 212, 191, 0.14);
  color: #5eead4;
  border: 1px solid rgba(94, 234, 212, 0.28);
}

.info-pill.is-warn {
  background: rgba(251, 113, 133, 0.15);
  color: #fda4af;
  border-color: rgba(251, 113, 133, 0.34);
}

.info-summary {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.6;
  color: #b8cdd1;
}

.stage-pillars {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 14px;
  border-top: 1px solid rgba(94, 234, 212, 0.16);
  padding-top: 16px;
}

.pillar-title {
  font-size: 13px;
  font-weight: 700;
  color: #f4f9fa;
  margin-bottom: 4px;
}

.pillar-sub {
  font-size: 12px;
  line-height: 1.5;
  color: var(--muted-soft);
}

.login-panel {
  position: relative;
  z-index: 1;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 40px 32px;
}

.login-card {
  position: relative;
  overflow: hidden;
  width: 100%;
  max-width: 404px;
  padding: 32px 30px;
  border-radius: 20px;
  background: rgba(10, 22, 27, 0.84);
  backdrop-filter: blur(22px);
  border: 1px solid rgba(45, 212, 191, 0.28);
  box-shadow:
    inset 0 1px 0 rgba(94, 234, 212, 0.22),
    0 0 42px -16px rgba(20, 184, 166, 0.35),
    0 24px 48px -20px rgba(0, 0, 0, 0.85);
}

.login-card-glow {
  position: absolute;
  top: 0;
  left: 16%;
  right: 16%;
  height: 1.5px;
  background: linear-gradient(90deg, transparent, #2dd4bf, #fb7185, transparent);
}

.login-head {
  margin-bottom: 22px;
}

.login-badge {
  display: inline-block;
  font-family: 'Fira Code', monospace;
  font-size: 10.5px;
  font-weight: 600;
  letter-spacing: 0.08em;
  color: #5eead4;
  margin-bottom: 8px;
}

.login-heading {
  font-size: 24px;
  font-weight: 700;
  color: #ffffff;
  margin: 0 0 6px;
  letter-spacing: -0.02em;
}

.login-caption {
  font-size: 13px;
  color: var(--muted);
  margin: 0;
}

.login-submit {
  margin-top: 14px;
  height: 44px;
  box-shadow: 0 0 22px rgba(20, 184, 166, 0.35);
}

.login-roles {
  margin-top: 24px;
  padding-top: 16px;
  border-top: 1px solid rgba(94, 234, 212, 0.14);
  display: flex;
  flex-direction: column;
  gap: 9px;
}

.role-row {
  display: grid;
  grid-template-columns: 78px 1fr;
  gap: 10px;
  font-size: 12px;
  line-height: 1.5;
}

.role-name {
  font-weight: 600;
  color: #eef7f6;
}

.role-desc {
  color: var(--muted);
}

@media (max-width: 980px) {
  .login-shell {
    grid-template-columns: 1fr;
  }
  .login-stage {
    padding: 28px 22px;
  }
  .inspector-body {
    grid-template-columns: 1fr;
  }
  .holo-radar-wrap {
    display: none;
  }
  .stage-pillars {
    grid-template-columns: 1fr;
  }
}
</style>
