<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, shallowRef } from 'vue'
import { useRouter } from 'vue-router'
import { NButton, NSpin } from 'naive-ui'
import * as echarts from 'echarts/core'
import { BarChart, LineChart, RadarChart } from 'echarts/charts'
import { GridComponent, LegendComponent, RadarComponent, TooltipComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'

echarts.use([
  BarChart,
  LineChart,
  RadarChart,
  GridComponent,
  LegendComponent,
  RadarComponent,
  TooltipComponent,
  CanvasRenderer,
])
import { api } from '../api/client'

interface TrendPoint {
  date: string
  scanned: number
  alerts: number
}
interface DimPoint {
  dimension: string
  count: number
}
interface Campaign {
  id: number
  title: string
  sender_domain: string
  attachment_sha256: string | null
  bait_tags: string[]
  alert_count: number
  affected_users: number
  first_seen: string
  last_seen: string
}
interface Overview {
  scope: string
  scanned_total: number
  alerts_total: number
  high_risk_ratio: number
  confirmed_malicious_rate: number
  false_positive_rate: number
  trend_7d: TrendPoint[]
  attack_dimension_distribution: DimPoint[]
  generated_at: string
  campaigns?: Campaign[]
}

const router = useRouter()
const stats = ref<Overview | null>(null)
const loading = shallowRef(false)
const errorMsg = shallowRef('')
const trendEl = ref<HTMLDivElement | null>(null)
const dimEl = ref<HTMLDivElement | null>(null)
let trendChart: echarts.ECharts | null = null
let dimChart: echarts.ECharts | null = null
let rafId = 0
let hasAnimatedOnce = false

const anim = reactive({
  scanned: 0,
  alerts: 0,
  highRatio: 0,
  confirmRate: 0,
  fpRate: 0,
})

const postureTone = computed(() => {
  const ratio = stats.value?.high_risk_ratio ?? 0
  if (ratio >= 0.3) return { label: '高危警戒', color: '#fb7185', glow: 'rgba(251,113,133,0.45)' }
  if ((stats.value?.alerts_total ?? 0) > 0) return { label: '中危防护', color: '#fbbf24', glow: 'rgba(251,191,36,0.4)' }
  return { label: '平稳受控', color: '#2dd4bf', glow: 'rgba(45,212,191,0.42)' }
})

const spectrum = computed(() => {
  const s = stats.value
  if (!s || s.scanned_total <= 0) {
    return { highPct: 0, medPct: 0, safePct: 100, highCount: 0, medCount: 0, safeCount: 0 }
  }
  const highCount = Math.round(s.alerts_total * s.high_risk_ratio)
  const medCount = Math.max(0, s.alerts_total - highCount)
  const safeCount = Math.max(0, s.scanned_total - s.alerts_total)
  const total = s.scanned_total
  return {
    highCount,
    medCount,
    safeCount,
    highPct: (highCount / total) * 100,
    medPct: (medCount / total) * 100,
    safePct: (safeCount / total) * 100,
  }
})

function onSpotlight(e: PointerEvent) {
  const el = e.currentTarget as HTMLElement | null
  if (!el) return
  const rect = el.getBoundingClientRect()
  el.style.setProperty('--mx', `${e.clientX - rect.left}px`)
  el.style.setProperty('--my', `${e.clientY - rect.top}px`)
}

function pct(v: number | undefined): string {
  if (v === undefined || v === null) return '—'
  return `${(v * 100).toFixed(1)}%`
}

function fmtTime(t: string | null | undefined): string {
  if (!t) return '—'
  return t.replace('T', ' ').slice(0, 19)
}

function runCountUp(target: Overview) {
  if (rafId) cancelAnimationFrame(rafId)
  const reduceMotion =
    typeof window !== 'undefined' &&
    window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
  if (reduceMotion || hasAnimatedOnce) {
    anim.scanned = target.scanned_total
    anim.alerts = target.alerts_total
    anim.highRatio = target.high_risk_ratio
    anim.confirmRate = target.confirmed_malicious_rate
    anim.fpRate = target.false_positive_rate
    hasAnimatedOnce = true
    return
  }
  hasAnimatedOnce = true
  const duration = 260
  const start = performance.now()
  const step = (now: number) => {
    const p = Math.min(1, (now - start) / duration)
    const ease = 1 - Math.pow(1 - p, 4)
    anim.scanned = Math.round(target.scanned_total * ease)
    anim.alerts = Math.round(target.alerts_total * ease)
    anim.highRatio = target.high_risk_ratio * ease
    anim.confirmRate = target.confirmed_malicious_rate * ease
    anim.fpRate = target.false_positive_rate * ease
    if (p < 1) rafId = requestAnimationFrame(step)
  }
  rafId = requestAnimationFrame(step)
}

function inspectCampaign(domain: string) {
  router.push({ path: '/alerts', query: { sender_domain: domain } })
}

function renderCharts() {
  if (!stats.value) return
  if (trendEl.value) {
    if (!trendChart) trendChart = echarts.init(trendEl.value)
    trendChart.setOption({
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#071114',
        borderColor: 'rgba(45,212,191,0.38)',
        textStyle: { color: '#eef7f6', fontSize: 12 },
      },
      legend: {
        top: 0,
        right: 4,
        data: ['扫描邮件', '告警数'],
        textStyle: { color: '#7ea3a8', fontSize: 12 },
      },
      grid: { left: 42, right: 18, top: 38, bottom: 28 },
      xAxis: {
        type: 'category',
        data: stats.value.trend_7d.map((d) => d.date.slice(5)),
        axisLine: { lineStyle: { color: 'rgba(94,234,212,0.22)' } },
        axisLabel: { color: '#7ea3a8', fontSize: 11.5 },
      },
      yAxis: {
        type: 'value',
        minInterval: 1,
        splitLine: { lineStyle: { color: 'rgba(94,234,212,0.08)' } },
        axisLabel: { color: '#7ea3a8', fontSize: 11.5 },
      },
      series: [
        {
          name: '扫描邮件',
          type: 'bar',
          barMaxWidth: 22,
          data: stats.value.trend_7d.map((d) => d.scanned),
          itemStyle: {
            borderRadius: [6, 6, 0, 0],
            shadowBlur: 12,
            shadowColor: 'rgba(20, 184, 166, 0.3)',
            color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: '#2dd4bf' },
              { offset: 1, color: 'rgba(15, 118, 110, 0.25)' },
            ]),
          },
        },
        {
          name: '告警数',
          type: 'line',
          smooth: 0.3,
          data: stats.value.trend_7d.map((d) => d.alerts),
          lineStyle: {
            color: '#fb7185',
            width: 2.5,
            shadowBlur: 12,
            shadowColor: 'rgba(251, 113, 133, 0.5)',
          },
          itemStyle: { color: '#fb7185' },
          areaStyle: {
            color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: 'rgba(251, 113, 133, 0.24)' },
              { offset: 1, color: 'rgba(251, 113, 133, 0)' },
            ]),
          },
          symbolSize: 7,
        },
      ],
    })
  }
  if (dimEl.value) {
    if (!dimChart) dimChart = echarts.init(dimEl.value)
    const dims = stats.value.attack_dimension_distribution
    const maxVal = Math.max(4, ...dims.map((d) => d.count))
    dimChart.setOption({
      tooltip: {
        trigger: 'item',
        backgroundColor: '#071114',
        borderColor: 'rgba(45,212,191,0.38)',
        textStyle: { color: '#eef7f6', fontSize: 12 },
      },
      radar: {
        radius: '64%',
        center: ['50%', '53%'],
        splitNumber: 4,
        axisName: {
          color: '#cde0df',
          fontSize: 12,
          fontWeight: 600,
        },
        splitLine: { lineStyle: { color: 'rgba(94,234,212,0.14)' } },
        splitArea: {
          areaStyle: { color: ['rgba(20, 184, 166, 0.03)', 'rgba(20, 184, 166, 0.08)'] },
        },
        axisLine: { lineStyle: { color: 'rgba(94,234,212,0.18)' } },
        indicator: dims.map((d) => ({
          name: `${d.dimension} (${d.count})`,
          max: maxVal,
        })),
      },
      series: [
        {
          name: '5 维命中分布',
          type: 'radar',
          data: [
            {
              value: dims.map((d) => d.count),
              name: '命中告警数',
              symbol: 'circle',
              symbolSize: 7,
              itemStyle: {
                color: '#fb7185',
                shadowBlur: 10,
                shadowColor: 'rgba(251, 113, 133, 0.6)',
              },
              lineStyle: {
                color: '#2dd4bf',
                width: 2.4,
                shadowBlur: 12,
                shadowColor: 'rgba(45, 212, 191, 0.45)',
              },
              areaStyle: { color: 'rgba(45, 212, 191, 0.22)' },
            },
          ],
        },
      ],
    })
  }
}

function onResize() {
  trendChart?.resize()
  dimChart?.resize()
}

async function load() {
  loading.value = true
  errorMsg.value = ''
  try {
    const data = await api<Overview>('/api/v1/stats/overview?include=campaigns')
    stats.value = data
    runCountUp(data)
    await nextTick()
    renderCharts()
  } catch (e: any) {
    errorMsg.value = e?.message || '加载失败'
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  window.addEventListener('resize', onResize)
  load()
})
onBeforeUnmount(() => {
  if (rafId) cancelAnimationFrame(rafId)
  window.removeEventListener('resize', onResize)
  trendChart?.dispose()
  dimChart?.dispose()
})
</script>

<template>
  <div>
    <div class="page-head">
      <div>
        <h2 class="page-title">安全总览</h2>
        <div class="page-sub">查看邮件检测统计、可疑告警趋势与同源钓鱼攻击</div>
      </div>
      <NButton type="primary" :loading="loading" @click="load">刷新</NButton>
    </div>

    <div v-if="errorMsg" class="card" style="color: #fda4af">{{ errorMsg }}</div>
    <NSpin :show="loading">
      <template v-if="stats">
        <section class="telemetry-hero spotlight-surface" aria-label="核心态势指标" @pointermove="onSpotlight">
          <div class="telemetry-top">
            <div class="telemetry-title">
              <div class="posture-orb" aria-hidden="true">
                <svg width="34" height="34" viewBox="0 0 36 36" fill="none">
                  <circle
                    cx="18"
                    cy="18"
                    r="15"
                    :stroke="postureTone.color"
                    stroke-opacity="0.45"
                    stroke-width="1.4"
                    stroke-dasharray="5 3"
                    class="orb-spin"
                  />
                  <circle
                    cx="18"
                    cy="18"
                    r="9"
                    :stroke="postureTone.color"
                    stroke-opacity="0.7"
                    stroke-width="1.2"
                    stroke-dasharray="2 3"
                    class="orb-spin-rev"
                  />
                  <circle cx="18" cy="18" r="4.2" :fill="postureTone.color" />
                </svg>
              </div>
              <span>实时安全状态</span>
              <span class="scope-chip">
                {{ stats.scope === 'self' ? '仅看本人数据' : '全公司视野' }}
              </span>
              <span
                class="posture-pill"
                :style="{ color: postureTone.color, borderColor: postureTone.color, boxShadow: `0 0 14px ${postureTone.glow}` }"
              >
                {{ postureTone.label }}
              </span>
            </div>
            <div class="telemetry-meta">
              <span class="mono">更新于 {{ fmtTime(stats.generated_at) }}</span>
            </div>
          </div>

          <div class="stat-grid">
            <div class="stat-card">
              <div class="stat-label">已扫描邮件</div>
              <div class="stat-value">{{ anim.scanned }}</div>
              <div class="stat-sub">含安全邮件与可疑告警</div>
            </div>
            <div class="stat-card">
              <div class="stat-label">可疑告警</div>
              <div class="stat-value" :class="{ 'is-warn': stats.alerts_total > 0 }">
                {{ anim.alerts }}
              </div>
              <div class="stat-sub">中危与高危累计</div>
            </div>
            <div class="stat-card">
              <div class="stat-label">高危占比</div>
              <div class="stat-value" :class="{ 'is-danger': stats.high_risk_ratio >= 0.3 }">
                {{ pct(anim.highRatio) }}
              </div>
              <div class="stat-sub">高危占全部告警</div>
            </div>
            <div class="stat-card">
              <div class="stat-label">确认钓鱼率</div>
              <div class="stat-value" :class="{ 'is-good': stats.confirmed_malicious_rate > 0 }">
                {{ pct(anim.confirmRate) }}
              </div>
              <div class="stat-sub">已核实为真实钓鱼</div>
            </div>
            <div class="stat-card">
              <div class="stat-label">误报率</div>
              <div class="stat-value">{{ pct(anim.fpRate) }}</div>
              <div class="stat-sub">核实为误判的比例</div>
            </div>
          </div>

          <div class="spectrum-wrap">
            <div class="spectrum-labels">
              <span>邮件风险分布</span>
              <span class="mono">
                高危 {{ spectrum.highCount }} · 中危 {{ spectrum.medCount }} · 安全/低危 {{ spectrum.safeCount }}
              </span>
            </div>
            <div class="spectrum-bar" role="img" aria-label="高危、中危与低危扫描比例条">
              <span
                v-if="spectrum.highPct > 0"
                class="sp-seg sp-high"
                :style="{ width: `${spectrum.highPct.toFixed(2)}%` }"
              ></span>
              <span
                v-if="spectrum.medPct > 0"
                class="sp-seg sp-med"
                :style="{ width: `${spectrum.medPct.toFixed(2)}%` }"
              ></span>
              <span
                class="sp-seg sp-safe"
                :style="{ width: `${spectrum.safePct.toFixed(2)}%` }"
              ></span>
            </div>
          </div>
        </section>

        <div class="grid-2">
          <div class="card card-hud spotlight-surface" @pointermove="onSpotlight">
            <div class="card-title">
              <span>近 7 日扫描与告警趋势</span>
            </div>
            <div ref="trendEl" class="chart"></div>
          </div>
          <div class="card card-hud spotlight-surface" @pointermove="onSpotlight">
            <div class="card-title">
              <span>钓鱼手段分布（5 大维度）</span>
            </div>
            <div ref="dimEl" class="chart"></div>
          </div>
        </div>

        <div class="card card-hud section-gap">
          <div class="card-title">
            <span>同源钓鱼攻击追踪</span>
            <span class="muted small">点击任意行可查看对应告警</span>
          </div>
          <div v-if="!stats.campaigns || stats.campaigns.length === 0" class="muted small">
            暂无同源攻击：多个员工收到相同发件域或恶意附件时会自动归并。
          </div>
          <div v-else style="overflow-x: auto">
            <table class="data">
              <thead>
                <tr>
                  <th>编号</th>
                  <th>攻击特征</th>
                  <th>发件域名</th>
                  <th>诱饵类型</th>
                  <th>告警数</th>
                  <th>波及人数</th>
                  <th>首次发现</th>
                  <th>最近出现</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="c in stats.campaigns"
                  :key="c.id"
                  class="clickable"
                  title="点击查看该发件域告警"
                  @click="inspectCampaign(c.sender_domain)"
                >
                  <td class="mono">#{{ c.id }}</td>
                  <td style="font-weight: 600; color: var(--ink)">{{ c.title }}</td>
                  <td class="mono domain-cell">{{ c.sender_domain }}</td>
                  <td>
                    <span v-for="b in c.bait_tags" :key="b" class="pill" style="margin-right: 4px">{{ b }}</span>
                    <span v-if="!c.bait_tags.length" class="muted">—</span>
                  </td>
                  <td>
                    <span class="tag" :class="c.alert_count >= 2 ? 'tag-high' : 'tag-info'">
                      {{ c.alert_count }} 封
                    </span>
                  </td>
                  <td class="tabular">{{ c.affected_users }} 人</td>
                  <td class="small muted mono" style="white-space: nowrap">{{ fmtTime(c.first_seen) }}</td>
                  <td class="small muted mono" style="white-space: nowrap">
                    <span>{{ fmtTime(c.last_seen) }}</span>
                    <span class="drill-cue">查看</span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </template>
    </NSpin>
  </div>
</template>

<style scoped>
.posture-orb {
  display: flex;
  align-items: center;
  justify-content: center;
}
.orb-spin {
  transform-origin: 18px 18px;
  animation: orbRotate 14s linear infinite;
}
.orb-spin-rev {
  transform-origin: 18px 18px;
  animation: orbRotateRev 9s linear infinite;
}
@keyframes orbRotate {
  to {
    transform: rotate(360deg);
  }
}
@keyframes orbRotateRev {
  to {
    transform: rotate(-360deg);
  }
}
.posture-pill {
  font-size: 11px;
  font-weight: 700;
  padding: 2px 9px;
  border-radius: 999px;
  border: 1px solid;
  background: rgba(6, 13, 16, 0.55);
}
.hud-chip {
  font-size: 11px;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 6px;
  background: rgba(45, 212, 191, 0.08);
  border: 1px solid rgba(45, 212, 191, 0.22);
  color: #7ea3a8;
}
.spectrum-wrap {
  margin-top: 16px;
  padding-top: 14px;
  border-top: 1px solid rgba(94, 234, 212, 0.14);
}
.spectrum-labels {
  display: flex;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  font-size: 11.5px;
  color: #8ab0b5;
  margin-bottom: 7px;
}
.spectrum-bar {
  display: flex;
  gap: 3px;
  height: 7px;
  border-radius: 999px;
  overflow: hidden;
  background: rgba(255, 255, 255, 0.06);
}
.sp-seg {
  height: 100%;
  border-radius: 999px;
  transition: width 0.35s var(--ease-out);
}
.sp-high {
  background: linear-gradient(90deg, #fb7185, #e11d48);
  box-shadow: 0 0 12px rgba(251, 113, 133, 0.45);
}
.sp-med {
  background: linear-gradient(90deg, #fbbf24, #d97706);
}
.sp-safe {
  background: linear-gradient(90deg, #0f766e, #2dd4bf);
}
.drill-cue {
  display: inline-block;
  margin-left: 8px;
  padding: 1px 6px;
  border-radius: 5px;
  font-size: 10.5px;
  font-weight: 600;
  color: #5eead4;
  background: rgba(20, 184, 166, 0.14);
  border: 1px solid rgba(45, 212, 191, 0.28);
  opacity: 0.7;
  transition: opacity 0.16s ease;
}
tr.clickable:hover .drill-cue {
  opacity: 1;
}
</style>
