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

const REFRESH_MS = 60_000
/** 超过这个时长没有拿到新数据就提示「数据可能已过期」 */
const STALE_MS = 5 * 60_000
/** 同源钓鱼表默认展示行数 */
const CAMPAIGN_PREVIEW_ROWS = 10

const router = useRouter()
const stats = ref<Overview | null>(null)
const loading = shallowRef(false)
const errorMsg = shallowRef('')
const errorStatus = shallowRef<number | null>(null)
const errorAt = shallowRef<number | null>(null)
const lastSuccessAt = shallowRef<number | null>(null)
const nowTick = shallowRef(Date.now())
const trendEl = ref<HTMLDivElement | null>(null)
const dimEl = ref<HTMLDivElement | null>(null)
let trendChart: echarts.ECharts | null = null
let dimChart: echarts.ECharts | null = null
let rafId = 0
let pollId = 0
let clockId = 0
let hasAnimatedOnce = false

/* 同源钓鱼表：默认按告警数排序并只展示前 10 行，避免长表把页面撑爆 */
type CampaignSortKey = 'alert_count' | 'affected_users' | 'last_seen'
const campaignSort = shallowRef<CampaignSortKey>('alert_count')
const showAllCampaigns = shallowRef(false)

const campaignRows = computed<Campaign[]>(() => {
  const rows = [...(stats.value?.campaigns ?? [])]
  const key = campaignSort.value
  rows.sort((a, b) => {
    if (key === 'last_seen') return b.last_seen.localeCompare(a.last_seen)
    if (key === 'affected_users') return b.affected_users - a.affected_users
    return b.alert_count - a.alert_count
  })
  return rows
})

const campaignTotal = computed(() => stats.value?.campaigns?.length ?? 0)

const visibleCampaigns = computed(() => {
  const rows = campaignRows.value
  const shouldTrim = !showAllCampaigns.value && rows.length > CAMPAIGN_PREVIEW_ROWS
  return shouldTrim ? rows.slice(0, CAMPAIGN_PREVIEW_ROWS) : rows
})

const hiddenCampaigns = computed(() =>
  Math.max(0, campaignTotal.value - CAMPAIGN_PREVIEW_ROWS)
)

function toggleCampaigns() {
  showAllCampaigns.value = !showAllCampaigns.value
}

const CAMPAIGN_SORT_LABELS: Record<CampaignSortKey, string> = {
  alert_count: '告警数',
  affected_users: '波及人数',
  last_seen: '最近出现',
}

const campaignSortOptions = (Object.keys(CAMPAIGN_SORT_LABELS) as CampaignSortKey[]).map(
  (k) => ({ key: k, label: CAMPAIGN_SORT_LABELS[k] })
)

const anim = reactive({
  scanned: 0,
  alerts: 0,
  highRatio: 0,
  confirmRate: 0,
  fpRate: 0,
})

/* 「更新于」的相对时间：基线是客户端收到数据的时间，避免服务端时间与本地时钟偏差 */

const refreshLabel = computed(() => {
  if (!lastSuccessAt.value) return '尚未加载'
  return relativeTime(lastSuccessAt.value)
})

const isStale = computed(() => {
  const at = lastSuccessAt.value
  if (!at) return false
  return nowTick.value - at > STALE_MS
})

const refreshTitle = computed(() => {
  const at = lastSuccessAt.value
  if (!at) return '尚未成功加载数据'
  const abs = fmtTime(new Date(at).toISOString())
  if (isStale.value) {
    return `最近一次成功加载：${abs}（服务端生成时间 ${fmtTime(stats.value?.generated_at)}）· 数据可能已过期`
  }
  return `最近一次成功加载：${abs}（服务端生成时间 ${fmtTime(stats.value?.generated_at)}）`
})

/* 失败原因的人话映射：先看状态码，再看是不是网络层失败 */
const errorInfo = computed(() => {
  const detail = errorMsg.value || '未知错误'
  const status = errorStatus.value
  if (status === 401) {
    return {
      headline: '请重新登录',
      hint: '登录状态已失效，请返回登录页重新登录后再查看看板。',
      detail,
    }
  }
  if (status === 403) {
    return {
      headline: '当前角色无权查看',
      hint: '当前账号的角色没有查看该统计范围的权限，可切换到有权限的账号。',
      detail,
    }
  }
  if (status === 400 || status === 422) {
    return {
      headline: '请求参数异常',
      hint: '看板请求被服务端拒绝，请刷新重试；若持续出现请联系系统管理员。',
      detail,
    }
  }
  if (status === 404) {
    return {
      headline: '统计接口不存在',
      hint: '前端与后端版本可能不一致，请确认服务端已升级到匹配版本。',
      detail,
    }
  }
  if (status !== null && status >= 500) {
    return {
      headline: '服务异常',
      hint: '统计服务返回异常，请稍后重试；若持续失败，请检查服务端日志。',
      detail,
    }
  }
  if (status === null) {
    return {
      headline: '无法连接统计服务',
      hint: '浏览器没能连上服务端，请检查网络或本地服务是否已启动，然后重试。',
      detail,
    }
  }
  return {
    headline: '数据加载失败',
    hint: '响应异常，请重试一次；若仍然失败，请展开技术详情反馈给系统管理员。',
    detail,
  }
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

/*
 * 分母都是「可判定集合」，但接口不直接回传已处置总数。
 * confirmed_malicious_rate 与 false_positive_rate 同除 disposed，两者同时为 0 即 disposed == 0，
 * 此时比例未定义，界面显示「—」而不是 0.0%（否则会被读成满分）。
 */
const disposed = computed(() => {
  const s = stats.value
  if (!s) return 0
  if (s.confirmed_malicious_rate === 0 && s.false_positive_rate === 0) return 0
  return (
    Math.round(s.alerts_total * s.confirmed_malicious_rate) +
    Math.round(s.alerts_total * s.false_positive_rate)
  )
})
const highAlertCount = computed(() =>
  stats.value ? Math.round(stats.value.alerts_total * stats.value.high_risk_ratio) : 0
)

function pct(v: number | undefined | null): string {
  if (v === undefined || v === null || !Number.isFinite(v)) return '—'
  return `${(v * 100).toFixed(1)}%`
}

function fmtTime(t: string | null | undefined): string {
  if (!t) return '—'
  const iso = t.replace(' ', 'T')
  if (!iso.includes('T')) return t
  return iso.replace('T', ' ').slice(0, 19)
}

function relativeTime(ts: number): string {
  const diff = Math.max(0, nowTick.value - ts)
  const minutes = Math.floor(diff / 60_000)
  if (minutes < 1) return '刚刚'
  if (minutes < 60) return `${minutes} 分钟前`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours} 小时前`
  return `${Math.floor(hours / 24)} 天前`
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

function onSpotlight(e: PointerEvent) {
  const el = e.currentTarget as HTMLElement | null
  if (!el) return
  const rect = el.getBoundingClientRect()
  el.style.setProperty('--mx', `${e.clientX - rect.left}px`)
  el.style.setProperty('--my', `${e.clientY - rect.top}px`)
}
function alertsLink(domain: string) {
  return { path: '/alerts', query: { sender_domain: domain } }
}

function renderCharts() {
  if (!stats.value) return
  if (trendEl.value) {
    if (!trendChart) trendChart = echarts.init(trendEl.value)
    trendChart.setOption({
      aria: {
        enabled: true,
        label: {
          description: '近 7 日扫描邮件数与告警数柱线图，具体数值见下方数据表',
        },
      },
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
      aria: {
        enabled: true,
        label: {
          description: '五大攻击维度命中告警数雷达图，具体数值见下方数据表',
        },
      },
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
  if (loading.value) return
  loading.value = true
  errorMsg.value = ''
  errorStatus.value = null
  try {
    const data = await api<Overview>('/api/v1/stats/overview?include=campaigns')
    stats.value = data
    lastSuccessAt.value = Date.now()
    nowTick.value = Date.now()
    runCountUp(data)
    await nextTick()
    renderCharts()
    /* 重绘后把可访问名交回「标题 + 摘要」，避免读屏在每次刷新时读一遍 ECharts 生成的描述 */
    trendEl.value?.setAttribute(
      'aria-label',
      `近 7 日扫描与告警趋势图：共 ${data.trend_7d.length} 天数据，详情见下方「近 7 日趋势数据」表格`
    )
    dimEl.value?.setAttribute(
      'aria-label',
      `钓鱼手段分布雷达图：共 ${data.attack_dimension_distribution.length} 个维度，详情见下方「钓鱼手段分布数据」表格`
    )
  } catch (e: any) {
    errorMsg.value = e?.message || '未知错误'
    errorStatus.value = typeof e?.status === 'number' ? e.status : null
    errorAt.value = Date.now()
    /* 加载失败时不再展示旧数据，避免把过期数字当成当前状态 */
    stats.value = null
  } finally {
    loading.value = false
  }
}

function startPolling() {
  stopPolling()
  pollId = window.setInterval(() => {
    if (document.hidden || loading.value) return
    load()
  }, REFRESH_MS)
}

function stopPolling() {
  if (pollId) {
    window.clearInterval(pollId)
    pollId = 0
  }
}

function onVisibilityChange() {
  if (document.hidden) return
  /* 回到前台：先刷新相对时间，再补一次可能错过的轮询 */
  nowTick.value = Date.now()
  if (!loading.value) load()
}

function onTick() {
  nowTick.value = Date.now()
}

onMounted(() => {
  window.addEventListener('resize', onResize)
  document.addEventListener('visibilitychange', onVisibilityChange)
  load()
  startPolling()
  clockId = window.setInterval(onTick, 30_000)
})
onBeforeUnmount(() => {
  if (rafId) cancelAnimationFrame(rafId)
  if (clockId) window.clearInterval(clockId)
  stopPolling()
  document.removeEventListener('visibilitychange', onVisibilityChange)
  window.removeEventListener('resize', onResize)
  trendChart?.dispose()
  dimChart?.dispose()
  trendChart = null
  dimChart = null
})
</script>

<template>
  <div>
    <div class="page-head">
      <div>
        <h1 class="page-title">安全总览</h1>
        <div class="page-sub">查看邮件检测统计、可疑告警趋势与同源钓鱼攻击</div>
      </div>
      <div class="head-actions">
        <span class="refresh-meta" :class="{ 'is-stale': isStale }" :title="refreshTitle" aria-live="off">
          <svg class="refresh-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true">
            <path
              d="M13.2 8a5.2 5.2 0 1 1-1.6-3.7"
              stroke="currentColor"
              stroke-width="1.5"
              stroke-linecap="round"
            />
            <path d="M12.6 2.2v2.6H10" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" />
          </svg>
          <span>更新于 {{ refreshLabel }}</span>
          <span v-if="isStale" class="stale-flag">数据可能已过期</span>
        </span>
        <NButton type="primary" :loading="loading" @click="load">刷新</NButton>
      </div>
    </div>

    <div v-if="errorMsg" class="card error-card" role="alert">
      <div class="error-head">
        <svg class="error-icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <path
            d="M12 4.2 21 19.4H3L12 4.2Z"
            stroke="currentColor"
            stroke-width="1.7"
            stroke-linejoin="round"
          />
          <path d="M12 9.6v4.6" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" />
          <circle cx="12" cy="16.7" r="1" fill="currentColor" />
        </svg>
        <div>
          <div class="error-title">{{ errorInfo.headline }}</div>
          <div class="error-hint">{{ errorInfo.hint }}</div>
        </div>
      </div>
      <div class="error-actions">
        <NButton size="small" type="primary" :loading="loading" @click="load">重试</NButton>
        <span v-if="errorAt" class="small muted">失败时间 {{ fmtTime(new Date(errorAt).toISOString()) }}</span>
      </div>
      <details class="error-detail">
        <summary>技术详情</summary>
        <div class="error-detail-body">
          <div>状态码 {{ errorStatus ?? '—' }}（无状态码表示请求未到达服务端）</div>
          <div class="mono wrap-anywhere">{{ errorMsg }}</div>
        </div>
      </details>
    </div>

    <NSpin :show="loading">
      <template v-if="stats">
        <section class="telemetry-hero spotlight-surface" aria-label="核心态势指标" @pointermove="onSpotlight">
          <div class="telemetry-top">
            <div class="telemetry-title">
              <div class="posture-orb" aria-hidden="true">
                <svg width="34" height="34" viewBox="0 0 36 36" fill="none" aria-hidden="true">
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
              <span>当前安全状态</span>
              <span class="scope-text">范围：{{ stats.scope === 'self' ? '仅本人' : '全公司' }}</span>
              <span
                class="posture-pill"
                :style="{ color: postureTone.color, borderColor: postureTone.color, boxShadow: `0 0 14px ${postureTone.glow}` }"
              >
                {{ postureTone.label }}
              </span>
            </div>
            <div class="telemetry-meta">
              <span class="mono" :title="`服务端生成时间 ${fmtTime(stats.generated_at)}`">
                数据生成于 {{ fmtTime(stats.generated_at) }}
              </span>
            </div>
          </div>

          <div class="stat-grid">
            <div class="stat-card stat-card--static">
              <div class="stat-label">
                已扫描邮件
                <span
                  class="q-mark"
                  role="note"
                  tabindex="0"
                  title="所选范围内、统计窗口内被 Agent 本地检测过的邮件总数（含安全邮件与可疑告警）。"
                  aria-label="口径说明：已扫描邮件指所选范围内、统计窗口内被 Agent 本地检测过的邮件总数，含安全邮件与可疑告警。"
                  >?</span
                >
              </div>
              <div class="stat-value">{{ anim.scanned }}</div>
              <div class="stat-sub">含安全邮件与可疑告警</div>
            </div>
            <router-link
              to="/alerts"
              class="stat-card stat-card--link"
              title="打开可疑告警列表"
            >
              <div class="stat-label">
                可疑告警
                <span
                  class="q-mark"
                  role="note"
                  tabindex="0"
                  title="被判定为中危或高危、已上报到平台的告警累计条数（= 高危 + 中危）。"
                  aria-label="口径说明：可疑告警指被判定为中危或高危、已上报到平台的告警累计条数，等于高危加中危。"
                  >?</span
                >
              </div>
              <div class="stat-value" :class="{ 'is-warn': stats.alerts_total > 0 }">
                {{ anim.alerts }}
              </div>
              <div class="stat-sub">高危与中危累计 · 查看告警 →</div>
            </router-link>
            <router-link
              to="/alerts"
              class="stat-card stat-card--link"
              title="打开可疑告警列表"
            >
              <div class="stat-label">
                高危占比
                <span
                  class="q-mark"
                  role="note"
                  tabindex="0"
                  title="高危 ÷ 全部告警；=30% 起进入高危警戒。"
                  aria-label="口径说明：高危占比 = 高危告警 ÷ 全部告警，达到 30% 起进入高危警戒。"
                  >?</span
                >
              </div>
              <div class="stat-value" :class="{ 'is-danger': stats.high_risk_ratio >= 0.3 }">
                {{ pct(anim.highRatio) }}
              </div>
              <div class="stat-sub">
                高危 ÷ 全部告警（{{ highAlertCount }}/{{ stats.alerts_total }}）
              </div>
            </router-link>
            <div class="stat-card stat-card--static">
              <div class="stat-label">
                确认钓鱼率
                <span
                  class="q-mark"
                  role="note"
                  tabindex="0"
                  title="已确认恶意 ÷ 已处置；分母为 0（尚无已处置告警）时显示 —。"
                  aria-label="口径说明：确认钓鱼率 = 已确认恶意 ÷ 已处置，分母为 0（尚无已处置告警）时显示 —。"
                  >?</span
                >
              </div>
              <div class="stat-value">{{ disposed > 0 ? pct(anim.confirmRate) : '—' }}</div>
              <div class="stat-sub">
                {{ disposed > 0 ? `已确认恶意 ÷ 已处置（约 ${disposed} 条）` : '暂无已处置告警' }}
              </div>
            </div>
            <div class="stat-card stat-card--static">
              <div class="stat-label">
                误报率
                <span
                  class="q-mark"
                  role="note"
                  tabindex="0"
                  title="标记误报 ÷ 已处置；分母为 0（尚无已处置告警）时显示 —。"
                  aria-label="口径说明：误报率 = 标记误报 ÷ 已处置，分母为 0（尚无已处置告警）时显示 —。"
                  >?</span
                >
              </div>
              <div class="stat-value">{{ disposed > 0 ? pct(anim.fpRate) : '—' }}</div>
              <div class="stat-sub">
                {{ disposed > 0 ? `标记误报 ÷ 已处置（约 ${disposed} 条）` : '暂无已处置告警' }}
              </div>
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
            <div
              ref="trendEl"
              class="chart"
              role="img"
              aria-label="近 7 日扫描与告警趋势图：具体数值见下方「近 7 日趋势数据」表格"
            ></div>
            <table class="sr-only" aria-label="近 7 日趋势数据">
              <caption>
                近 7 日扫描与告警趋势数据
              </caption>
              <thead>
                <tr>
                  <th scope="col">日期</th>
                  <th scope="col">扫描邮件</th>
                  <th scope="col">告警数</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="d in stats.trend_7d" :key="d.date">
                  <th scope="row">{{ d.date }}</th>
                  <td>{{ d.scanned }}</td>
                  <td>{{ d.alerts }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div class="card card-hud spotlight-surface" @pointermove="onSpotlight">
            <div class="card-title">
              <span>钓鱼手段分布（5 大维度）</span>
            </div>
            <div
              ref="dimEl"
              class="chart"
              role="img"
              aria-label="钓鱼手段分布雷达图：具体数值见下方「钓鱼手段分布数据」表格"
            ></div>
            <table class="sr-only" aria-label="钓鱼手段分布数据">
              <caption>
                五大攻击维度的命中告警数
              </caption>
              <thead>
                <tr>
                  <th scope="col">维度</th>
                  <th scope="col">命中告警数</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="d in stats.attack_dimension_distribution" :key="d.dimension">
                  <th scope="row">{{ d.dimension }}</th>
                  <td>{{ d.count }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="card card-hud section-gap">
          <div class="card-title">
            <span>
              同源钓鱼攻击追踪
              <span
                class="q-mark"
                role="note"
                tabindex="0"
                title="同源钓鱼（同源攻击）：多个员工收到相同发件域或同一恶意附件的邮件时，平台把它们的告警归并成一条攻击链。"
                aria-label="口径说明：同源钓鱼（同源攻击）指多个员工收到相同发件域或同一恶意附件的邮件时，平台把它们的告警归并成一条同源钓鱼战役。"
                >?</span
              >
            </span>
            <span class="campaign-tools">
              <span class="muted small">点击攻击特征或发件域名可在告警中心打开对应告警</span>
              <span class="sort-group" role="group" aria-label="同源钓鱼表排序方式">
                <span class="muted small">排序</span>
                <button
                  v-for="opt in campaignSortOptions"
                  :key="opt.key"
                  type="button"
                  class="sort-btn"
                  :class="{ 'is-active': campaignSort === opt.key }"
                  :aria-pressed="campaignSort === opt.key"
                  @click="campaignSort = opt.key"
                >
                  {{ opt.label }}
                </button>
              </span>
            </span>
          </div>
          <div v-if="!stats.campaigns || stats.campaigns.length === 0" class="empty-note">
            <div>暂无同源攻击：多个员工收到相同发件域或恶意附件时会自动归并。</div>
            <div class="muted small">
              若期望有数据，请先确认员工端 Agent 已上报——加载失败时这张表也是空的，重试一次即可确认。
            </div>
          </div>
          <div v-else class="table-scroll">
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
                <tr v-for="c in visibleCampaigns" :key="c.id">
                  <td class="mono">#{{ c.id }}</td>
                  <td class="cell-strong">
                    <router-link
                      :to="alertsLink(c.sender_domain)"
                      class="cell-link"
                      :title="`查看 ${c.sender_domain} 相关的全部告警`"
                    >
                      {{ c.title }}
                    </router-link>
                  </td>
                  <td class="mono domain-cell">
                    <router-link
                      :to="alertsLink(c.sender_domain)"
                      class="cell-link cell-link--mono"
                      :title="`查看 ${c.sender_domain} 相关的全部告警`"
                    >
                      {{ c.sender_domain }}
                    </router-link>
                  </td>
                  <td>
                    <span v-for="b in c.bait_tags" :key="b" class="pill pill-spaced">{{ b }}</span>
                    <span v-if="!c.bait_tags.length" class="muted">—</span>
                  </td>
                  <td>
                    <span class="tag tag-neutral">{{ c.alert_count }} 封</span>
                  </td>
                  <td class="tabular">{{ c.affected_users }} 人</td>
                  <td class="small muted mono nowrap">{{ fmtTime(c.first_seen) }}</td>
                  <td class="small muted mono nowrap">
                    <span>{{ fmtTime(c.last_seen) }}</span>
                    <router-link
                      :to="alertsLink(c.sender_domain)"
                      class="drill-cue"
                      :title="`查看 ${c.sender_domain} 攻击链的全部告警`"
                      :aria-label="`查看 ${c.sender_domain} 攻击链的全部告警`"
                    >
                      查看
                    </router-link>
                  </td>
                </tr>
              </tbody>
            </table>
            <div v-if="hiddenCampaigns > 0 || showAllCampaigns" class="table-more">
              <button
                type="button"
                class="more-btn"
                :aria-expanded="showAllCampaigns"
                @click="toggleCampaigns"
              >
                {{ showAllCampaigns ? '收起，只看前 10 条' : `查看全部 ${campaignTotal} 条` }}
              </button>
              <span v-if="!showAllCampaigns && hiddenCampaigns > 0" class="muted small">
                已按{{ CAMPAIGN_SORT_LABELS[campaignSort] }}排序，另有 {{ hiddenCampaigns }} 条未展开
              </span>
            </div>
          </div>
        </div>
      </template>

      <div v-else-if="!errorMsg" class="card empty-card">
        <svg class="empty-icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <path d="M4 7.5h16M4 12h16M4 16.5h9" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" />
        </svg>
        <div class="empty-title">尚无检测数据</div>
        <div class="empty-note">
          请确认员工端 Agent 已上报，或到「规则与设备」检查设备绑定状态。
        </div>
      </div>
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
  color: var(--muted);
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
  color: var(--muted-soft);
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
  opacity: 0.62;
  cursor: pointer;
  transition:
    opacity 0.16s ease,
    background-color 0.16s ease;
}
@media (hover: hover) and (pointer: fine) {
  td:hover .drill-cue,
  tr:focus-within .drill-cue {
    opacity: 1;
  }

  .drill-cue:hover {
    opacity: 1;
    background: rgba(20, 184, 166, 0.24);
  }
}

.drill-cue:focus-visible {
  opacity: 1;
  outline: 2px solid var(--teal-bright);
  outline-offset: 2px;
}

/* 同源钓鱼表的排序控件与「查看全部」入口 */
.campaign-tools {
  display: inline-flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}

.sort-group {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.sort-btn {
  border: 1px solid var(--line);
  background: transparent;
  color: var(--muted);
  font-size: 11.5px;
  font-weight: 600;
  padding: 3px 9px;
  border-radius: 7px;
  cursor: pointer;
  white-space: nowrap;
  transition:
    color 0.15s ease,
    border-color 0.15s ease,
    background-color 0.15s ease;
}

.sort-btn.is-active {
  color: var(--teal-bright);
  border-color: rgba(45, 212, 191, 0.42);
  background: rgba(20, 184, 166, 0.14);
}

@media (hover: hover) and (pointer: fine) {
  .sort-btn:hover {
    color: var(--teal-bright);
    border-color: rgba(45, 212, 191, 0.42);
  }
}

.table-more {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  margin-top: 12px;
}

.more-btn {
  border: 1px solid var(--line);
  background: rgba(20, 184, 166, 0.08);
  color: var(--teal-bright);
  font-size: 12px;
  font-weight: 600;
  padding: 5px 12px;
  border-radius: 8px;
  cursor: pointer;
  transition:
    background-color 0.15s ease,
    border-color 0.15s ease;
}

@media (hover: hover) and (pointer: fine) {
  .more-btn:hover {
    background: rgba(20, 184, 166, 0.16);
    border-color: rgba(45, 212, 191, 0.42);
  }
}

.sort-btn:focus-visible,
.more-btn:focus-visible {
  outline: 2px solid var(--teal-bright);
  outline-offset: 2px;
}
</style>
