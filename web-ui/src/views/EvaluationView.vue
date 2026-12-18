<script setup lang="ts">
import { computed, onMounted, ref, shallowRef } from 'vue'
import { NButton, NSpin } from 'naive-ui'
import { api } from '../api/client'

interface DetailSample {
  id: string
  category: string
  predicted?: string
  expected_level?: string
  got_level?: string
  expected_score?: number
  got_score?: number
  expected_rules?: string[]
  got_rules?: string[]
  ok?: boolean
  elapsed_ms?: number
}

interface CoverageInfo {
  triggered?: number
  total?: number
  missing?: string[]
}

interface EvaluationReport {
  available?: boolean
  generated_at?: string
  rules_version?: string
  samples?: number
  confusion_matrix?: { TP?: number; FN?: number; FP?: number; TN?: number }
  detection_rate?: number
  false_positive_rate?: number
  malicious_total?: number
  normal_total?: number
  crashes?: number
  timing_ms?: { mean?: number; p50?: number; p95?: number; max?: number }
  acceptance?: Record<string, boolean>
  coverage?: CoverageInfo
  details?: DetailSample[]
  detail?: string
}

const loading = shallowRef(false)
const errorMsg = shallowRef('')
const report = ref<EvaluationReport | null>(null)

const CATEGORY_LABELS: Record<string, string> = {
  malicious: '恶意样本',
  normal: '正常邮件',
  malformed: '畸形样本',
}

const details = computed<DetailSample[]>(() => report.value?.details ?? [])

/** 规则全集：优先取评测样本里出现过的规则 id（保持稳定排序），失败时退化为空。 */
const ruleIds = computed<string[]>(() => {
  const set = new Set<string>()
  for (const d of details.value) {
    for (const r of d.got_rules || []) set.add(r)
    for (const r of d.expected_rules || []) set.add(r)
  }
  return [...set].sort()
})

/** 每条规则在样本上的命中数（按 got_rules 统计，去重样本）。 */
const ruleHitCounts = computed<Map<string, number>>(() => {
  const m = new Map<string, number>()
  for (const id of ruleIds.value) m.set(id, 0)
  for (const d of details.value) {
    for (const r of new Set(d.got_rules || [])) {
      m.set(r, (m.get(r) ?? 0) + 1)
    }
  }
  return m
})

const ruleHitRows = computed(() =>
  ruleIds.value
    .map((id) => ({ rule_id: id, hits: ruleHitCounts.value.get(id) ?? 0 }))
    .sort((a, b) => b.hits - a.hits || a.rule_id.localeCompare(b.rule_id))
)

const maxRuleHits = computed(() => Math.max(1, ...ruleHitRows.value.map((r) => r.hits)))

/** 30×21 命中热图：行 = 样本，列 = 规则，单元格 = 是否命中（1/0）。 */
const heatmapRows = computed(() =>
  details.value.map((d) => {
    const hit = new Set(d.got_rules || [])
    return {
      id: d.id,
      category: d.category,
      categoryLabel: CATEGORY_LABELS[d.category] || d.category,
      cells: ruleIds.value.map((rid) => (hit.has(rid) ? 1 : 0)),
      hitCount: hit.size,
    }
  })
)

/** AC-B8：恶意样本平均命中条数 + 多规则（≥2 条）命中占比，全部从 details 计算。 */
const b8 = computed(() => {
  const malicious = details.value.filter((d) => d.category === 'malicious')
  const totalHits = malicious.reduce((acc, d) => acc + (d.got_rules?.length ?? 0), 0)
  const multi = malicious.filter((d) => (d.got_rules?.length ?? 0) >= 2).length
  const avg = malicious.length ? totalHits / malicious.length : 0
  return {
    maliciousCount: malicious.length,
    totalHits,
    avg: Number(avg.toFixed(2)),
    multi,
    multiRatio: malicious.length ? `${multi}/${malicious.length}` : '—',
  }
})

/** 规则覆盖：优先用 report.coverage；评测报告暂未带该字段时用「样本里出现过的规则去重数」兼容。 */
const coverage = computed(() => {
  const c = report.value?.coverage
  if (c && typeof c.total === 'number') {
    const triggered = Number(c.triggered ?? 0)
    return {
      triggered,
      total: Number(c.total),
      missing: c.missing ?? [],
      fromReport: true,
    }
  }
  const total = ruleIds.value.length
  const triggered = ruleIds.value.filter((id) => (ruleHitCounts.value.get(id) ?? 0) > 0).length
  return {
    triggered,
    total,
    missing: ruleIds.value.filter((id) => (ruleHitCounts.value.get(id) ?? 0) === 0),
    fromReport: false,
  }
})

const confusion = computed(() => {
  const cm = report.value?.confusion_matrix ?? {}
  return {
    TP: Number(cm.TP ?? 0),
    FN: Number(cm.FN ?? 0),
    FP: Number(cm.FP ?? 0),
    TN: Number(cm.TN ?? 0),
  }
})

const timing = computed(() => report.value?.timing_ms ?? {})

function pct(v: number | undefined | null): string {
  if (v === undefined || v === null || !Number.isFinite(v)) return '—'
  return `${(v * 100).toFixed(1)}%`
}

function ms(v: number | undefined | null): string {
  if (v === undefined || v === null || !Number.isFinite(v)) return '—'
  return `${v} ms`
}

function fmtTime(t: string | null | undefined): string {
  if (!t) return '—'
  return t.replace('T', ' ').slice(0, 19)
}

async function load() {
  loading.value = true
  errorMsg.value = ''
  try {
    report.value = await api<EvaluationReport>('/api/v1/evaluation/report')
  } catch (e: any) {
    errorMsg.value = e?.message || '加载评测报告失败'
    report.value = null
  } finally {
    loading.value = false
  }
}

onMounted(load)
</script>

<template>
  <div>
    <div class="page-head">
      <div>
        <h2 class="page-title">评测与规则覆盖</h2>
        <div class="page-sub">
          {{ report?.samples ?? 32 }} 封评测样本 × 21 条白盒规则的端到端评测结果：混淆矩阵、检出与误报、耗时分布、逐规则命中
        </div>
      </div>
      <div class="toolbar">
        <span v-if="report?.generated_at" class="tag tag-info tabular">
          生成于 {{ fmtTime(report.generated_at) }}
        </span>
        <NButton secondary :loading="loading" @click="load">刷新</NButton>
      </div>
    </div>

    <div v-if="errorMsg" class="card error-card" role="alert">
      <div class="error-title">加载评测报告失败</div>
      <div class="error-hint">{{ errorMsg }}</div>
    </div>

    <NSpin :show="loading">
      <div v-if="report && report.available === false" class="card empty-card" data-testid="evaluation-empty">
        <div class="empty-title">暂无评测报告</div>
        <div class="empty-note">
          服务端还没有生成评测数据：可运行
          <span class="mono">python sandbox-eval/run_evaluation.py</span> 重新生成后刷新本页。
        </div>
        <div v-if="report.detail" class="muted small mono">{{ report.detail }}</div>
      </div>

      <template v-else-if="report">
        <div class="card card-hud">
          <div class="card-title">
            <span>评测概览</span>
            <span class="tag tag-info">样本 {{ report.samples ?? details.length }} 封</span>
          </div>
          <div class="eval-grid">
            <div class="stat-card stat-card--static">
              <div class="stat-label">检出率</div>
              <div class="stat-value" data-testid="detection-rate">{{ pct(report.detection_rate) }}</div>
              <div class="stat-sub">恶意样本 {{ report.malicious_total ?? '—' }} 封中被检出</div>
            </div>
            <div class="stat-card stat-card--static">
              <div class="stat-label">误报率</div>
              <div class="stat-value" data-testid="false-positive-rate">{{
                pct(report.false_positive_rate)
              }}</div>
              <div class="stat-sub">正常邮件 {{ report.normal_total ?? '—' }} 封中被误判</div>
            </div>
            <div class="stat-card stat-card--static">
              <div class="stat-label">P50 耗时</div>
              <div class="stat-value">{{ ms(timing.p50) }}</div>
              <div class="stat-sub">中位数 · 均值 {{ ms(timing.mean) }}</div>
            </div>
            <div class="stat-card stat-card--static">
              <div class="stat-label">P95 耗时</div>
              <div class="stat-value">{{ ms(timing.p95) }}</div>
              <div class="stat-sub">最大 {{ ms(timing.max) }}</div>
            </div>
          </div>
        </div>

        <div class="grid-2 section-gap">
          <div class="card card-hud">
            <div class="card-title">
              <span>混淆矩阵</span>
              <span class="muted small">恶意 {{ report.malicious_total ?? '—' }} · 正常 {{ report.normal_total ?? '—' }}</span>
            </div>
            <table class="data" data-testid="confusion-matrix">
              <thead>
                <tr>
                  <th></th>
                  <th>判定为可疑</th>
                  <th>判定为安全</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <th scope="row">实际恶意</th>
                  <td class="tabular">
                    <span class="tag tag-high">TP {{ confusion.TP }}</span>
                  </td>
                  <td class="tabular">
                    <span class="tag tag-medium">FN {{ confusion.FN }}</span>
                  </td>
                </tr>
                <tr>
                  <th scope="row">实际正常</th>
                  <td class="tabular">
                    <span class="tag tag-medium">FP {{ confusion.FP }}</span>
                  </td>
                  <td class="tabular">
                    <span class="tag tag-low">TN {{ confusion.TN }}</span>
                  </td>
                </tr>
              </tbody>
            </table>
            <div class="muted small" style="margin-top: 8px">
              崩溃数 {{ report.crashes ?? '—' }} ·
              <template v-if="report.rules_version">规则版本 {{ report.rules_version }}</template>
            </div>
          </div>

          <div class="card card-hud">
            <div class="card-title">
              <span>规则覆盖</span>
              <span class="tag" :class="coverage.triggered === coverage.total ? 'tag-low' : 'tag-medium'">
                <span data-testid="coverage-ratio">{{ coverage.triggered }}/{{ coverage.total }}</span>
              </span>
            </div>
            <div class="coverage-bar" role="img" :aria-label="`规则覆盖 ${coverage.triggered} / ${coverage.total}`">
              <span
                class="coverage-fill"
                :style="{ width: `${coverage.total ? (coverage.triggered / coverage.total) * 100 : 0}%` }"
              ></span>
            </div>
            <div class="muted small" style="margin-top: 8px">
              <template v-if="coverage.fromReport">
                评测报告自带 coverage 字段：已触发 {{ coverage.triggered }} / 共 {{ coverage.total }} 条。
              </template>
              <template v-else>
                评测报告暂未提供 coverage 字段，此处由样本命中规则去重数统计得出（已触发
                {{ coverage.triggered }} / 共 {{ coverage.total }} 条）。
              </template>
            </div>
            <div v-if="coverage.missing.length" class="muted small" style="margin-top: 6px">
              未触发：<span class="mono">{{ coverage.missing.join('、') }}</span>
            </div>
            <div v-else class="muted small" style="margin-top: 6px">{{ coverage.total }} 条规则全部有样本命中。</div>
          </div>
        </div>

        <div class="card card-hud section-gap">
          <div class="card-title">
            <span>一告警多规则（AC-B8）</span>
            <span class="tag tag-info">按样本明细计算</span>
          </div>
          <div class="eval-grid">
            <div class="stat-card stat-card--static">
              <div class="stat-label">恶意样本平均命中条数</div>
              <div class="stat-value" data-testid="avg-rules-per-malicious">{{ b8.avg }}</div>
              <div class="stat-sub">
                共 {{ b8.totalHits }} 条命中 ÷ {{ b8.maliciousCount }} 封恶意样本
              </div>
            </div>
            <div class="stat-card stat-card--static">
              <div class="stat-label">多规则命中（≥2 条）</div>
              <div class="stat-value" data-testid="multi-rule-ratio">{{ b8.multiRatio }}</div>
              <div class="stat-sub">一封恶意邮件往往同时触发多条规则</div>
            </div>
            <div class="stat-card stat-card--static">
              <div class="stat-label">样本总数</div>
              <div class="stat-value">{{ details.length }}</div>
              <div class="stat-sub">含正常 / 恶意 / 畸形样本</div>
            </div>
            <div class="stat-card stat-card--static">
              <div class="stat-label">命中矩阵规模</div>
              <div class="stat-value">{{ heatmapRows.length }}×{{ ruleIds.length }}</div>
              <div class="stat-sub">样本 × 规则</div>
            </div>
          </div>
        </div>

        <div class="card card-hud section-gap">
          <div class="card-title">
            <span>每条规则命中数</span>
            <span class="muted small">按评测样本的 got_rules 统计</span>
          </div>
          <div style="overflow-x: auto">
            <table class="data" data-testid="rule-hit-table">
              <thead>
                <tr>
                  <th>规则编号</th>
                  <th>命中数</th>
                  <th>占比</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="r in ruleHitRows" :key="r.rule_id">
                  <td class="mono" style="font-weight: 600; color: var(--ink)">{{ r.rule_id }}</td>
                  <td class="tabular">{{ r.hits }}</td>
                  <td style="min-width: 160px">
                    <div class="hit-track" aria-hidden="true">
                      <div
                        class="hit-fill"
                        :style="{ width: `${(r.hits / maxRuleHits) * 100}%` }"
                      ></div>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="card card-hud section-gap">
          <div class="card-title">
            <span>命中热图（样本 × 规则）</span>
            <span class="muted small">{{ heatmapRows.length }} 行 × {{ ruleIds.length }} 列 · 深色 = 命中</span>
          </div>
          <div style="overflow-x: auto">
            <table class="data heatmap" data-testid="hit-heatmap">
              <thead>
                <tr>
                  <th scope="col" class="hm-corner">样本</th>
                  <th
                    v-for="rid in ruleIds"
                    :key="rid"
                    scope="col"
                    class="hm-col-head"
                    :title="rid"
                  >
                    <span class="hm-col-text">{{ rid }}</span>
                  </th>
                  <th scope="col">命中数</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="row in heatmapRows" :key="row.id">
                  <th scope="row" class="hm-row-head">
                    <span class="mono">{{ row.id }}</span>
                    <span class="hm-cat">{{ row.categoryLabel }}</span>
                  </th>
                  <td
                    v-for="(cell, i) in row.cells"
                    :key="`${row.id}-${ruleIds[i]}`"
                    class="hm-cell"
                    :class="{ 'is-hit': cell === 1 }"
                    :title="`${row.id} · ${ruleIds[i]} · ${cell === 1 ? '命中' : '未命中'}`"
                  >
                    <span class="sr-only">{{ cell === 1 ? '命中' : '未命中' }}</span>
                  </td>
                  <td class="tabular">{{ row.hitCount }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </template>

      <div v-else-if="!loading && !errorMsg" class="card empty-card">
        <div class="empty-title">暂无数据</div>
        <div class="empty-note">点击「刷新」重新加载评测报告。</div>
      </div>
    </NSpin>
  </div>
</template>

<style scoped>
.eval-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 12px;
}

.coverage-bar {
  height: 8px;
  border-radius: 999px;
  background: var(--line);
  overflow: hidden;
}

.coverage-fill {
  display: block;
  height: 100%;
  border-radius: 999px;
  background: linear-gradient(90deg, var(--teal), var(--teal-bright));
  transition: width 0.35s var(--ease-out);
}

.hit-track {
  width: 100%;
  height: 8px;
  border-radius: 999px;
  background: var(--line);
  overflow: hidden;
}

.hit-fill {
  height: 100%;
  border-radius: 999px;
  background: linear-gradient(90deg, var(--teal), var(--teal-bright));
  transition: width 0.3s var(--ease-out);
}

.heatmap {
  border-collapse: separate;
  border-spacing: 0;
  font-size: 11px;
}

.heatmap th,
.heatmap td {
  padding: 3px 4px;
  text-align: center;
  white-space: nowrap;
}

.hm-corner {
  text-align: left;
}

.hm-col-head {
  min-width: 22px;
  font-weight: 500;
  color: var(--muted-soft);
}

.hm-col-text {
  display: inline-block;
  writing-mode: vertical-rl;
  transform: rotate(180deg);
  font-family: 'Fira Code', 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 10px;
  line-height: 1.1;
  letter-spacing: -0.02em;
}

.hm-row-head {
  position: sticky;
  left: 0;
  text-align: left;
  background: var(--surface-solid);
  color: var(--ink);
  font-weight: 600;
  padding-right: 10px;
}

.hm-cat {
  display: block;
  font-size: 10px;
  font-weight: 400;
  color: var(--muted);
}

.hm-cell {
  width: 20px;
  height: 20px;
  border-radius: 4px;
  background: var(--surface-subtle);
  border: 1px solid var(--line-soft);
}

.hm-cell.is-hit {
  background: linear-gradient(135deg, var(--teal), var(--teal-bright));
  border-color: var(--teal-bright);
  box-shadow: 0 0 10px rgba(45, 212, 191, 0.28);
}
</style>
