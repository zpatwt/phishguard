<script setup lang="ts">
import { computed, onMounted, reactive, ref, shallowRef } from 'vue'
import { useRoute } from 'vue-router'
import {
  NButton,
  NDrawer,
  NDrawerContent,
  NInput,
  NModal,
  useDialog,
  useMessage,
} from 'naive-ui'
import { api, copyText } from '../api/client'
import { useAuthStore } from '../stores/auth'

const route = useRoute()
const auth = useAuthStore()
const message = useMessage()
const dialog = useDialog()

const STATUS_LABELS: Record<string, string> = {
  pending: '待处理',
  appealed: '已申诉',
  confirmed_malicious: '确认钓鱼',
  false_positive: '已误报',
}
const RISK_LABELS: Record<string, string> = { HIGH: '高危', MEDIUM: '中危' }
const DIM_LABELS: Record<string, string> = {
  identity_auth: '身份与认证',
  lookalike_domain: '形近仿冒域名',
  phishing_url: '链接与 HTML 欺骗',
  attachment_magic: '附件魔数家族',
  blacklist_bait: '黑名单与诱饵内容',
}

const filters = reactive({
  risk_level: '',
  status: '',
  sender_domain: '',
  retro_tagged: false,
})
const hasActiveFilter = computed(
  () => Boolean(filters.risk_level || filters.status || filters.sender_domain.trim() || filters.retro_tagged)
)

const items = ref<any[]>([])
const total = shallowRef(0)
const limit = 20
const offset = shallowRef(0)
const loading = shallowRef(false)
const errorMsg = shallowRef('')

const detailOpen = shallowRef(false)
const selected = ref<any | null>(null)
const appealOpen = shallowRef(false)
const appealReason = shallowRef('')
const acting = shallowRef(false)

const role = computed(() => auth.role)
const page = computed(() => Math.floor(offset.value / limit) + 1)
const pages = computed(() => Math.max(1, Math.ceil(total.value / limit)))

/* 算分板：全部数值来自接口返回的 verdict，任何字段缺失时由接口值推导或显示 — */
const scoreboard = computed(() => {
  const v = selected.value?.verdict
  const evs: any[] = v?.evidences || []
  const computedSum = evs.reduce((acc, e) => acc + Number(e.weight || 0), 0)
  const sumWeights = Number.isFinite(Number(v?.sum_weights)) ? Number(v.sum_weights) : computedSum
  const evFloors = evs.map((e) => Number(e.override_floor ?? 0)).filter((n) => Number.isFinite(n) && n > 0)
  const apiFloor = Number(v?.override_floor)
  const overrideFloor = Number.isFinite(apiFloor) && apiFloor > 0
    ? apiFloor
    : evFloors.length ? Math.max(...evFloors) : 0
  const riskScore = Number.isFinite(Number(v?.risk_score)) ? Number(v.risk_score) : null
  const riskLevel = v?.risk_level || ''
  const sumLabel = v?.sum_weights === undefined || v?.sum_weights === null ? '—' : String(sumWeights)
  const floorLabel = v?.override_floor === undefined || v?.override_floor === null ? (evFloors.length ? String(overrideFloor) : '—') : String(overrideFloor)
  const formula = [
    `Σ 权重 ${sumLabel}` ,
    `floor ${floorLabel}` ,
    `min(100, max(${sumWeights},${overrideFloor})) = ${riskScore ?? '—'}` ,
    riskLevel || '—',
  ].join(' → ')
  const rows = evs.map((e) => ({
    rule_id: e.rule_id,
    dimension: e.dimension,
    dimension_label: DIM_LABELS[e.dimension] || e.dimension || '—',
    weight: Number(e.weight ?? 0),
    summary: e.summary || '—',
    override_floor: e.override_floor !== undefined && e.override_floor !== null ? Number(e.override_floor) : null,
  }))
  return { sumWeights, overrideFloor, riskScore, riskLevel, formula, rows }
})

const selectedStats = computed(() => ({
  sumWeights: scoreboard.value.sumWeights,
  maxFloor: scoreboard.value.overrideFloor > 0 ? scoreboard.value.overrideFloor : null,
}))

const RING_CIRCUMFERENCE = 2 * Math.PI * 25
const ringOffset = computed(() => {
  const score = Math.max(0, Math.min(100, Number(selected.value?.verdict?.risk_score || 0)))
  return RING_CIRCUMFERENCE * (1 - score / 100)
})

async function copyField(text: string | undefined | null, label: string) {
  if (!text) return
  const ok = await copyText(text)
  if (ok) message.success(`已复制${label}`)
}

function fmtTime(t: string | null | undefined): string {
  if (!t) return '—'
  return t.replace('T', ' ').slice(0, 19)
}

function shortSha(s: string): string {
  return s.length > 16 ? `${s.slice(0, 16)}…` : s
}

function evidenceCount(item: any): number {
  return item?.verdict?.evidences?.length ?? 0
}

function scoreScale(score: number | undefined): string {
  const n = Math.max(0, Math.min(100, Number(score || 0))) / 100
  return `scaleX(${n.toFixed(3)})`
}

let reqSeq = 0

async function load() {
  const seq = ++reqSeq
  loading.value = true
  errorMsg.value = ''
  try {
    const q = new URLSearchParams()
    q.set('limit', String(limit))
    q.set('offset', String(offset.value))
    if (filters.risk_level) q.set('risk_level', filters.risk_level)
    if (filters.status) q.set('status', filters.status)
    if (filters.sender_domain.trim()) q.set('sender_domain', filters.sender_domain.trim())
    if (filters.retro_tagged) q.set('retro_tagged', 'true')
    const data = await api<{ items: any[]; total: number }>(`/api/v1/alerts?${q.toString()}`)
    if (seq !== reqSeq) return // 旧请求晚到：丢弃，避免覆盖新筛选结果
    // 数据变少后当前页可能越界：回到最后一个有效页重拉
    if (data.total > 0 && offset.value >= data.total) {
      offset.value = Math.floor((data.total - 1) / limit) * limit
      void load()
      return
    }
    if (data.total === 0 && offset.value !== 0) {
      offset.value = 0
      void load()
      return
    }
    items.value = data.items
    total.value = data.total
  } catch (e: any) {
    if (seq !== reqSeq) return
    errorMsg.value = e?.message || '加载失败'
  } finally {
    if (seq === reqSeq) loading.value = false
  }
}

function search() {
  offset.value = 0
  load()
}

function reset() {
  filters.risk_level = ''
  filters.status = ''
  filters.sender_domain = ''
  filters.retro_tagged = false
  offset.value = 0
  load()
}

function prev() {
  if (offset.value > 0) {
    offset.value = Math.max(0, offset.value - limit)
    load()
  }
}

function next() {
  if (offset.value + limit < total.value) {
    offset.value += limit
    load()
  }
}

async function openDetail(item: any) {
  try {
    selected.value = await api<any>(`/api/v1/alerts/${item.id}`)
    detailOpen.value = true
  } catch (e: any) {
    message.error(e?.message || '加载详情失败')
  }
}

async function refreshDetail() {
  if (!selected.value) return
  try {
    selected.value = await api<any>(`/api/v1/alerts/${selected.value.id}`)
  } catch {
    /* ignore */
  }
}

async function patchVerdict(action: string, reason?: string) {
  if (!selected.value) return
  acting.value = true
  try {
    const res = await api<any>(`/api/v1/alerts/${selected.value.id}/verdict`, {
      method: 'PATCH',
      body: JSON.stringify({ action, reason: reason || null }),
    })
    if (action === 'blocklist') {
      if (res.published_rule_version) {
        message.success(
          `已一键拉黑并发布规则版本 ${res.published_rule_version}，回溯标记 ${res.retro_tagged_count ?? 0} 条历史告警`
        )
      } else {
        message.success('该指标已在黑名单中，告警已置为已确认恶意（未重复发版）')
      }
    } else {
      message.success('处置成功')
    }
    appealOpen.value = false
    await refreshDetail()
    await load()
  } catch (e: any) {
    message.error(e?.message || '操作失败')
  } finally {
    acting.value = false
  }
}

function submitAppeal() {
  if (!appealReason.value.trim()) {
    message.warning('请填写申诉理由')
    return
  }
  patchVerdict('appeal', appealReason.value.trim())
}

function confirmAction(action: string) {
  if (!selected.value) return
  if (action === 'confirm_malicious') {
    dialog.warning({
      title: '确认恶意',
      content: `确认将告警 #${selected.value.id} 标记为「已确认恶意」？`,
      positiveText: '确认',
      negativeText: '取消',
      onPositiveClick: () => {
        patchVerdict('confirm_malicious')
      },
    })
  } else if (action === 'false_positive') {
    dialog.warning({
      title: '标记误报',
      content: `确认将告警 #${selected.value.id} 标记为「已标记误报」？`,
      positiveText: '确认',
      negativeText: '取消',
      onPositiveClick: () => {
        patchVerdict('false_positive', '管理员标记误报')
      },
    })
  } else if (action === 'blocklist') {
    dialog.warning({
      title: '一键拉黑',
      content:
        '将提取该告警的发件域与全部附件 SHA256 加入黑名单，自动发布新规则版本，并把该告警置为已确认恶意；历史未处置的同指标告警会被回溯标记。此操作写入审计且同一事务提交。',
      positiveText: '拉黑并发布',
      negativeText: '取消',
      onPositiveClick: () => {
        patchVerdict('blocklist', '管理员一键拉黑')
      },
    })
  }
}

function openAppeal() {
  appealReason.value = ''
  appealOpen.value = true
}

const activeChip = computed(() => {
  if (!filters.risk_level && !filters.status && !filters.retro_tagged) return 'all'
  if (filters.risk_level === 'HIGH' && !filters.status && !filters.retro_tagged) return 'high'
  if (filters.risk_level === 'MEDIUM' && !filters.status && !filters.retro_tagged) return 'medium'
  if (filters.status === 'pending' && !filters.risk_level && !filters.retro_tagged) return 'pending'
  if (filters.status === 'appealed' && !filters.risk_level && !filters.retro_tagged) return 'appealed'
  if (filters.retro_tagged && !filters.risk_level && !filters.status) return 'retro'
  return 'custom'
})

function applyQuickChip(preset: 'all' | 'high' | 'medium' | 'pending' | 'appealed' | 'retro') {
  filters.risk_level = ''
  filters.status = ''
  filters.retro_tagged = false
  if (preset === 'all') {
    filters.sender_domain = ''
  } else if (preset === 'high') filters.risk_level = 'HIGH'
  else if (preset === 'medium') filters.risk_level = 'MEDIUM'
  else if (preset === 'pending') filters.status = 'pending'
  else if (preset === 'appealed') filters.status = 'appealed'
  else if (preset === 'retro') filters.retro_tagged = true
  search()
}

onMounted(() => {
  if (typeof route.query.sender_domain === 'string' && route.query.sender_domain.trim()) {
    filters.sender_domain = route.query.sender_domain.trim()
  }
  load()
})
</script>

<template>
  <div>
    <div class="page-head">
      <div>
        <h2 class="page-title">可疑告警</h2>
        <div class="page-sub">
          {{
            role === 'employee'
              ? '查看您收到的可疑邮件检测依据；如确认误判可提交申诉'
              : role === 'admin'
                ? '查看每封可疑邮件的命中依据，确认钓鱼或一键拉黑同类发件域与附件'
                : '只读查看可疑告警与管理员处置结果'
          }}
        </div>
      </div>
      <div class="toolbar">
        <span class="tag tag-info tabular">共 {{ total }} 条</span>
        <NButton secondary :loading="loading" @click="load">刷新</NButton>
      </div>
    </div>

    <div class="card card-hud">
      <div class="filters" style="justify-content: space-between; align-items: center; margin-bottom: 14px">
        <div class="quick-chips" style="margin-bottom: 0" role="group" aria-label="快捷筛选">
          <button type="button" class="chip-btn" :class="{ 'is-active': activeChip === 'all' }" @click="applyQuickChip('all')">全部</button>
          <button type="button" class="chip-btn" :class="{ 'is-active': activeChip === 'pending' }" @click="applyQuickChip('pending')">待处理</button>
          <button type="button" class="chip-btn" :class="{ 'is-active': activeChip === 'high' }" @click="applyQuickChip('high')">高危</button>
          <button type="button" class="chip-btn" :class="{ 'is-active': activeChip === 'medium' }" @click="applyQuickChip('medium')">中危</button>
          <button type="button" class="chip-btn" :class="{ 'is-active': activeChip === 'appealed' }" @click="applyQuickChip('appealed')">已申诉</button>
          <button type="button" class="chip-btn" :class="{ 'is-active': activeChip === 'retro' }" @click="applyQuickChip('retro')">黑名单关联</button>
        </div>

        <div class="toolbar">
          <NInput
            v-model:value="filters.sender_domain"
            placeholder="按发件域名搜索（支持部分匹配，如 finance）"
            clearable
            :input-props="{ id: 'alerts-sender-domain', name: 'sender_domain', autocomplete: 'off' }"
            style="width: 240px"
            @keyup.enter="search"
          />
          <NButton type="primary" @click="search">搜索</NButton>
          <NButton v-if="hasActiveFilter" secondary @click="reset">清空</NButton>
        </div>
      </div>

      <div v-if="errorMsg" class="err">{{ errorMsg }}</div>
      <div v-if="!loading && items.length === 0" class="empty-box">
        <div class="empty-title">暂无符合条件的告警</div>
        <div class="muted small">可通过客户端导入并上报样本，或点击「全部」清空筛选条件与搜索关键词。</div>
      </div>
      <div v-else style="overflow-x: auto">
        <table class="data">
          <thead>
            <tr>
              <th>编号</th>
              <th>发现时间</th>
              <th>发件域名</th>
              <th>风险等级与评分</th>
              <th>当前状态</th>
              <th>命中依据</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="it in items"
              :key="it.id"
              class="clickable"
              :class="{ 'row-high': it.verdict?.risk_level === 'HIGH' }"
              tabindex="0"
              :aria-label="`打开告警 #${it.id} 详情`"
              @click="openDetail(it)"
              @keydown.enter.self="openDetail(it)"
              @keydown.space.self.prevent="openDetail(it)"
            >
              <td class="mono">#{{ it.id }}</td>
              <td class="small mono muted">{{ fmtTime(it.created_at) }}</td>
              <td class="mono domain-cell" style="font-weight: 600; color: var(--ink)">
                {{ it.mail_meta?.sender_domain }}
              </td>
              <td>
                <div class="score-meter">
                  <span
                    class="tag"
                    :class="it.verdict?.risk_level === 'HIGH' ? 'tag-high' : 'tag-medium'"
                  >
                    {{ RISK_LABELS[it.verdict?.risk_level] || it.verdict?.risk_level }} · {{ it.verdict?.risk_score }}
                  </span>
                  <span class="score-track" aria-hidden="true">
                    <span
                      class="score-fill"
                      :class="it.verdict?.risk_level === 'HIGH' ? 'is-high' : 'is-medium'"
                      :style="{ transform: scoreScale(it.verdict?.risk_score) }"
                    ></span>
                  </span>
                </div>
              </td>
              <td>
                <span class="tag" :class="`tag-${it.verdict_status}`">
                  {{ STATUS_LABELS[it.verdict_status] || it.verdict_status }}
                </span>
                <span
                  v-if="it.retro_tags && it.retro_tags.length"
                  class="tag tag-retro"
                  style="margin-left: 4px"
                >
                  黑名单关联
                </span>
              </td>
              <td class="tabular">{{ evidenceCount(it) }} 条</td>
              <td>
                <NButton size="tiny" secondary @click.stop="openDetail(it)">详情</NButton>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="pager">
        <span class="tabular">共 {{ total }} 条 · 第 {{ page }} / {{ pages }} 页</span>
        <NButton size="small" :disabled="offset === 0" @click="prev">上一页</NButton>
        <NButton size="small" :disabled="offset + limit >= total" @click="next">下一页</NButton>
      </div>
    </div>

    <NDrawer v-model:show="detailOpen" :width="620" placement="right">
      <NDrawerContent v-if="selected" :title="`告警 #${selected.id} 详情`" closable>
        <div class="drawer-banner">
          <div>
            <div class="toolbar" style="margin-bottom: 6px">
              <span
                class="tag"
                :class="selected.verdict?.risk_level === 'HIGH' ? 'tag-high' : 'tag-medium'"
              >
                {{ RISK_LABELS[selected.verdict?.risk_level] || selected.verdict?.risk_level }} · {{ selected.verdict?.risk_score }} 分
              </span>
              <span class="tag" :class="`tag-${selected.verdict_status}`">
                {{ STATUS_LABELS[selected.verdict_status] || selected.verdict_status }}
              </span>
              <span v-if="selected.retro_tags?.length" class="tag tag-retro">
                黑名单关联 {{ selected.retro_tags.length }} 项
              </span>
            </div>
            <div class="small muted">
              规则加分和 {{ selectedStats.sumWeights }}
              <template v-if="selectedStats.maxFloor !== null">
                · 触发保底 {{ selectedStats.maxFloor }} 分
              </template>
              · 满分 100
            </div>
          </div>
          <div class="drawer-ring">
            <svg width="64" height="64" viewBox="0 0 64 64" aria-hidden="true">
              <circle
                cx="32"
                cy="32"
                r="25"
                fill="none"
                stroke="rgba(148,163,184,0.22)"
                stroke-width="5"
              />
              <circle
                cx="32"
                cy="32"
                r="25"
                fill="none"
                :stroke="selected.verdict?.risk_level === 'HIGH' ? '#FB7185' : '#FBBF24'"
                stroke-width="5"
                stroke-linecap="round"
                :stroke-dasharray="RING_CIRCUMFERENCE"
                :stroke-dashoffset="ringOffset"
                transform="rotate(-90 32 32)"
                class="ring-arc"
              />
            </svg>
            <div class="drawer-score-num">{{ selected.verdict?.risk_score }}</div>
          </div>
        </div>

        <div class="card">
          <div class="card-title">发件信息摘要</div>
          <div class="kv">
            <div class="k">发件域名</div>
            <div class="mono">{{ selected.mail_meta?.sender_domain }}</div>
            <div class="k">回复域名</div>
            <div class="mono">{{ selected.mail_meta?.reply_to_domain || '—' }}</div>
            <div class="k">收信时段</div>
            <div class="mono">{{ selected.received_hour }} 时</div>
            <div class="k">主题特征</div>
            <div>
              {{ selected.mail_meta?.subject_length }} 字 ·
              {{ (selected.mail_meta?.subject_bait_tags || []).join('、') || '无诱饵词' }}
            </div>
            <div class="k">发件身份校验</div>
            <div>
              SPF {{ selected.mail_meta?.auth_header_status?.spf }} · DKIM
              {{ selected.mail_meta?.auth_header_status?.dkim }} · DMARC
              {{ selected.mail_meta?.auth_header_status?.dmarc }} · 发件人冲突
              {{ selected.mail_meta?.auth_header_status?.header_conflict ? '是' : '否' }}
            </div>
            <div class="k">可疑链接域名</div>
            <div class="mono">
              <template v-if="selected.indicators?.suspicious_url_domains?.length">
                <span
                  v-for="u in selected.indicators.suspicious_url_domains"
                  :key="u"
                  class="pill is-copy"
                  style="margin-right: 4px"
                  role="button"
                  tabindex="0"
                  title="点击复制域名"
                  :aria-label="`复制可疑域名 ${u}`"
                  @click="copyField(u, '可疑域名')"
                  @keydown.enter.prevent="copyField(u, '可疑域名')"
                  @keydown.space.prevent="copyField(u, '可疑域名')"
                >
                  {{ u }}
                </span>
              </template>
              <span v-else>—</span>
            </div>
            <div class="k">本机定位编号</div>
            <div class="mono">
              <span
                class="copyable"
                role="button"
                tabindex="0"
                title="点击复制，在员工本机执行 phishguard lookup 反查"
                :aria-label="`复制本机定位编号 ${selected.local_case_id}`"
                @click="copyField(selected.local_case_id, '本机定位编号')"
                @keydown.enter.prevent="copyField(selected.local_case_id, '本机定位编号')"
                @keydown.space.prevent="copyField(selected.local_case_id, '本机定位编号')"
              >
                {{ selected.local_case_id }}
              </span>
            </div>
            <div class="k">检测规则版本</div>
            <div class="mono">
              {{ selected.rule_bundle_version }}
            </div>
          </div>
        </div>

        <div
          v-if="selected.retro_tags && selected.retro_tags.length"
          class="card section-gap retro-panel"
        >
          <div class="card-title">历史黑名单关联命中</div>
          <div v-for="(t, i) in selected.retro_tags" :key="i" class="small" style="margin-bottom: 4px">
            <span class="tag tag-retro">{{ t.blacklist_type }}</span>
            <span class="mono" style="margin-left: 6px">{{ t.blacklist_value }}</span>
            <span class="muted">
              · 规则版本 {{ t.rule_version }} · {{ fmtTime(t.tagged_at) }}
            </span>
          </div>
        </div>

        <div class="card section-gap">
          <div class="card-title">算分板（命中 {{ scoreboard.rows.length }} 条规则）</div>
          <div class="score-formula" aria-label="风险分算式">
            <span class="mono">{{ scoreboard.formula }}</span>
          </div>
          <div v-if="scoreboard.rows.length === 0" class="muted small">接口未返回命中证据</div>
          <div v-else style="overflow-x: auto">
            <table class="data scoreboard">
              <thead>
                <tr>
                  <th>规则ID</th>
                  <th>维度</th>
                  <th>权重</th>
                  <th>证据</th>
                  <th>贡献分</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="row in scoreboard.rows" :key="row.rule_id">
                  <td class="mono" style="font-weight: 600; color: var(--ink)">{{ row.rule_id }}</td>
                  <td class="small">{{ row.dimension_label }}</td>
                  <td class="tabular">{{ row.weight }}</td>
                  <td class="small muted">{{ row.summary }}</td>
                  <td class="tabular">
                    <span>{{ row.weight }}</span>
                    <span v-if="row.override_floor !== null" class="tag tag-high" style="margin-left: 6px">
                      保底 {{ row.override_floor }}
                    </span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <div class="muted small" style="margin-top: 8px">
            合计 Σ 权重 {{ scoreboard.sumWeights }} · 保底 floor {{ scoreboard.overrideFloor }} · 封顶 100 分
          </div>
        </div>

        <div class="card section-gap">
          <div class="card-title">附件安全检查（不上传原文件名与内容）</div>
          <div v-if="!selected.indicators?.attachments?.length" class="muted small">无附件</div>
          <div v-else style="overflow-x: auto">
            <table class="data">
              <thead>
                <tr>
                  <th>声明扩展名</th>
                  <th>实际类型</th>
                  <th>双后缀</th>
                  <th>可疑条目</th>
                  <th>大小</th>
                  <th>SHA256</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="(a, i) in selected.indicators.attachments" :key="i">
                  <td class="mono">{{ a.ext_declared || '—' }}</td>
                  <td class="mono">{{ a.magic_family }}</td>
                  <td>{{ a.double_ext ? '是' : '否' }}</td>
                  <td>{{ a.zip_suspicious_entry ? '是' : '否' }}</td>
                  <td class="tabular">{{ a.size_bytes }} B</td>
                  <td class="mono" :title="a.sha256">{{ shortSha(a.sha256) }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div v-if="selected.verdict_reason || selected.verdict_at" class="card section-gap">
          <div class="card-title">处置记录</div>
          <div class="kv">
            <div class="k">原因 / 说明</div>
            <div>{{ selected.verdict_reason || '—' }}</div>
            <div class="k">处置时间</div>
            <div class="mono">{{ fmtTime(selected.verdict_at) }}</div>
            <div class="k">处置人 ID</div>
            <div class="tabular">{{ selected.verdict_by ?? '—' }}</div>
          </div>
        </div>

        <template #footer>
          <div class="toolbar">
            <template v-if="role === 'employee' && selected.verdict_status === 'pending'">
              <NButton type="primary" :loading="acting" @click="openAppeal">误报申诉</NButton>
            </template>
            <template v-if="role === 'admin'">
              <template v-if="selected.verdict_status === 'pending' || selected.verdict_status === 'appealed'">
                <NButton type="warning" :loading="acting" @click="confirmAction('blocklist')">
                  拉黑同类
                </NButton>
                <NButton type="primary" :loading="acting" @click="confirmAction('confirm_malicious')">
                  确认钓鱼
                </NButton>
                <NButton secondary :loading="acting" @click="confirmAction('false_positive')">
                  标为误报
                </NButton>
              </template>
              <template v-else-if="selected.verdict_status === 'confirmed_malicious'">
                <span class="muted small">已确认恶意</span>
                <NButton type="warning" secondary :loading="acting" @click="confirmAction('blocklist')">
                  拉黑同类
                </NButton>
              </template>
              <span v-else class="muted small">已标记误报，不可再处置</span>
            </template>
            <span v-if="role === 'auditor'" class="muted small">审计员只读，不可处置</span>
            <NButton quaternary @click="detailOpen = false">关闭</NButton>
          </div>
        </template>
      </NDrawerContent>
    </NDrawer>

    <NModal
      v-model:show="appealOpen"
      preset="card"
      title="提交误报申诉"
      style="width: 480px; max-width: 92vw"
    >
      <div class="muted small" style="margin-bottom: 10px">
        仅可对本人处于「待处置」状态的告警申诉一次；提交后管理员将复核。
      </div>
      <NInput
        v-model:value="appealReason"
        type="textarea"
        :rows="3"
        placeholder="请简要说明申诉理由"
        maxlength="300"
        show-count
      />
      <template #footer>
        <div class="toolbar" style="justify-content: flex-end">
          <NButton @click="appealOpen = false">取消</NButton>
          <NButton type="primary" :loading="acting" @click="submitAppeal">提交申诉</NButton>
        </div>
      </template>
    </NModal>
  </div>
</template>

<style scoped>
.empty-box {
  padding: 36px 16px;
  text-align: center;
}
.empty-title {
  font-weight: 600;
  color: var(--ink);
  margin-bottom: 6px;
}
.drawer-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 14px 16px;
  margin-bottom: 14px;
  border-radius: 12px;
  background: var(--hero-bg);
  border: 1px solid var(--hero-border);
  color: #f4f9fa;
}
.drawer-banner .muted {
  color: rgba(248, 250, 252, 0.72);
}
.drawer-ring {
  position: relative;
  width: 64px;
  height: 64px;
  flex-shrink: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  filter: drop-shadow(0 0 10px rgba(45, 212, 191, 0.25));
}
.ring-arc {
  transition: stroke-dashoffset 0.38s var(--ease-out);
}
.drawer-score-num {
  position: absolute;
  font-size: 18px;
  font-weight: 700;
  line-height: 1;
  font-variant-numeric: tabular-nums;
  color: #ffffff;
}
.row-high td:first-child {
  box-shadow: inset 3px 0 0 #fb7185;
}
.retro-panel {
  border-color: var(--retro-border);
  background: var(--retro-bg);
}

/* 算分板：顶部一行算式 + 每条命中一行 */
.score-formula {
  padding: 9px 12px;
  margin-bottom: 10px;
  border-radius: 9px;
  background: var(--surface-subtle);
  border: 1px solid var(--line);
  color: var(--teal-bright);
  font-size: 12px;
  line-height: 1.6;
  overflow-wrap: anywhere;
}

.scoreboard th,
.scoreboard td {
  vertical-align: top;
}
</style>
