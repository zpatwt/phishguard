<script setup lang="ts">
import { computed, onMounted, ref, shallowRef } from 'vue'
import { NAlert, NButton, NInput, useMessage } from 'naive-ui'
import { api, copyText } from '../api/client'

const message = useMessage()

interface LogRow {
  seq_id: number
  ts: string
  actor: string
  actor_role: string
  action: string
  target: string | null
  detail: string | null
  prev_hash: string
  entry_hash: string
}
interface VerifyResult {
  valid: boolean
  checked_entries: number
  first_invalid_seq: number | null
  reason: string | null
  anchor_match?: boolean | null
}

const logs = ref<LogRow[]>([])
const total = shallowRef(0)
const limit = 100
const offset = shallowRef(0)
const loading = shallowRef(false)
const errorMsg = shallowRef('')

const anchorSeq = shallowRef('')
const anchorHash = shallowRef('')
const verifying = shallowRef(false)
const exporting = shallowRef(false)
const verifyResult = ref<VerifyResult | null>(null)
const lastAnchor = ref<{ seq_id: number; entry_hash: string; exported_at: string } | null>(null)

const page = computed(() => Math.floor(offset.value / limit) + 1)
const pages = computed(() => Math.max(1, Math.ceil(total.value / limit)))
const headLog = computed(() => (logs.value.length ? logs.value[logs.value.length - 1] : null))

function shortHash(h: string | null | undefined): string {
  if (!h) return '—'
  return `${h.slice(0, 10)}…${h.slice(-6)}`
}

function fmtTime(t: string | null | undefined): string {
  if (!t) return '—'
  return t.replace('T', ' ').slice(0, 19)
}

async function load() {
  loading.value = true
  errorMsg.value = ''
  try {
    const data = await api<{ items: LogRow[]; total: number }>(
      `/api/v1/audit/logs?limit=${limit}&offset=${offset.value}`
    )
    logs.value = data.items
    total.value = data.total
  } catch (e: any) {
    errorMsg.value = e?.message || '加载审计日志失败'
  } finally {
    loading.value = false
  }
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

async function exportAnchor() {
  exporting.value = true
  try {
    const res = await api<{ seq_id: number; entry_hash: string; exported_at: string }>(
      '/api/v1/audit/anchor'
    )
    lastAnchor.value = res
    anchorSeq.value = String(res.seq_id)
    anchorHash.value = res.entry_hash
    message.success(`已导出锚点（seq=${res.seq_id}），已填入校验条件`)
  } catch (e: any) {
    message.error(e?.message || '导出锚点失败')
  } finally {
    exporting.value = false
  }
}

async function verify() {
  const seqRaw = anchorSeq.value.trim()
  const hashRaw = anchorHash.value.trim()
  if ((seqRaw === '') !== (hashRaw === '')) {
    message.warning('核对序号与核对摘要要成对填写（或都留空做全链校验）')
    return
  }
  let seqNum: number | undefined
  if (seqRaw !== '') {
    if (!/^\d+$/.test(seqRaw) || Number(seqRaw) < 1) {
      message.error('核对序号必须是正整数')
      return
    }
    seqNum = Number(seqRaw)
  }
  verifying.value = true
  verifyResult.value = null
  try {
    const body: any = {}
    if (seqNum !== undefined) body.seq_id = seqNum
    if (hashRaw) body.entry_hash = hashRaw
    verifyResult.value = await api<VerifyResult>('/api/v1/audit/verify', {
      method: 'POST',
      body: JSON.stringify(body),
    })
  } catch (e: any) {
    message.error(e?.message || '校验失败')
  } finally {
    verifying.value = false
  }
}

async function copyHash(h: string) {
  const ok = await copyText(h)
  if (ok) message.success('已复制 entry_hash')
}

onMounted(load)
</script>

<template>
  <div>
    <div class="page-head">
      <div>
        <h2 class="page-title">审计日志</h2>
        <div class="page-sub">
          所有关键操作按时间顺序加密串联，只增不改；支持一键核验日志是否被删改
        </div>
      </div>
      <div class="toolbar">
        <span class="tag tag-info tabular">共 {{ total }} 条记录</span>
        <NButton secondary :loading="loading" @click="load">刷新</NButton>
      </div>
    </div>

    <div class="card card-hud audit-verifier">
      <div class="card-title">
        <span>防篡改核验</span>
        <span class="tag tag-low">防篡改链</span>
      </div>
      <div v-if="headLog" class="chain-strip">
        <span class="chain-node mono">起点 · 000000…0000</span>
        <span class="chain-link" aria-hidden="true"></span>
        <span class="chain-mid">加密串联（{{ total }} 条）</span>
        <span class="chain-link" aria-hidden="true"></span>
        <span
          class="chain-node is-head mono"
          role="button"
          tabindex="0"
          :title="`点击复制本页末尾 entry_hash（最新条目请翻到末页）`"
          :aria-label="`复制本页末尾审计链摘要 ${headLog.entry_hash}`"
          @click="copyHash(headLog.entry_hash)"
          @keydown.enter.prevent="copyHash(headLog.entry_hash)"
          @keydown.space.prevent="copyHash(headLog.entry_hash)"
        >
          本页末尾 #{{ headLog.seq_id }} · {{ shortHash(headLog.entry_hash) }}
        </span>
      </div>
      <div class="filters" style="margin-bottom: 10px; border-bottom: none; padding-bottom: 0">
        <div class="filter-item">
          核对序号（可选）
          <NInput v-model:value="anchorSeq" placeholder="留空则核验全部" style="width: 170px" />
        </div>
        <div class="filter-item" style="flex: 1; min-width: 240px">
          核对摘要（可选）
          <NInput
            v-model:value="anchorHash"
            placeholder="留空自动核验全链，或点击生成校验凭证后填入"
            class="mono"
            clearable
          />
        </div>
        <NButton type="primary" :loading="verifying" @click="verify">立即核验</NButton>
        <NButton secondary :loading="exporting" @click="exportAnchor">生成校验凭证</NButton>
      </div>
      <div v-if="lastAnchor" class="muted small" style="margin-bottom: 8px">
        最近导出锚点：seq={{ lastAnchor.seq_id }} ·
        <span class="mono">{{ lastAnchor.entry_hash }}</span> · {{ fmtTime(lastAnchor.exported_at) }}
      </div>
      <NAlert
        v-if="verifyResult"
        :type="verifyResult.valid ? 'success' : 'error'"
        :bordered="false"
        style="margin-bottom: 8px"
      >
        <template #header>
          {{ verifyResult.valid ? '校验通过：审计链完整' : '校验失败：审计链异常' }}
        </template>
        <div class="small" style="line-height: 1.7">
          校验条数：{{ verifyResult.checked_entries }} 条
          <template v-if="verifyResult.first_invalid_seq !== null">
            · 首个异常 seq：{{ verifyResult.first_invalid_seq }}
          </template>
          <template v-if="verifyResult.reason"> · 原因：{{ verifyResult.reason }}</template>
          <template
            v-if="verifyResult.anchor_match !== undefined && verifyResult.anchor_match !== null"
          >
            · 锚点匹配：{{ verifyResult.anchor_match ? '是' : '否' }}
          </template>
        </div>
      </NAlert>
      <div class="muted small">
        留空序号与哈希执行全链重算校验；填入已导出锚点可同步核验截至该锚点未被尾部截断或重算替换。
      </div>
    </div>

    <div class="card">
      <div v-if="errorMsg" class="err">{{ errorMsg }}</div>
      <div v-if="!loading && logs.length === 0" class="muted" style="padding: 20px 0; text-align: center">
        暂无审计记录
      </div>
      <div v-else style="overflow-x: auto">
        <table class="data">
          <thead>
            <tr>
              <th>序号</th>
              <th>时间</th>
              <th>操作人</th>
              <th>角色</th>
              <th>操作内容</th>
              <th>对象</th>
              <th>详情</th>
              <th>前序摘要</th>
              <th>本条摘要</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in logs" :key="row.seq_id">
              <td class="mono">#{{ row.seq_id }}</td>
              <td class="small mono muted" style="white-space: nowrap">{{ fmtTime(row.ts) }}</td>
              <td style="font-weight: 600; color: var(--ink)">{{ row.actor }}</td>
              <td class="small">{{ row.actor_role }}</td>
              <td>
                <span class="pill mono">{{ row.action }}</span>
              </td>
              <td class="mono small">{{ row.target || '—' }}</td>
              <td class="small muted" style="max-width: 260px; word-break: break-all">
                {{ row.detail || '—' }}
              </td>
              <td class="mono small muted" style="white-space: nowrap" :title="row.prev_hash">
                {{ shortHash(row.prev_hash) }}
              </td>
              <td class="mono small" style="white-space: nowrap" :title="row.entry_hash">
                <span
                  class="hash-chip"
                  role="button"
                  tabindex="0"
                  :aria-label="`复制序号 ${row.seq_id} 的 entry_hash`"
                  @click="copyHash(row.entry_hash)"
                  @keydown.enter.prevent="copyHash(row.entry_hash)"
                  @keydown.space.prevent="copyHash(row.entry_hash)"
                >
                  {{ shortHash(row.entry_hash) }}
                </span>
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
  </div>
</template>

<style scoped>
.audit-verifier {
  margin-bottom: 16px;
  border-top: 2px solid var(--emerald);
}
.chain-strip {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  padding: 10px 14px;
  margin-bottom: 14px;
  border-radius: 10px;
  background: rgba(7, 17, 20, 0.72);
  border: 1px solid rgba(52, 211, 153, 0.22);
}
.chain-node {
  padding: 3px 9px;
  border-radius: 6px;
  background: rgba(255, 255, 255, 0.04);
  border: 1px solid rgba(148, 163, 184, 0.2);
  color: var(--muted);
  font-size: 11.5px;
}
.chain-node.is-head {
  color: #6ee7b7;
  border-color: rgba(52, 211, 153, 0.42);
  background: rgba(16, 185, 129, 0.14);
  cursor: pointer;
}
.chain-link {
  flex: 1;
  min-width: 24px;
  height: 1.5px;
  background: linear-gradient(90deg, rgba(52, 211, 153, 0.2), rgba(52, 211, 153, 0.75));
}
.chain-mid {
  font-size: 11.5px;
  font-weight: 600;
  color: #34d399;
}
.hash-chip {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 6px;
  background: var(--surface-subtle);
  border: 1px solid var(--line);
  color: var(--ink);
  white-space: nowrap;
  cursor: pointer;
}
.hash-chip:hover {
  background: var(--surface-hover);
}
</style>
