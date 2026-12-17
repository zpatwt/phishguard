<script setup lang="ts">
import { computed, onMounted, ref, shallowRef } from 'vue'
import {
  NButton,
  NInput,
  NSelect,
  NModal,
  NTabPane,
  NTabs,
  useDialog,
  useMessage,
} from 'naive-ui'
import { api, copyText } from '../api/client'
import { useAuthStore } from '../stores/auth'

const auth = useAuthStore()
const message = useMessage()
const dialog = useDialog()

const role = computed(() => auth.role)
const isEmployee = computed(() => role.value === 'employee')
const isAdmin = computed(() => role.value === 'admin')

const activeTab = shallowRef(isEmployee.value ? 'tokens' : 'rules')
const loading = shallowRef(false)
const pkg = ref<any | null>(null)
const history = ref<any[]>([])
const tokens = ref<any[]>([])

const editOpen = shallowRef(false)
const editText = shallowRef('')
const saving = shallowRef(false)

const tokenModalOpen = shallowRef(false)
const newLabel = shallowRef('')
const newUserId = shallowRef<number | null>(null)
const users = ref<Array<{ id: number; username: string; display_name: string; role: string; is_active: boolean }>>([])
const userOptions = computed(() =>
  users.value
    .filter((u) => u.is_active)
    .map((u) => ({
      label:
        u.role === 'employee'
          ? `${u.username}（${u.display_name}） · ID ${u.id}`
          : `${u.username}（${u.display_name}） · ${u.role} · ID ${u.id}`,
      value: u.id,
    })),
)
const userNameById = computed(() => {
  const m: Record<number, string> = {}
  for (const u of users.value) m[u.id] = u.username
  return m
})
const creating = shallowRef(false)
const created = ref<{
  client_id: string
  token: string
  label: string | null
  user_id: number
} | null>(null)

const DIM_LABELS: Record<string, string> = {
  identity_auth: '身份与认证',
  lookalike_domain: '形近仿冒域名',
  phishing_url: '链接与 HTML 欺骗',
  attachment_magic: '附件魔数家族',
  blacklist_bait: '黑名单与诱饵内容',
}

const dimFilter = shallowRef('all')
const filteredRules = computed(() => {
  const list: any[] = pkg.value?.rules || []
  if (dimFilter.value === 'all') return list
  return list.filter((r) => r.dimension === dimFilter.value)
})

const maxHits = computed(() => {
  const list: any[] = pkg.value?.efficacy || []
  return Math.max(1, ...list.map((e) => Number(e.hits || 0)))
})

const cliSnippet = computed(() => {
  if (!created.value) return ''
  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://127.0.0.1:8000'
  return [
    `export PG_CLIENT_ID="${created.value.client_id}"`,
    `export PG_TOKEN="${created.value.token}"`,
    `phishguard sync-rules --server ${origin} --token "$PG_TOKEN"`,
    `phishguard import ./eml --client-id "$PG_CLIENT_ID"`,
    `phishguard deliver --server ${origin} --token "$PG_TOKEN"`,
  ].join('\n')
})

function fmtTime(t: string | null | undefined): string {
  if (!t) return '—'
  return t.replace('T', ' ').slice(0, 19)
}

function shortSha(s: string): string {
  return s ? `${s.slice(0, 12)}…${s.slice(-8)}` : '—'
}

function pct(v: number): string {
  return `${(v * 100).toFixed(1)}%`
}

function hitScale(hits: number): string {
  const ratio = Math.max(0, Math.min(1, Number(hits || 0) / maxHits.value))
  return `scaleX(${ratio.toFixed(3)})`
}

/* 权重与 floor 直接取接口回传的 rule.weight / rule.floor，缺失时统一显示 — */
function ruleWeight(r: any): string {
  const n = Number(r?.weight)
  return Number.isFinite(n) && r?.weight !== null && r?.weight !== undefined ? String(n) : '—'
}

function ruleFloor(r: any): string {
  const n = Number(r?.floor)
  return Number.isFinite(n) && r?.floor !== null && r?.floor !== undefined ? String(n) : '—'
}

async function loadRules() {
  if (isEmployee.value) return
  try {
    pkg.value = await api<any>('/api/v1/rules?include=efficacy')
  } catch (e: any) {
    message.error(e?.message || '加载规则包失败')
  }
}

async function loadHistory() {
  if (isEmployee.value) return
  try {
    const data = await api<{ items: any[] }>('/api/v1/rules/history?limit=100')
    history.value = data.items
  } catch (e: any) {
    message.error(e?.message || '加载历史版本失败')
  }
}

async function loadTokens() {
  if (role.value === 'auditor') return
  try {
    const data = await api<{ items: any[] }>('/api/v1/tokens?limit=200&include_revoked=true')
    tokens.value = data.items
  } catch (e: any) {
    message.error(e?.message || '加载设备列表失败')
  }
}

async function loadAll() {
  loading.value = true
  const tasks: Promise<unknown>[] = [loadRules(), loadHistory(), loadTokens()]
  if (isAdmin.value) tasks.push(loadUsers())
  await Promise.all(tasks)
  loading.value = false
}

function openEdit() {
  if (!pkg.value) return
  editText.value = JSON.stringify(
    {
      rules: pkg.value.rules,
      blacklists: pkg.value.blacklists,
      change_note: '',
    },
    null,
    2
  )
  editOpen.value = true
}

async function publish() {
  let body: any
  try {
    body = JSON.parse(editText.value)
  } catch (e: any) {
    message.error(`JSON 解析失败：${e?.message || e}`)
    return
  }
  if (!body || !Array.isArray(body.rules) || typeof body.blacklists !== 'object') {
    message.error('请求体必须包含 rules 数组与 blacklists 对象')
    return
  }
  saving.value = true
  try {
    const res = await api<any>('/api/v1/rules', { method: 'PUT', body: JSON.stringify(body) })
    message.success(`已发布新规则版本 ${res.version}`)
    editOpen.value = false
    await loadAll()
  } catch (e: any) {
    message.error(e?.message || '发布失败')
  } finally {
    saving.value = false
  }
}

function rollback(target: string) {
  dialog.warning({
    title: '回滚规则版本',
    content: `将以历史版本 ${target} 的规则与黑白名单内容生成一个递增的新版本并发布，客户端 ETag 单调向前。确认回滚？`,
    positiveText: '确认回滚',
    negativeText: '取消',
    onPositiveClick: async () => {
      try {
        const res = await api<any>('/api/v1/rules/rollback', {
          method: 'POST',
          body: JSON.stringify({ target_version: target, change_note: `回滚至 ${target}` }),
        })
        message.success(`已回滚并发布新版本 ${res.version}`)
        await loadAll()
      } catch (e: any) {
        message.error(e?.message || '回滚失败')
      }
    },
  })
}

async function loadUsers() {
  try {
    const res = await api<any>('/api/v1/users')
    users.value = res.items || []
  } catch (e: any) {
    message.error(e?.message || '加载用户列表失败')
  }
}

function openCreateToken() {
  newLabel.value = ''
  newUserId.value = null
  created.value = null
  tokenModalOpen.value = true
  if (isAdmin.value) void loadUsers()
}

async function createToken() {
  if (!newLabel.value.trim()) {
    message.warning('请填写设备备注名（如「工位电脑」）')
    return
  }
  creating.value = true
  try {
    const body: any = { label: newLabel.value.trim() }
    if (isAdmin.value && newUserId.value) body.user_id = newUserId.value
    const res = await api<any>('/api/v1/tokens', { method: 'POST', body: JSON.stringify(body) })
    created.value = {
      client_id: res.client_id,
      token: res.token,
      label: res.label,
      user_id: res.user_id,
    }
    await loadTokens()
  } catch (e: any) {
    message.error(e?.message || '签发失败')
  } finally {
    creating.value = false
  }
}

async function copy(text: string, tip: string) {
  const ok = await copyText(text)
  if (ok) message.success(tip)
  else message.error('复制失败，请手动选择复制')
}

function revoke(t: any) {
  dialog.warning({
    title: '吊销设备 Token',
    content: `确认吊销设备「${t.label || t.client_id}」（${t.client_id}）？吊销后该设备后续请求立即返回 401，不影响其他设备。`,
    positiveText: '确认吊销',
    negativeText: '取消',
    onPositiveClick: async () => {
      try {
        await api(`/api/v1/tokens/${t.id}`, { method: 'DELETE' })
        message.success('已吊销')
        await loadTokens()
      } catch (e: any) {
        message.error(e?.message || '吊销失败')
      }
    },
  })
}

onMounted(loadAll)
</script>

<template>
  <div>
    <div class="page-head">
      <div>
        <h2 class="page-title">{{ isEmployee ? '我的设备' : '规则与设备' }}</h2>
        <div class="page-sub">
          {{
            isEmployee
              ? '生成客户端连接密钥，绑定后邮件客户端即可自动上报可疑告警'
              : role === 'admin'
                ? '查看与调整检测规则、黑白名单，或为员工绑定扫描设备'
                : '只读查看检测规则、准确率统计与版本变更历史'
          }}
        </div>
      </div>
      <NButton secondary :loading="loading" @click="loadAll">刷新</NButton>
    </div>

    <div v-if="isEmployee" class="card">
      <div class="card-title">
        <span>已绑定设备</span>
        <NButton type="primary" size="small" @click="openCreateToken">绑定新设备</NButton>
      </div>
      <div v-if="tokens.length === 0" class="muted" style="padding: 18px 0">
        暂无设备：点击「绑定新设备」，填写电脑名称即可生成连接密钥。
      </div>
      <div v-else style="overflow-x: auto">
        <table class="data">
          <thead>
            <tr>
              <th>ID</th>
              <th>设备编号 client_id</th>
              <th>设备备注名</th>
              <th>状态</th>
              <th>创建时间</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="t in tokens" :key="t.id">
              <td class="mono">{{ t.id }}</td>
              <td class="mono">{{ t.client_id }}</td>
              <td>{{ t.label || '—' }}</td>
              <td>
                <span
                  class="tag"
                  :class="t.revoked ? 'tag-confirmed_malicious' : 'tag-false_positive'"
                >
                  {{ t.revoked ? '已吊销' : '生效中' }}
                </span>
              </td>
              <td class="small mono muted">{{ fmtTime(t.created_at) }}</td>
              <td>
                <NButton size="tiny" secondary type="error" :disabled="t.revoked" @click="revoke(t)">吊销</NButton>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <div v-else class="card">
      <NTabs v-model:value="activeTab" type="line">
        <NTabPane name="rules" tab="检测规则与名单">
          <template v-if="pkg">
            <div class="version-bar">
              <div class="toolbar">
                <span class="tag tag-info">当前版本 {{ pkg.version }}</span>
                <span
                  class="pill mono is-copy"
                  role="button"
                  tabindex="0"
                  title="点击复制版本校验指纹"
                  aria-label="复制规则版本校验指纹"
                  @click="copy(pkg.sha256, '已复制版本校验指纹')"
                  @keydown.enter.prevent="copy(pkg.sha256, '已复制版本校验指纹')"
                  @keydown.space.prevent="copy(pkg.sha256, '已复制版本校验指纹')"
                >
                  校验指纹 {{ shortSha(pkg.sha256) }}
                </span>
                <span class="muted small">更新于 {{ fmtTime(pkg.updated_at) }}</span>
                <span v-if="pkg.change_note" class="muted small">· {{ pkg.change_note }}</span>
              </div>
              <NButton v-if="isAdmin" type="primary" size="small" @click="openEdit">
                修改规则与名单
              </NButton>
            </div>

            <div class="toolbar" style="justify-content: space-between; margin: 14px 0 10px">
              <h4 class="sub-heading" style="margin: 0">全部检测规则（共 21 条）</h4>
              <div class="quick-chips" style="margin-bottom: 0">
                <button type="button" class="chip-btn" :class="{ 'is-active': dimFilter === 'all' }" @click="dimFilter = 'all'">全部</button>
                <button
                  v-for="(label, key) in DIM_LABELS"
                  :key="key"
                  type="button"
                  class="chip-btn"
                  :class="{ 'is-active': dimFilter === key }"
                  @click="dimFilter = key"
                >
                  {{ label }}
                </button>
              </div>
            </div>
            <div style="overflow-x: auto">
              <table class="data">
                <thead>
                  <tr>
                    <th>规则编号</th>
                    <th>规则名称</th>
                    <th>所属维度</th>
                    <th>权重</th>
                    <th>floor</th>
                    <th>保底分</th>
                    <th>状态</th>
                    <th>触发说明</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="r in filteredRules" :key="r.id">
                    <td class="mono" style="font-weight: 600; color: var(--ink)">{{ r.id }}</td>
                    <td>{{ r.name }}</td>
                    <td class="small">
                      <span class="pill">{{ DIM_LABELS[r.dimension] || r.dimension }}</span>
                    </td>
                    <td class="tabular">{{ ruleWeight(r) }}</td>
                    <td class="tabular">{{ ruleFloor(r) }}</td>
                    <td class="tabular">{{ r.floor ?? '—' }}</td>
                    <td>
                      <span class="tag" :class="r.enabled ? 'tag-false_positive' : 'tag-pending'">
                        {{ r.enabled ? '启用' : '停用' }}
                      </span>
                    </td>
                    <td class="small muted" style="max-width: 420px">{{ r.condition }}</td>
                  </tr>
                </tbody>
              </table>
            </div>

            <h4 class="sub-heading" style="margin-top: 20px">黑白名单与受保护域（点击胶囊可复制）</h4>
            <div class="kv" style="align-items: start">
              <div class="k">受保护域（{{ pkg.blacklists.protected_domains.length }}）</div>
              <div class="pill-list">
                <span
                  v-for="d in pkg.blacklists.protected_domains"
                  :key="d"
                  class="pill mono is-copy"
                  role="button"
                  tabindex="0"
                  title="点击复制"
                  :aria-label="`复制受保护域 ${d}`"
                  @click="copy(d, '已复制受保护域')"
                  @keydown.enter.prevent="copy(d, '已复制受保护域')"
                  @keydown.space.prevent="copy(d, '已复制受保护域')"
                >
                  {{ d }}
                </span>
              </div>
              <div class="k">发件域黑名单（{{ pkg.blacklists.sender_domains.length }}）</div>
              <div class="pill-list">
                <span
                  v-for="d in pkg.blacklists.sender_domains"
                  :key="d"
                  class="pill mono is-copy"
                  role="button"
                  tabindex="0"
                  title="点击复制"
                  :aria-label="`复制黑名单域名 ${d}`"
                  @click="copy(d, '已复制黑名单域名')"
                  @keydown.enter.prevent="copy(d, '已复制黑名单域名')"
                  @keydown.space.prevent="copy(d, '已复制黑名单域名')"
                >
                  {{ d }}
                </span>
                <span v-if="!pkg.blacklists.sender_domains.length" class="muted small">空</span>
              </div>
              <div class="k">附件 SHA256 黑名单（{{ pkg.blacklists.attachment_sha256.length }}）</div>
              <div class="pill-list">
                <span
                  v-for="h in pkg.blacklists.attachment_sha256"
                  :key="h"
                  class="pill mono is-copy"
                  role="button"
                  tabindex="0"
                  title="点击复制"
                  :aria-label="`复制附件 SHA256 ${h}`"
                  @click="copy(h, '已复制附件 SHA256')"
                  @keydown.enter.prevent="copy(h, '已复制附件 SHA256')"
                  @keydown.space.prevent="copy(h, '已复制附件 SHA256')"
                >
                  {{ h }}
                </span>
                <span v-if="!pkg.blacklists.attachment_sha256.length" class="muted small">空</span>
              </div>
            </div>
          </template>
        </NTabPane>

        <NTabPane name="efficacy" tab="规则准确率">
          <div v-if="!pkg?.efficacy?.length" class="muted">暂无统计数据</div>
          <div v-else style="overflow-x: auto">
            <table class="data">
              <thead>
                <tr>
                  <th>规则编号</th>
                  <th>命中占比</th>
                  <th>命中次数</th>
                  <th>确认钓鱼</th>
                  <th>误报次数</th>
                  <th>准确率</th>
                  <th>误报率</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="e in pkg.efficacy" :key="e.rule_id">
                  <td class="mono" style="font-weight: 600; color: var(--ink)">{{ e.rule_id }}</td>
                  <td style="width: 150px">
                    <div class="eff-track" aria-hidden="true">
                      <div class="eff-fill" :style="{ transform: hitScale(e.hits) }"></div>
                    </div>
                  </td>
                  <td class="tabular">{{ e.hits }}</td>
                  <td class="tabular">{{ e.confirmed_malicious }}</td>
                  <td class="tabular">{{ e.false_positive }}</td>
                  <td class="tabular">
                    <span v-if="e.confirmed_malicious_rate > 0" class="tag tag-high">
                      {{ pct(e.confirmed_malicious_rate) }}
                    </span>
                    <span v-else class="muted">{{ pct(e.confirmed_malicious_rate) }}</span>
                  </td>
                  <td class="tabular">
                    <span v-if="e.false_positive_rate > 0" class="tag tag-medium">
                      {{ pct(e.false_positive_rate) }}
                    </span>
                    <span v-else class="muted">{{ pct(e.false_positive_rate) }}</span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </NTabPane>

        <NTabPane name="history" tab="历史版本">
          <div style="overflow-x: auto">
            <table class="data">
              <thead>
                <tr>
                  <th>版本</th>
                  <th>sha256</th>
                  <th>变更说明</th>
                  <th>发布人</th>
                  <th>发布时间</th>
                  <th v-if="isAdmin">操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="h in history" :key="h.version">
                  <td class="mono">
                    {{ h.version }}
                    <span v-if="h.version === pkg?.version" class="tag tag-info">当前</span>
                  </td>
                  <td class="mono" :title="h.sha256">{{ shortSha(h.sha256) }}</td>
                  <td class="small">{{ h.change_note || '—' }}</td>
                  <td class="small">{{ h.actor }}</td>
                  <td class="small muted mono">{{ fmtTime(h.updated_at) }}</td>
                  <td v-if="isAdmin">
                    <NButton
                      v-if="h.version !== pkg?.version"
                      size="tiny"
                      secondary
                      @click="rollback(h.version)"
                    >
                      回滚至该版本
                    </NButton>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </NTabPane>

        <NTabPane v-if="isAdmin" name="tokens" tab="绑定设备">
          <div class="toolbar" style="justify-content: space-between; margin-bottom: 12px">
            <span class="muted small">
              为员工电脑生成或停用客户端连接密钥（设备编号由系统自动分配）。
            </span>
            <NButton type="primary" size="small" @click="openCreateToken">新增绑定设备</NButton>
          </div>
          <div style="overflow-x: auto">
            <table class="data">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>设备编号 client_id</th>
                  <th>设备备注名</th>
                  <th>归属用户 ID</th>
                  <th>状态</th>
                  <th>创建时间</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="t in tokens" :key="t.id">
                  <td class="mono">{{ t.id }}</td>
                  <td class="mono">{{ t.client_id }}</td>
                  <td>{{ t.label || '—' }}</td>
                  <td class="tabular">
                    {{ t.user_id }}
                    <span v-if="userNameById[t.user_id]" class="muted small">
                      · {{ userNameById[t.user_id] }}
                    </span>
                  </td>
                  <td>
                    <span
                      class="tag"
                      :class="t.revoked ? 'tag-confirmed_malicious' : 'tag-false_positive'"
                    >
                      {{ t.revoked ? '已吊销' : '生效中' }}
                    </span>
                  </td>
                  <td class="small mono muted">{{ fmtTime(t.created_at) }}</td>
                  <td>
                    <NButton size="tiny" secondary type="error" :disabled="t.revoked" @click="revoke(t)">吊销</NButton>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </NTabPane>
      </NTabs>
    </div>

    <NModal
      v-model:show="editOpen"
      preset="card"
      title="编辑并发布规则新版本"
      style="width: 880px; max-width: 94vw"
    >
      <div class="muted small" style="margin-bottom: 10px">
        修改下方 JSON 中的 rules 与 blacklists（可在 change_note 填写变更说明）。保存时服务端按
        rules_package.schema.json 校验，版本号补丁位自增并重算 sha256，与审计日志同事务提交。
      </div>
      <NInput v-model:value="editText" type="textarea" :rows="20" class="code-area" />
      <template #footer>
        <div class="toolbar" style="justify-content: flex-end">
          <NButton @click="editOpen = false">取消</NButton>
          <NButton type="primary" :loading="saving" @click="publish">校验并发布</NButton>
        </div>
      </template>
    </NModal>

    <NModal
      v-model:show="tokenModalOpen"
      preset="card"
      title="生成客户端连接密钥"
      style="width: 600px; max-width: 92vw"
    >
      <template v-if="!created">
        <div class="muted small" style="margin-bottom: 12px">
          填写设备名称即可生成连接密钥；设备编号由系统自动生成。
        </div>
        <div class="filters" style="flex-direction: column; align-items: stretch; gap: 10px; border-bottom: none; padding-bottom: 0; margin-bottom: 0">
          <div class="filter-item">
            设备名称
            <NInput v-model:value="newLabel" placeholder="如 我的办公电脑" maxlength="60" />
          </div>
          <div v-if="isAdmin" class="filter-item">
            归属员工（可选，默认本人）
            <NSelect
              v-model:value="newUserId"
              :options="userOptions"
              placeholder="留空 = 归属本人；或选一个员工"
              clearable
              filterable
            />
          </div>
        </div>
        <div class="toolbar" style="justify-content: flex-end; margin-top: 16px">
          <NButton @click="tokenModalOpen = false">取消</NButton>
          <NButton type="primary" :loading="creating" @click="createToken">生成密钥</NButton>
        </div>
      </template>
      <template v-else>
        <div class="tag tag-appealed" style="margin-bottom: 12px">
          Token 明文仅显示一次，请立即复制并妥善保存；服务端只保存 SHA-256。
        </div>
        <div class="kv" style="align-items: center">
          <div class="k">设备备注名</div>
          <div>{{ created.label || '—' }}</div>
          <div class="k">client_id</div>
          <div class="toolbar">
            <span class="mono">{{ created.client_id }}</span>
            <NButton size="tiny" secondary @click="copy(created.client_id, '已复制 client_id')">
              复制
            </NButton>
          </div>
          <div class="k">Token 明文</div>
          <div class="toolbar">
            <span class="mono" style="word-break: break-all">{{ created.token }}</span>
            <NButton size="tiny" secondary @click="copy(created.token, '已复制 Token')">
              复制
            </NButton>
          </div>
          <div class="k">绑定信息</div>
          <div class="toolbar">
            <NButton
              size="tiny"
              type="primary"
              secondary
              @click="
                copy(`client_id=${created.client_id}\ntoken=${created.token}`, '已复制绑定信息')
              "
            >
              复制绑定信息（client_id + Token）
            </NButton>
          </div>
        </div>

        <div class="cli-box">
          <div class="cli-box-head">
            <span>CLI 快速接入命令</span>
            <NButton
              size="tiny"
              quaternary
              style="color: #93c5fd"
              @click="copy(cliSnippet, '已复制 CLI 命令')"
            >
              复制命令
            </NButton>
          </div>
          <pre class="cli-pre">{{ cliSnippet }}</pre>
        </div>

        <div class="toolbar" style="justify-content: flex-end; margin-top: 14px">
          <NButton type="primary" @click="tokenModalOpen = false">我已保存，关闭</NButton>
        </div>
      </template>
    </NModal>
  </div>
</template>

<style scoped>
.version-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 10px 14px;
  margin-bottom: 14px;
  border-radius: 10px;
  background: var(--surface-subtle);
  border: 1px solid var(--line);
}
.sub-heading {
  margin: 14px 0 8px;
  font-size: 13.5px;
  font-weight: 700;
  color: var(--ink);
}
.eff-track {
  width: 100%;
  height: 7px;
  border-radius: 999px;
  background: var(--line);
  overflow: hidden;
}
.eff-fill {
  width: 100%;
  height: 100%;
  border-radius: 999px;
  background: linear-gradient(90deg, var(--teal), var(--teal-bright));
  transform-origin: left center;
  transition: transform 0.32s var(--ease-out);
}
.cli-box {
  margin-top: 14px;
  border-radius: 10px;
  background: #060d10;
  border: 1px solid rgba(45, 212, 191, 0.26);
  color: #e2ecef;
  padding: 10px 12px;
}
.cli-box-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 11.5px;
  color: #94a3b8;
  margin-bottom: 6px;
}
.cli-pre {
  margin: 0;
  font-family: 'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11px;
  line-height: 1.65;
  white-space: pre-wrap;
  word-break: normal;
  overflow-wrap: break-word;
  color: #93c5fd;
}
</style>
