<template>
  <AppShell title="证书">
    <template #actions>
      <button v-if="role === 'client'" type="button" class="btn btn-primary" :disabled="busy" @click="syncAll">
        <RefreshCw :size="13" />
        <span>立即同步</span>
      </button>
      <button type="button" class="btn" :disabled="busy" @click="loadAll">
        <RefreshCw :size="13" />
        <span>刷新</span>
      </button>
    </template>

    <!-- L2 Tabs separating Local Certs / Shared Remote Certs / Sync Logs -->
    <div class="tab-bar">
      <button type="button" class="tab-btn" :class="{ active: tab === 'local' }" @click="setTab('local')">
        <span>本地证书</span>
        <span class="tab-count">{{ localCerts.length }}</span>
      </button>
      <button type="button" class="tab-btn" :class="{ active: tab === 'remote' }" @click="setTab('remote')">
        <span>共享组证书</span>
        <span class="tab-count">{{ remoteCerts.length }}</span>
      </button>
      <button type="button" class="tab-btn" :class="{ active: tab === 'logs' }" @click="setTab('logs')">
        <span>同步记录</span>
      </button>
    </div>

    <div v-if="feedback" class="notice-bar" :class="feedback.ok ? 'notice-ok' : 'notice-err'">
      <span>{{ feedback.text }}</span>
      <button type="button" class="btn btn-ghost btn-sm" @click="feedback = null">关闭</button>
    </div>

    <!-- Tab 1: Local Certificates (Click row to enter L3 CertificateDetailView) -->
    <section v-if="tab === 'local'" class="data-table-wrap">
      <table class="data-table">
        <thead>
          <tr>
            <th>主域名</th>
            <th>来源</th>
            <th>颁发者</th>
            <th>剩余天数</th>
            <th>{{ role === 'master' ? '已发布共享组' : '同步绑定' }}</th>
            <th style="width: 96px">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="!localCerts.length">
            <td colspan="6" class="empty-cell">未扫描到本地证书（{{ adapterName }}）</td>
          </tr>
          <tr
            v-for="c in localCerts"
            :key="c.local_id"
            class="clickable"
            @click="$router.push(`/certificates/${encodeURIComponent(c.local_id)}`)"
          >
            <td>
              <div class="mono domain-main">{{ c.primary_domain }}</div>
              <div v-if="c.sans.length > 1" class="san-meta">{{ c.sans.length }} 个域名</div>
            </td>
            <td>
              <span class="tag">{{ c.source }}</span>
            </td>
            <td class="cell-muted">{{ c.issuer }}</td>
            <td>
              <StatusDot :tone="expiryTone(c.not_after)" :label="`${daysRemaining(c.not_after)} 天`" />
            </td>
            <td>
              <template v-if="role === 'master'">
                <span v-if="!c.published_groups.length" class="cell-muted">未发布</span>
                <div v-else class="tag-row">
                  <span v-for="g in c.published_groups" :key="g.group_id" class="tag tag-blue">
                    {{ g.group_name }} · r{{ g.revision }}
                  </span>
                </div>
              </template>
              <template v-else>
                <StatusDot
                  v-if="c.bound_remote"
                  :tone="c.bound_remote.in_sync ? 'ok' : 'warn'"
                  :label="c.bound_remote.in_sync ? `${c.bound_remote.group_name} · 最新` : `${c.bound_remote.group_name} · 待更新`"
                />
                <span v-else class="cell-muted">未绑定</span>
              </template>
            </td>
            <td>
              <router-link
                :to="`/certificates/${encodeURIComponent(c.local_id)}`"
                class="action-link"
                @click.stop
              >
                <span>查看详情 →</span>
              </router-link>
            </td>
          </tr>
        </tbody>
      </table>
    </section>

    <!-- Tab 2: Remote Mesh Certificates (Client matching & strict unmatched status) -->
    <section v-if="tab === 'remote'" class="data-table-wrap">
      <table class="data-table">
        <thead>
          <tr>
            <th>域名</th>
            <th>共享组</th>
            <th>版本</th>
            <th>到期时间</th>
            <th>本地匹配状态</th>
            <th style="width: 170px">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="!remoteCerts.length">
            <td colspan="6" class="empty-cell">共享组暂无远端证书</td>
          </tr>
          <tr v-for="r in remoteCerts" :key="`${r.group_id}:${r.cert_key}`">
            <td class="mono domain-main">{{ r.primary_domain }}</td>
            <td>{{ r.group_name }}</td>
            <td class="mono">r{{ r.revision }}</td>
            <td class="mono cell-muted">{{ formatDateTime(r.not_after) }}</td>
            <td>
              <StatusDot
                v-if="r.match_status === 'synced'"
                tone="ok"
                label="已同步"
              />
              <StatusDot
                v-else-if="r.match_status === 'outdated'"
                tone="warn"
                label="有新版本"
              />
              <StatusDot
                v-else
                tone="err"
                label="未本地配置"
              />
            </td>
            <td>
              <div class="action-row">
                <button
                  type="button"
                  class="btn btn-sm"
                  :disabled="!localCerts.length"
                  @click="openBindDrawer(r)"
                >
                  绑定
                </button>
                <button
                  type="button"
                  class="btn btn-primary btn-sm"
                  :disabled="busy || r.match_status === 'unmatched'"
                  @click="syncOne(r)"
                >
                  同步
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </section>

    <!-- Tab 3: Audit Sync Logs -->
    <section v-if="tab === 'logs'" class="data-table-wrap">
      <table class="data-table">
        <thead>
          <tr>
            <th>时间</th>
            <th>方向</th>
            <th>域名</th>
            <th>对端节点</th>
            <th>状态</th>
            <th>详情</th>
            <th>耗时</th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="!logs.length">
            <td colspan="7" class="empty-cell">暂无记录</td>
          </tr>
          <tr v-for="l in logs" :key="l.id">
            <td class="mono cell-muted">{{ formatShortTime(l.timestamp_ms) }}</td>
            <td><span class="tag">{{ l.direction }}</span></td>
            <td class="mono">{{ l.domain }}</td>
            <td class="mono cell-muted">{{ l.peer_node_id }}</td>
            <td>
              <StatusDot
                :tone="l.status === 'success' ? 'ok' : l.status === 'skipped' ? 'warn' : 'err'"
                :label="l.status === 'success' ? '成功' : l.status === 'skipped' ? '跳过' : '失败'"
              />
            </td>
            <td class="cell-muted">{{ l.detail }}</td>
            <td class="mono cell-muted">{{ l.duration_ms }}ms</td>
          </tr>
        </tbody>
      </table>
    </section>

    <!-- L3 Side Drawer: Bind Remote Cert to an Existing Local Slot -->
    <SideDrawer :open="!!bindTarget" title="绑定本地证书槽位" @close="bindTarget = null">
      <div v-if="bindTarget">
        <div class="form-group">
          <label class="form-label">远端证书域名</label>
          <input :value="bindTarget.primary_domain" class="input mono" disabled />
        </div>
        <div class="form-group">
          <label class="form-label" for="bind-slot">选择已有本地证书</label>
          <select id="bind-slot" v-model="selectedLocalId" class="select">
            <option v-for="lc in localCerts" :key="lc.local_id" :value="lc.local_id">
              {{ lc.primary_domain }} ({{ lc.local_id }})
            </option>
          </select>
        </div>
      </div>
      <template #footer>
        <button type="button" class="btn" @click="bindTarget = null">取消</button>
        <button type="button" class="btn btn-primary" :disabled="!selectedLocalId" @click="confirmBind">
          保存绑定
        </button>
      </template>
    </SideDrawer>
  </AppShell>
</template>

<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { RefreshCw } from 'lucide-vue-next'
import { api, daysRemaining, formatDateTime, formatShortTime } from '../api'
import AppShell from '../components/AppShell.vue'
import SideDrawer from '../components/SideDrawer.vue'
import StatusDot from '../components/StatusDot.vue'

const route = useRoute()
const router = useRouter()

const tab = ref<'local' | 'remote' | 'logs'>('local')
const role = ref<'master' | 'client'>('client')
const adapterName = ref('-')
const localCerts = ref<any[]>([])
const remoteCerts = ref<any[]>([])
const logs = ref<any[]>([])
const busy = ref(false)
const feedback = ref<{ ok: boolean; text: string } | null>(null)

const bindTarget = ref<any>(null)
const selectedLocalId = ref('')

function setTab(next: 'local' | 'remote' | 'logs') {
  tab.value = next
  router.replace({ query: { tab: next } })
  if (next === 'logs') loadLogs()
}

function expiryTone(notAfter: number): 'ok' | 'warn' | 'err' {
  const d = daysRemaining(notAfter)
  if (d <= 3) return 'err'
  if (d <= 15) return 'warn'
  return 'ok'
}

async function loadAll() {
  busy.value = true
  try {
    const res = await api.certs()
    role.value = res.role
    adapterName.value = res.adapter?.adapter_name || '-'
    localCerts.value = res.local_certs || []
    remoteCerts.value = res.remote_certs || []
    if (tab.value === 'logs') await loadLogs()
  } catch (e: any) {
    feedback.value = { ok: false, text: e.message }
  } finally {
    busy.value = false
  }
}

async function loadLogs() {
  const res = await api.logs(120)
  logs.value = res.logs || []
}

function openBindDrawer(remote: any) {
  bindTarget.value = remote
  selectedLocalId.value = remote.matched_local_id || localCerts.value[0]?.local_id || ''
}

async function confirmBind() {
  if (!bindTarget.value || !selectedLocalId.value) return
  try {
    await api.bindCert(bindTarget.value.group_id, bindTarget.value.cert_key, selectedLocalId.value)
    bindTarget.value = null
    feedback.value = { ok: true, text: '绑定已更新' }
    await loadAll()
  } catch (e: any) {
    feedback.value = { ok: false, text: e.message }
  }
}

async function syncOne(remote: any) {
  busy.value = true
  try {
    const res = await api.syncCert(remote.group_id, remote.cert_key)
    feedback.value = { ok: res.status !== 'error', text: `${remote.primary_domain}: ${res.detail}` }
    await loadAll()
  } catch (e: any) {
    feedback.value = { ok: false, text: e.message }
  } finally {
    busy.value = false
  }
}

async function syncAll() {
  busy.value = true
  try {
    await api.syncAllCerts()
    feedback.value = { ok: true, text: '同步完成' }
    await loadAll()
  } catch (e: any) {
    feedback.value = { ok: false, text: e.message }
  } finally {
    busy.value = false
  }
}

watch(
  () => route.query.tab,
  (q) => {
    if (q === 'local' || q === 'remote' || q === 'logs') tab.value = q
  },
  { immediate: true }
)

onMounted(() => {
  loadAll()
  if (tab.value === 'logs') loadLogs()
})
</script>

<style scoped>
.domain-main {
  font-weight: 500;
}

.san-meta {
  font-size: 11px;
  color: var(--text-tertiary);
}

.cell-muted {
  color: var(--text-secondary);
  font-size: 12px;
}

.tag-row {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

.action-row {
  display: flex;
  align-items: center;
  gap: 6px;
}
</style>
