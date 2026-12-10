<template>
  <AppShell title="共享组">
    <template #actions>
      <button type="button" class="btn" @click="joinDrawerOpen = true">
        <Link2 :size="13" />
        <span>加入共享组</span>
      </button>
      <button type="button" class="btn btn-primary" @click="createDrawerOpen = true">
        <Plus :size="13" />
        <span>新建共享组</span>
      </button>
    </template>

    <div v-if="notice" class="notice-bar" :class="notice.ok ? 'notice-ok' : 'notice-err'">
      <span>{{ notice.text }}</span>
      <button type="button" class="btn btn-ghost btn-sm" @click="notice = null">关闭</button>
    </div>

    <!-- Desktop Master-Detail Split Layout -->
    <div class="master-detail">
      <!-- Left Master List (264px fixed) -->
      <aside class="group-list-col">
        <div class="pane-header">
          <span class="pane-title">组列表（{{ groups.length }}）</span>
          <button type="button" class="btn btn-ghost btn-sm" title="Mesh 心跳同步" @click="gossipNow">
            <RefreshCw :size="13" />
          </button>
        </div>
        <div v-if="!groups.length" class="empty-list">暂无共享组</div>
        <button
          v-for="g in groups"
          :key="g.group_id"
          type="button"
          class="group-item"
          :class="{ active: selectedGroupId === g.group_id }"
          @click="selectedGroupId = g.group_id"
        >
          <div class="group-item-top">
            <span class="group-item-name">{{ g.name }}</span>
            <span class="tag" :class="g.is_owner ? 'tag-blue' : ''">
              {{ g.is_owner ? '创建者' : '成员' }}
            </span>
          </div>
          <div class="group-item-meta mono">
            <span>{{ g.peers.length }} 节点</span>
            <span>·</span>
            <span>{{ g.published_certs.length + g.remote_certs.length }} 证书</span>
          </div>
        </button>
      </aside>

      <!-- Right Detail Workspace with Isolated L2 Tabs -->
      <section class="group-detail-col">
        <div v-if="!selectedGroup" class="empty-detail">从左侧选择共享组，或新建 / 加入共享组</div>

        <template v-else>
          <header class="group-hero-bar">
            <div>
              <h2 class="group-title">{{ selectedGroup.name }}</h2>
              <div class="group-id mono">{{ selectedGroup.group_id }}</div>
            </div>
            <div class="group-hero-right">
              <button
                v-if="selectedGroup.share_link"
                type="button"
                class="btn btn-primary btn-sm"
                @click="copyShareLink(selectedGroup.share_link)"
              >
                {{ tokenCopied ? '已复制连接' : '复制共享组连接' }}
              </button>
              <span class="tag tag-green mono">ML-KEM-768 + ML-DSA-65</span>
            </div>
          </header>

          <div class="tab-bar">
            <button type="button" class="tab-btn" :class="{ active: subTab === 'peers' }" @click="subTab = 'peers'">
              <span>成员节点</span>
              <span class="tab-count">{{ selectedGroup.peers.length }}</span>
            </button>
            <button type="button" class="tab-btn" :class="{ active: subTab === 'certs' }" @click="subTab = 'certs'">
              <span>关联证书</span>
              <span class="tab-count">{{ selectedGroup.published_certs.length + selectedGroup.remote_certs.length }}</span>
            </button>
            <button type="button" class="tab-btn" :class="{ active: subTab === 'keys' }" @click="subTab = 'keys'">
              <span>密钥与邀请</span>
            </button>
          </div>

          <!-- L2 Tab: Peers -->
          <div v-if="subTab === 'peers'" class="data-table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>节点名称</th>
                  <th>角色</th>
                  <th>HTTP 地址</th>
                  <th>抗量子公钥指纹</th>
                  <th>延迟</th>
                  <th>状态</th>
                  <th style="width: 72px">操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="p in selectedGroup.peers" :key="p.node_id">
                  <td>
                    <span class="cell-primary">{{ p.node_name }}</span>
                    <span v-if="p.is_self" class="tag" style="margin-left: 6px">本机</span>
                  </td>
                  <td>{{ roleLabel(p.role) }}</td>
                  <td class="mono cell-muted">{{ p.endpoint || '-' }}</td>
                  <td><FingerprintField :value="p.fingerprint" short /></td>
                  <td class="mono">{{ p.latency_ms != null ? `${p.latency_ms}ms` : '-' }}</td>
                  <td>
                    <StatusDot
                      :tone="p.status === 'online' ? 'ok' : 'muted'"
                      :label="p.status === 'online' ? '在线' : '离线'"
                    />
                  </td>
                  <td>
                    <button
                      v-if="!p.is_self"
                      type="button"
                      class="btn btn-ghost btn-sm"
                      @click="removePeer(p.node_id)"
                    >
                      移除
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <!-- L2 Tab: Group Certificate (1 Group <-> 1 Cert) -->
          <div v-if="subTab === 'certs'" class="group-cert-panel">
            <!-- Master 1-to-1 Certificate Selector -->
            <div v-if="role === 'master'" class="group-cert-bind-bar">
              <div class="bind-bar-left">
                <label class="form-label" for="grp-cert-select">共享组关联证书（每组仅绑定 1 个证书，变动后自动立即推送）</label>
                <div class="bind-bar-row">
                  <select id="grp-cert-select" v-model="selectedGroupCertId" class="select">
                    <option value="">-- 未关联证书 --</option>
                    <option v-for="lc in localCerts" :key="lc.local_id" :value="lc.local_id">
                      {{ lc.primary_domain }} ({{ lc.source }} · {{ lc.local_id }})
                    </option>
                  </select>
                  <button
                    type="button"
                    class="btn btn-primary"
                    :disabled="busy || !selectedGroupCertId"
                    @click="bindAndPushGroupCert"
                  >
                    保存关联并推送
                  </button>
                  <button
                    v-if="selectedGroup.published_certs.length"
                    type="button"
                    class="btn"
                    :disabled="busy"
                    @click="unbindGroupCert"
                  >
                    解除关联
                  </button>
                </div>
              </div>
            </div>

            <div class="data-table-wrap">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>域名</th>
                    <th>来源</th>
                    <th>版本</th>
                    <th>SHA-256 指纹</th>
                    <th>到期时间</th>
                    <th v-if="role === 'master'" style="width: 96px">操作</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-if="!selectedGroup.published_certs.length && !selectedGroup.remote_certs.length">
                    <td :colspan="role === 'master' ? 6 : 5" class="empty-cell">该共享组暂未关联证书</td>
                  </tr>
                  <tr v-for="c in selectedGroup.published_certs" :key="`pub:${c.local_cert_id}`">
                    <td class="mono cell-primary">{{ c.primary_domain }}</td>
                    <td><span class="tag tag-accent">母机发布</span></td>
                    <td class="mono">r{{ c.revision }}</td>
                    <td><FingerprintField :value="c.sha256" short /></td>
                    <td class="mono cell-muted">{{ formatDateTime(c.not_after) }}</td>
                    <td v-if="role === 'master'">
                      <button
                        type="button"
                        class="btn btn-sm"
                        :disabled="busy"
                        @click="pushGroupCertNow(c.local_cert_id)"
                      >
                        立即推送
                      </button>
                    </td>
                  </tr>
                  <tr v-for="r in selectedGroup.remote_certs" :key="`rem:${r.cert_key}`">
                    <td class="mono cell-primary">{{ r.primary_domain }}</td>
                    <td class="mono cell-muted">{{ r.source_node_id }}</td>
                    <td class="mono">r{{ r.revision }}</td>
                    <td><FingerprintField :value="r.sha256" short /></td>
                    <td class="mono cell-muted">{{ formatDateTime(r.not_after) }}</td>
                    <td v-if="role === 'master'">-</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <!-- L2 Tab: Group PQ Keys & Invite Generation -->
          <div v-if="subTab === 'keys'" class="keys-panel">
            <div class="kv-list" style="border-bottom: 1px solid var(--border-hairline)">
              <div class="kv-row">
                <div class="kv-label">共享组 ID</div>
                <div class="kv-value"><FingerprintField :value="selectedGroup.group_id" /></div>
              </div>
              <div class="kv-row">
                <div class="kv-label">组抗量子公钥指纹</div>
                <div class="kv-value"><FingerprintField :value="selectedGroup.pq_fingerprint" /></div>
              </div>
              <div class="kv-row">
                <div class="kv-label">创建节点</div>
                <div class="kv-value mono">{{ selectedGroup.creator_node_id }}</div>
              </div>
            </div>

            <div v-if="selectedGroup.is_owner" class="invite-section">
              <div class="token-output" style="margin-top: 0">
                <div class="token-head">
                  <span class="form-label">共享组连接（所有设备直接粘贴加入）</span>
                  <div class="action-row">
                    <button
                      type="button"
                      class="btn btn-primary btn-sm"
                      :disabled="!selectedGroup.share_link"
                      @click="copyShareLink(selectedGroup.share_link)"
                    >
                      {{ tokenCopied ? '已复制' : '复制连接' }}
                    </button>
                    <button type="button" class="btn btn-sm" :disabled="busy" @click="rotateShareLink">
                      重新生成
                    </button>
                  </div>
                </div>
                <textarea
                  :value="selectedGroup.share_link || ''"
                  readonly
                  class="textarea mono token-area"
                />
              </div>
            </div>

            <div class="danger-row">
              <button type="button" class="btn btn-danger" @click="deleteCurrentGroup">
                退出 / 删除该共享组
              </button>
            </div>
          </div>
        </template>
      </section>
    </div>

    <!-- L3 Side Drawer: Create Group -->
    <SideDrawer :open="createDrawerOpen" title="新建共享组" @close="createDrawerOpen = false">
      <div class="form-group">
        <label class="form-label" for="new-grp-name">共享组名称</label>
        <input id="new-grp-name" v-model.trim="newGroupName" type="text" class="input" placeholder="例如 prod-ssl-mesh" />
      </div>
      <template #footer>
        <button type="button" class="btn" @click="createDrawerOpen = false">取消</button>
        <button type="button" class="btn btn-primary" :disabled="!newGroupName || busy" @click="createGroup">
          创建
        </button>
      </template>
    </SideDrawer>

    <!-- L3 Side Drawer: Join Group -->
    <SideDrawer :open="joinDrawerOpen" title="加入共享组" @close="joinDrawerOpen = false">
      <div class="form-group">
        <label class="form-label" for="join-token">粘贴共享组连接（3ponsslsync://）</label>
        <textarea
          id="join-token"
          v-model.trim="joinToken"
          class="textarea mono"
          rows="6"
          placeholder="3ponsslsync://grp_...@host:8048?token=...#组名"
        />
      </div>
      <template #footer>
        <button type="button" class="btn" @click="joinDrawerOpen = false">取消</button>
        <button type="button" class="btn btn-primary" :disabled="!joinToken || busy" @click="joinGroup">
          立即加入
        </button>
      </template>
    </SideDrawer>
  </AppShell>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { Link2, Plus, RefreshCw } from 'lucide-vue-next'
import { api, copyText, formatDateTime, roleLabel } from '../api'
import { sessionState } from '../router'
import AppShell from '../components/AppShell.vue'
import FingerprintField from '../components/FingerprintField.vue'
import SideDrawer from '../components/SideDrawer.vue'
import StatusDot from '../components/StatusDot.vue'

const role = computed(() => sessionState.status?.role || 'client')
const groups = ref<any[]>([])
const localCerts = ref<any[]>([])
const selectedGroupId = ref('')
const selectedGroupCertId = ref('')
const subTab = ref<'peers' | 'certs' | 'keys'>('peers')
const busy = ref(false)
const notice = ref<{ ok: boolean; text: string } | null>(null)

const createDrawerOpen = ref(false)
const newGroupName = ref('')

const joinDrawerOpen = ref(false)
const joinToken = ref('')
const tokenCopied = ref(false)

const selectedGroup = computed(() => groups.value.find((g) => g.group_id === selectedGroupId.value) || null)

async function load() {
  const [res, certRes] = await Promise.all([api.groups(), api.certs().catch(() => null)])
  groups.value = res.groups || []
  if (certRes?.local_certs) {
    localCerts.value = certRes.local_certs
  }
  if (!selectedGroupId.value && groups.value.length) {
    selectedGroupId.value = groups.value[0].group_id
  } else if (selectedGroupId.value && !groups.value.some((g) => g.group_id === selectedGroupId.value)) {
    selectedGroupId.value = groups.value[0]?.group_id || ''
  }
  syncSelectedGroupCert()
}

function syncSelectedGroupCert() {
  const g = selectedGroup.value
  selectedGroupCertId.value = g?.published_certs?.[0]?.local_cert_id || ''
}

watch(selectedGroupId, syncSelectedGroupCert)

async function bindAndPushGroupCert() {
  if (!selectedGroup.value || !selectedGroupCertId.value) return
  busy.value = true
  try {
    await api.publishCert(selectedGroup.value.group_id, selectedGroupCertId.value)
    await load()
    notice.value = { ok: true, text: '已关联证书并立即向共享组推送' }
  } catch (e: any) {
    notice.value = { ok: false, text: e.message }
  } finally {
    busy.value = false
  }
}

async function unbindGroupCert() {
  const current = selectedGroup.value?.published_certs?.[0]
  if (!selectedGroup.value || !current) return
  busy.value = true
  try {
    await api.unpublishCert(selectedGroup.value.group_id, current.local_cert_id)
    await load()
    notice.value = { ok: true, text: '已解除共享组证书关联' }
  } catch (e: any) {
    notice.value = { ok: false, text: e.message }
  } finally {
    busy.value = false
  }
}

async function pushGroupCertNow(localCertId: string) {
  if (!selectedGroup.value) return
  busy.value = true
  try {
    const res = await api.pushCert(selectedGroup.value.group_id, localCertId)
    notice.value = { ok: true, text: `已推送至 ${(res.results || []).length} 个对端节点` }
    await load()
  } catch (e: any) {
    notice.value = { ok: false, text: e.message }
  } finally {
    busy.value = false
  }
}

async function createGroup() {
  busy.value = true
  try {
    const res = await api.createGroup(newGroupName.value)
    newGroupName.value = ''
    createDrawerOpen.value = false
    await load()
    selectedGroupId.value = res.group_id
    notice.value = { ok: true, text: `已创建共享组 ${res.name}` }
  } catch (e: any) {
    notice.value = { ok: false, text: e.message }
  } finally {
    busy.value = false
  }
}

async function joinGroup() {
  busy.value = true
  try {
    const res = await api.joinGroup(joinToken.value)
    joinToken.value = ''
    joinDrawerOpen.value = false
    await load()
    selectedGroupId.value = res.group_id
    notice.value = { ok: true, text: `已加入共享组 ${res.name}` }
  } catch (e: any) {
    notice.value = { ok: false, text: e.message }
  } finally {
    busy.value = false
  }
}

async function rotateShareLink() {
  if (!selectedGroup.value) return
  busy.value = true
  try {
    await api.createInvite(selectedGroup.value.group_id, true)
    await load()
    tokenCopied.value = false
    notice.value = { ok: true, text: '已重新生成共享组连接（旧连接已失效）' }
  } catch (e: any) {
    notice.value = { ok: false, text: e.message }
  } finally {
    busy.value = false
  }
}

async function copyShareLink(link: string) {
  if (!link) return
  if (await copyText(link)) {
    tokenCopied.value = true
    setTimeout(() => (tokenCopied.value = false), 1500)
  }
}

async function removePeer(nodeId: string) {
  if (!selectedGroup.value) return
  await api.removePeer(selectedGroup.value.group_id, nodeId)
  await load()
}

async function deleteCurrentGroup() {
  if (!selectedGroup.value) return
  await api.deleteGroup(selectedGroup.value.group_id)
  notice.value = { ok: true, text: '已移除共享组' }
  await load()
}

async function gossipNow() {
  const res = await api.gossipNow()
  notice.value = { ok: true, text: `已与 ${res.contacted} 个节点完成 Mesh 交换` }
  await load()
}

onMounted(load)
</script>

<style scoped>
.master-detail {
  display: grid;
  grid-template-columns: 228px minmax(0, 1fr);
  min-height: calc(100vh - var(--topbar-height));
  background: var(--bg-surface);
}

.group-list-col {
  border-right: 1px solid var(--border-hairline);
  background: var(--bg-subtle);
  display: flex;
  flex-direction: column;
}

.empty-list,
.empty-detail {
  padding: 40px 20px;
  text-align: center;
  color: var(--text-tertiary);
}

.group-item {
  width: 100%;
  text-align: left;
  padding: 12px 14px;
  border: none;
  border-bottom: 1px solid var(--border-hairline);
  background: transparent;
  cursor: pointer;
  transition: background var(--transition-fast);
}

.group-item:hover {
  background: var(--bg-hover);
}

.group-item.active {
  background: var(--accent-subtle);
  color: var(--accent-text);
}

.group-item.active .group-item-name {
  color: var(--accent-text);
}

.group-item-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.group-item-name {
  font-weight: 600;
  color: var(--text-primary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.group-item-meta {
  margin-top: 4px;
  font-size: 11px;
  color: var(--text-tertiary);
  display: flex;
  gap: 6px;
}

.group-detail-col {
  min-width: 0;
  background: var(--bg-surface);
}

.group-hero-bar {
  padding: 16px 24px;
  border-bottom: 1px solid var(--border-hairline);
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.group-hero-right {
  display: flex;
  align-items: center;
  gap: 8px;
}

.action-row {
  display: flex;
  align-items: center;
  gap: 6px;
}

.group-title {
  margin: 0;
  font-size: 16px;
  font-weight: 600;
}

.group-id {
  margin-top: 2px;
  font-size: 12px;
  color: var(--text-tertiary);
}

.group-cert-bind-bar {
  padding: 16px 24px;
  border-bottom: 1px solid var(--border-hairline);
  background: var(--bg-subtle);
}

.bind-bar-left {
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-width: 680px;
}

.bind-bar-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.keys-panel {
  display: flex;
  flex-direction: column;
}

.invite-section {
  padding: 20px 24px;
  border-bottom: 1px solid var(--border-hairline);
}

.sub-heading {
  margin: 0 0 14px;
  font-size: 13px;
  font-weight: 600;
}

.invite-form-grid {
  display: grid;
  grid-template-columns: 140px 140px 1fr;
  gap: 12px;
  max-width: 680px;
}

.token-output {
  margin-top: 16px;
  max-width: 680px;
}

.token-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 6px;
}

.token-area {
  min-height: 96px;
  font-size: 11px;
  word-break: break-all;
}

.danger-row {
  padding: 20px 24px;
}

.cell-primary {
  font-weight: 500;
}

.cell-muted {
  color: var(--text-secondary);
  font-size: 12px;
}

@media (max-width: 767px) {
  .master-detail {
    grid-template-columns: 1fr;
    grid-template-rows: auto 1fr;
  }
  .group-list-col {
    border-right: none;
    border-bottom: 1px solid var(--border-hairline);
  }
  .invite-form-grid {
    grid-template-columns: 1fr;
  }
}
</style>
