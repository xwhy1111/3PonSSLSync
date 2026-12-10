<template>
  <AppShell>
    <template #breadcrumb>
      <router-link to="/certificates" class="crumb-link">证书</router-link>
      <ChevronRight :size="14" class="crumb-sep" />
      <span class="mono">{{ detail?.cert?.primary_domain || certId }}</span>
    </template>

    <template #actions>
      <router-link to="/certificates" class="btn">
        <ArrowLeft :size="13" />
        <span>返回列表</span>
      </router-link>
    </template>

    <div v-if="notice" class="notice-bar" :class="notice.ok ? 'notice-ok' : 'notice-err'">
      <span>{{ notice.text }}</span>
      <button type="button" class="btn btn-ghost btn-sm" @click="notice = null">关闭</button>
    </div>

    <div v-if="detail" class="detail-split">
      <!-- Left Column: X.509 Certificate Metadata -->
      <section class="detail-left">
        <header class="pane-header">
          <span class="pane-title">X.509 证书元数据</span>
          <span class="tag">{{ detail.cert.source }}</span>
        </header>
        <div class="kv-list">
          <div class="kv-row">
            <div class="kv-label">本地 ID</div>
            <div class="kv-value mono">{{ detail.cert.local_id }}</div>
          </div>
          <div class="kv-row">
            <div class="kv-label">主域名</div>
            <div class="kv-value mono">{{ detail.cert.primary_domain }}</div>
          </div>
          <div class="kv-row">
            <div class="kv-label">SAN 列表</div>
            <div class="kv-value">
              <div class="san-tags">
                <span v-for="s in detail.cert.sans" :key="s" class="tag mono">{{ s }}</span>
              </div>
            </div>
          </div>
          <div class="kv-row">
            <div class="kv-label">颁发者</div>
            <div class="kv-value">{{ detail.cert.issuer }}</div>
          </div>
          <div class="kv-row">
            <div class="kv-label">序列号</div>
            <div class="kv-value mono">{{ detail.cert.serial_hex }}</div>
          </div>
          <div class="kv-row">
            <div class="kv-label">SHA-256 指纹</div>
            <div class="kv-value">
              <FingerprintField :value="detail.cert.sha256" />
            </div>
          </div>
          <div class="kv-row">
            <div class="kv-label">生效时间</div>
            <div class="kv-value mono">{{ formatDateTime(detail.cert.not_before) }}</div>
          </div>
          <div class="kv-row">
            <div class="kv-label">到期时间</div>
            <div class="kv-value mono">
              {{ formatDateTime(detail.cert.not_after) }}（剩余 {{ daysRemaining(detail.cert.not_after) }} 天）
            </div>
          </div>
          <div class="kv-row">
            <div class="kv-label">来源备注</div>
            <div class="kv-value">{{ detail.cert.extra || '-' }}</div>
          </div>
        </div>
      </section>

      <!-- Right Column: Distribution / Sync Controls & Scoped History -->
      <section class="detail-right">
        <!-- Master Distribution Controls -->
        <div v-if="role === 'master'" class="pane">
          <header class="pane-header">
            <span class="pane-title">共享组发布</span>
          </header>
          <div class="data-table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>共享组</th>
                  <th>发布状态</th>
                  <th style="width: 170px">操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-if="!detail.groups.length">
                  <td colspan="3" class="empty-cell">请先在「共享组」创建组</td>
                </tr>
                <tr v-for="g in detail.groups" :key="g.group_id">
                  <td>{{ g.name }}</td>
                  <td>
                    <StatusDot
                      :tone="isPublished(g.group_id) ? 'ok' : 'muted'"
                      :label="isPublished(g.group_id) ? '已发布' : '未发布'"
                    />
                  </td>
                  <td>
                    <div class="action-row">
                      <button
                        v-if="!isPublished(g.group_id)"
                        type="button"
                        class="btn btn-primary btn-sm"
                        :disabled="busy"
                        @click="publish(g.group_id)"
                      >
                        发布
                      </button>
                      <template v-else>
                        <button
                          type="button"
                          class="btn btn-primary btn-sm"
                          :disabled="busy"
                          @click="push(g.group_id)"
                        >
                          推送
                        </button>
                        <button
                          type="button"
                          class="btn btn-sm"
                          :disabled="busy"
                          @click="unpublish(g.group_id)"
                        >
                          取消
                        </button>
                      </template>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <!-- Client Binding Controls -->
        <div v-else class="pane">
          <header class="pane-header">
            <span class="pane-title">远端同步源</span>
          </header>
          <div class="client-bind-box">
            <div class="form-group">
              <label class="form-label" for="remote-source">绑定共享组远端证书</label>
              <select id="remote-source" v-model="selectedRemoteComposite" class="select">
                <option value="">-- 自动按域名匹配 --</option>
                <option
                  v-for="r in detail.available_remotes"
                  :key="`${r.group_id}::${r.cert_key}`"
                  :value="`${r.group_id}::${r.cert_key}`"
                >
                  {{ r.primary_domain }} (r{{ r.revision }})
                </option>
              </select>
            </div>
            <div class="action-row">
              <button
                type="button"
                class="btn"
                :disabled="!selectedRemoteComposite || busy"
                @click="saveClientBind"
              >
                保存绑定
              </button>
              <button
                type="button"
                class="btn btn-primary"
                :disabled="!selectedRemoteComposite || busy"
                @click="syncBoundNow"
              >
                立即拉取同步
              </button>
            </div>
          </div>
        </div>

        <!-- Scoped Sync Logs -->
        <div class="pane">
          <header class="pane-header">
            <span class="pane-title">当前证书同步记录</span>
          </header>
          <div class="data-table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>时间</th>
                  <th>方向</th>
                  <th>状态</th>
                  <th>详情</th>
                </tr>
              </thead>
              <tbody>
                <tr v-if="!detail.logs.length">
                  <td colspan="4" class="empty-cell">暂无记录</td>
                </tr>
                <tr v-for="l in detail.logs" :key="l.id">
                  <td class="mono cell-muted">{{ formatShortTime(l.timestamp_ms) }}</td>
                  <td><span class="tag">{{ l.direction }}</span></td>
                  <td>
                    <StatusDot
                      :tone="l.status === 'success' ? 'ok' : l.status === 'skipped' ? 'warn' : 'err'"
                      :label="l.status === 'success' ? '成功' : l.status === 'skipped' ? '跳过' : '失败'"
                    />
                  </td>
                  <td class="cell-muted">{{ l.detail }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  </AppShell>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ArrowLeft, ChevronRight } from 'lucide-vue-next'
import { api, daysRemaining, formatDateTime, formatShortTime } from '../api'
import { sessionState } from '../router'
import AppShell from '../components/AppShell.vue'
import FingerprintField from '../components/FingerprintField.vue'
import StatusDot from '../components/StatusDot.vue'

const route = useRoute()
const certId = computed(() => String(route.params.id || ''))
const role = computed(() => sessionState.status?.role || 'client')

const detail = ref<any>(null)
const busy = ref(false)
const notice = ref<{ ok: boolean; text: string } | null>(null)
const selectedRemoteComposite = ref('')

function isPublished(groupId: string): boolean {
  return (detail.value?.published_group_ids || []).includes(groupId)
}

async function load() {
  detail.value = await api.certDetail(certId.value)
  if (detail.value?.current_binding) {
    selectedRemoteComposite.value = `${detail.value.current_binding.group_id}::${detail.value.current_binding.cert_key}`
  }
}

async function publish(groupId: string) {
  busy.value = true
  try {
    await api.publishCert(groupId, certId.value)
    notice.value = { ok: true, text: '已发布并向在线节点推送' }
    await load()
  } catch (e: any) {
    notice.value = { ok: false, text: e.message }
  } finally {
    busy.value = false
  }
}

async function unpublish(groupId: string) {
  busy.value = true
  try {
    await api.unpublishCert(groupId, certId.value)
    notice.value = { ok: true, text: '已取消共享发布' }
    await load()
  } catch (e: any) {
    notice.value = { ok: false, text: e.message }
  } finally {
    busy.value = false
  }
}

async function push(groupId: string) {
  busy.value = true
  try {
    const res = await api.pushCert(groupId, certId.value)
    notice.value = { ok: true, text: `已推送至 ${(res.results || []).length} 个对端节点` }
    await load()
  } catch (e: any) {
    notice.value = { ok: false, text: e.message }
  } finally {
    busy.value = false
  }
}

async function saveClientBind() {
  if (!selectedRemoteComposite.value) return
  const [groupId, certKey] = selectedRemoteComposite.value.split('::')
  busy.value = true
  try {
    await api.bindCert(groupId, certKey, certId.value)
    notice.value = { ok: true, text: '绑定已保存' }
    await load()
  } catch (e: any) {
    notice.value = { ok: false, text: e.message }
  } finally {
    busy.value = false
  }
}

async function syncBoundNow() {
  if (!selectedRemoteComposite.value) return
  const [groupId, certKey] = selectedRemoteComposite.value.split('::')
  busy.value = true
  try {
    const res = await api.syncCert(groupId, certKey)
    notice.value = { ok: res.status !== 'error', text: res.detail }
    await load()
  } catch (e: any) {
    notice.value = { ok: false, text: e.message }
  } finally {
    busy.value = false
  }
}

onMounted(load)
</script>

<style scoped>
.crumb-link {
  color: var(--text-secondary);
  font-weight: 500;
}

.crumb-link:hover {
  color: var(--text-primary);
}

.crumb-sep {
  color: var(--text-tertiary);
}

.detail-split {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1.15fr);
  min-height: calc(100vh - var(--topbar-height));
  align-items: start;
}

.detail-left {
  background: var(--bg-surface);
  min-height: 100%;
  border-right: 1px solid var(--border-hairline);
}

.detail-right {
  background: var(--bg-canvas);
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.san-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

.client-bind-box {
  padding: 16px;
}

.action-row {
  display: flex;
  align-items: center;
  gap: 6px;
}

.cell-muted {
  color: var(--text-secondary);
  font-size: 12px;
}

@media (max-width: 767px) {
  .detail-split {
    grid-template-columns: 1fr;
  }
  .detail-left {
    border-right: none;
    border-bottom: 1px solid var(--border-hairline);
  }
}
</style>
