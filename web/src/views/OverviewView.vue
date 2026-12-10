<template>
  <AppShell title="概览">
    <template #actions>
      <button type="button" class="btn" :disabled="refreshing" @click="triggerGossip">
        <RefreshCw :size="13" />
        <span>刷新 Mesh</span>
      </button>
    </template>

    <div v-if="data">
      <!-- Permission warning bar only when DSM/1Panel lacks write access -->
      <div v-if="!data.adapter.writable" class="notice-bar notice-warn">
        <span>{{ data.adapter.adapter_name }} · {{ data.adapter.detail }}</span>
        <router-link to="/settings">前往设置</router-link>
      </div>

      <!-- Flat hairline-divided metric strip (Zero rounded cards) -->
      <section class="metric-strip">
        <div class="metric-cell metric-highlight">
          <div class="metric-label">节点角色</div>
          <div class="metric-value text-accent">{{ roleLabel(data.node.role) }}</div>
          <div class="metric-meta mono">{{ data.adapter.adapter_name }} · {{ data.node.listen }}</div>
        </div>
        <div class="metric-cell">
          <div class="metric-label">Mesh 在线节点</div>
          <div class="metric-value num">
            {{ data.metrics.online_peers }}<span class="metric-slash">/{{ data.metrics.total_peers }}</span>
          </div>
          <div class="metric-meta">{{ data.metrics.group_count }} 个共享组</div>
        </div>
        <div class="metric-cell">
          <div class="metric-label">{{ data.node.role === 'master' ? '已发布证书' : '已匹配证书' }}</div>
          <div class="metric-value num">
            {{ data.node.role === 'master' ? data.metrics.published_certs : data.metrics.matched_remote }}
            <span class="metric-slash">/{{ data.node.role === 'master' ? data.metrics.local_certs : data.metrics.remote_certs }}</span>
          </div>
          <div class="metric-meta">本地发现 {{ data.metrics.local_certs }} 项</div>
        </div>
        <div class="metric-cell">
          <div class="metric-label">临期证书（&lt;15天）</div>
          <div class="metric-value num" :class="{ 'text-warn': data.metrics.expiring_soon > 0 }">
            {{ data.metrics.expiring_soon }}
          </div>
          <div class="metric-meta mono">ML-KEM-768 + ML-DSA-65</div>
        </div>
      </section>

      <!-- Desktop 2-Column Split: Mesh Peers & Recent Sync Stream -->
      <section class="overview-split">
        <div class="split-pane">
          <header class="pane-header">
            <span class="pane-title">Mesh 节点</span>
            <router-link to="/groups" class="pane-link">管理共享组</router-link>
          </header>
          <div class="data-table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>节点</th>
                  <th>角色</th>
                  <th>HTTP 端点</th>
                  <th>延迟</th>
                  <th>状态</th>
                </tr>
              </thead>
              <tbody>
                <tr v-if="!data.peers.length">
                  <td colspan="5" class="empty-cell">暂无共享组节点</td>
                </tr>
                <tr
                  v-for="p in data.peers"
                  :key="p.node_id"
                  class="clickable"
                  @click="$router.push('/groups')"
                >
                  <td>
                    <span class="cell-primary">{{ p.node_name }}</span>
                    <span v-if="p.is_self" class="tag" style="margin-left: 6px">本机</span>
                  </td>
                  <td>{{ roleLabel(p.role) }}</td>
                  <td class="mono cell-muted">{{ p.endpoint || '-' }}</td>
                  <td class="mono">{{ p.latency_ms != null ? `${p.latency_ms}ms` : '-' }}</td>
                  <td>
                    <StatusDot
                      :tone="p.status === 'online' ? 'ok' : 'muted'"
                      :label="p.status === 'online' ? '在线' : '离线'"
                    />
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="split-pane split-pane-right">
          <header class="pane-header">
            <span class="pane-title">最近同步</span>
            <router-link to="/certificates?tab=logs" class="pane-link">全部记录</router-link>
          </header>
          <div class="data-table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>时间</th>
                  <th>域名</th>
                  <th>结果</th>
                </tr>
              </thead>
              <tbody>
                <tr v-if="!data.recent_logs.length">
                  <td colspan="3" class="empty-cell">暂无同步记录</td>
                </tr>
                <tr v-for="l in data.recent_logs" :key="l.id">
                  <td class="mono cell-muted">{{ formatShortTime(l.timestamp_ms) }}</td>
                  <td class="mono">{{ l.domain }}</td>
                  <td>
                    <StatusDot
                      :tone="logTone(l.status)"
                      :label="logLabel(l.status)"
                    />
                  </td>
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
import { onMounted, ref } from 'vue'
import { RefreshCw } from 'lucide-vue-next'
import { api, formatShortTime, roleLabel } from '../api'
import AppShell from '../components/AppShell.vue'
import StatusDot from '../components/StatusDot.vue'

const data = ref<any>(null)
const refreshing = ref(false)

async function load() {
  data.value = await api.overview()
}

async function triggerGossip() {
  refreshing.value = true
  try {
    await api.gossipNow()
    await load()
  } finally {
    refreshing.value = false
  }
}

function logTone(st: string): 'ok' | 'warn' | 'err' | 'muted' {
  if (st === 'success') return 'ok'
  if (st === 'skipped') return 'warn'
  if (st === 'error') return 'err'
  return 'muted'
}

function logLabel(st: string): string {
  if (st === 'success') return '成功'
  if (st === 'skipped') return '跳过'
  if (st === 'error') return '失败'
  return st
}

onMounted(load)
</script>

<style scoped>
.metric-strip {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  background: var(--bg-surface);
  border-bottom: 1px solid var(--border-hairline);
}

.metric-cell {
  padding: 16px 24px;
  border-right: 1px solid var(--border-hairline);
}

.metric-cell:last-child {
  border-right: none;
}

.metric-label {
  font-size: 12px;
  color: var(--text-tertiary);
}

.metric-value {
  margin-top: 4px;
  font-size: 22px;
  font-weight: 600;
  line-height: 1.2;
  color: var(--text-primary);
}

.metric-slash {
  font-size: 14px;
  font-weight: 400;
  color: var(--text-tertiary);
}

.metric-meta {
  margin-top: 6px;
  font-size: 12px;
  color: var(--text-tertiary);
}

.text-accent {
  color: var(--accent);
}

.text-warn {
  color: var(--status-warn);
}

.overview-split {
  display: grid;
  grid-template-columns: minmax(0, 1.35fr) minmax(0, 1fr);
  align-items: start;
  min-height: calc(100vh - 150px);
}

.split-pane {
  background: var(--bg-surface);
  min-height: 100%;
}

.split-pane-right {
  border-left: 1px solid var(--border-hairline);
}

.pane-link {
  font-size: 12px;
  font-weight: 500;
}

.cell-primary {
  font-weight: 500;
}

.cell-muted {
  color: var(--text-secondary);
  font-size: 12px;
}

@media (max-width: 767px) {
  .metric-strip {
    grid-template-columns: repeat(2, 1fr);
  }
  .metric-cell {
    border-bottom: 1px solid var(--border-hairline);
  }
  .overview-split {
    grid-template-columns: 1fr;
  }
  .split-pane-right {
    border-left: none;
    border-top: 1px solid var(--border-hairline);
  }
}
</style>
