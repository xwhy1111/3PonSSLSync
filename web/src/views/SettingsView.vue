<template>
  <AppShell title="设置">
    <template #actions>
      <button
        v-if="section !== 'security'"
        type="button"
        class="btn btn-primary"
        :disabled="saving || !config"
        @click="saveConfig"
      >
        {{ saving ? '保存中...' : '保存变更' }}
      </button>
    </template>

    <div v-if="notice" class="notice-bar" :class="notice.ok ? 'notice-ok' : 'notice-err'">
      <span>{{ notice.text }}</span>
      <button type="button" class="btn btn-ghost btn-sm" @click="notice = null">关闭</button>
    </div>

    <!-- Desktop 2-Column Settings Navigation (macOS Settings / Carbon Pattern) -->
    <div v-if="config" class="settings-layout">
      <aside class="settings-nav">
        <button
          v-for="item in categories"
          :key="item.id"
          type="button"
          class="settings-nav-item"
          :class="{ active: section === item.id }"
          @click="section = item.id"
        >
          <component :is="item.icon" :size="15" :stroke-width="1.75" />
          <span>{{ item.label }}</span>
        </button>
      </aside>

      <section class="settings-content">
        <!-- Category 1: Node & Role -->
        <div v-if="section === 'node'" class="settings-pane">
          <h2 class="pane-heading">节点与角色</h2>
          <div class="form-stack">
            <div class="form-group">
              <label class="form-label" for="cfg-name">节点名称</label>
              <input id="cfg-name" v-model.trim="config.node_name" type="text" class="input" />
            </div>

            <div class="form-group">
              <label class="form-label">机器角色</label>
              <div class="segmented">
                <button
                  type="button"
                  :class="{ active: config.role === 'master' }"
                  @click="config.role = 'master'"
                >
                  母机（证书源）
                </button>
                <button
                  type="button"
                  :class="{ active: config.role === 'client' }"
                  @click="config.role = 'client'"
                >
                  子机（自动同步）
                </button>
              </div>
            </div>

            <div class="form-group">
              <label class="form-label" for="cfg-adv">对外可达 HTTP 地址</label>
              <input
                id="cfg-adv"
                v-model.trim="config.advertise_url"
                type="text"
                class="input mono"
                placeholder="http://192.168.1.10:8048"
              />
            </div>

            <div class="kv-list inline-kv">
              <div class="kv-row">
                <div class="kv-label">节点 ID</div>
                <div class="kv-value"><FingerprintField :value="meta.node_id" /></div>
              </div>
              <div class="kv-row">
                <div class="kv-label">抗量子身份指纹</div>
                <div class="kv-value"><FingerprintField :value="meta.pq_fingerprint" /></div>
              </div>
              <div class="kv-row">
                <div class="kv-label">运行根目录</div>
                <div class="kv-value mono">{{ meta.runtime_root }}</div>
              </div>
            </div>
          </div>
        </div>

        <!-- Category 2: Platform Adapter -->
        <div v-if="section === 'adapter'" class="settings-pane">
          <h2 class="pane-heading">证书源适配器</h2>
          <div class="form-stack">
            <div class="status-strip">
              <StatusDot
                :tone="health?.writable ? 'ok' : 'warn'"
                :label="`${health?.adapter_name || '-'} · ${health?.detail || ''}`"
              />
              <span class="tag mono">{{ health?.is_root ? 'UID=0 (root)' : '非 root' }}</span>
            </div>

            <div class="form-group">
              <label class="form-label" for="cfg-adp">适配器模式</label>
              <select id="cfg-adp" v-model="config.adapter" class="select">
                <option value="auto">auto（自动探测）</option>
                <option value="onepanel_v2">onepanel_v2（Ubuntu 1Panel v2）</option>
                <option value="dsm7">dsm7（Synology DSM 7）</option>
                <option value="mock">mock（本地模拟）</option>
              </select>
            </div>

            <template v-if="config.adapter === 'onepanel_v2' || config.adapter === 'auto'">
              <h3 class="sub-section-title">1Panel v2 配置</h3>
              <div class="form-group">
                <label class="form-label" for="op-db">agent.db 路径</label>
                <input id="op-db" v-model.trim="config.onepanel.db_path" type="text" class="input mono" />
              </div>
              <div class="form-group">
                <label class="form-label" for="op-sites">站点目录</label>
                <input id="op-sites" v-model.trim="config.onepanel.sites_dir" type="text" class="input mono" />
              </div>
              <div class="form-group">
                <label class="form-label" for="op-ct">OpenResty 容器名</label>
                <input
                  id="op-ct"
                  v-model.trim="config.onepanel.openresty_container"
                  type="text"
                  class="input mono"
                  placeholder="auto"
                />
              </div>
            </template>

            <template v-if="config.adapter === 'dsm7' || config.adapter === 'auto'">
              <h3 class="sub-section-title">Synology DSM 7 配置</h3>
              <div class="form-group">
                <label class="form-label" for="dsm-arc">证书归档目录</label>
                <input id="dsm-arc" v-model.trim="config.dsm7.archive_dir" type="text" class="input mono" />
              </div>
              <div class="form-group">
                <label class="form-label" for="dsm-root">证书根目录</label>
                <input id="dsm-root" v-model.trim="config.dsm7.cert_root_dir" type="text" class="input mono" />
              </div>
              <div class="form-group">
                <label class="form-label" for="dsm-cmd">重载命令</label>
                <input id="dsm-cmd" v-model.trim="config.dsm7.reload_cmd" type="text" class="input mono" />
              </div>
            </template>
          </div>
        </div>

        <!-- Category 3: Network & Sync -->
        <div v-if="section === 'network'" class="settings-pane">
          <h2 class="pane-heading">网络与同步</h2>
          <div class="form-stack">
            <div class="form-group">
              <label class="form-label" for="cfg-listen">监听地址（修改后需重启生效）</label>
              <input id="cfg-listen" v-model.trim="config.listen" type="text" class="input mono" />
            </div>
            <div class="form-group">
              <label class="form-label" for="cfg-domain">监听域名（留空不限制，支持逗号分隔多个，保存即生效）</label>
              <input
                id="cfg-domain"
                v-model.trim="config.listen_domain"
                type="text"
                class="input mono"
                placeholder="例如 ssl.example.com"
              />
            </div>
            <div class="form-group">
              <label class="form-label" for="cfg-int">轮询周期（秒，≥10）</label>
              <input
                id="cfg-int"
                v-model.number="config.sync_interval_secs"
                type="number"
                min="10"
                max="3600"
                class="input mono"
              />
            </div>
            <div class="form-group">
              <label class="check-row">
                <input v-model="config.auto_sync" type="checkbox" />
                <span>子机自动同步已匹配证书</span>
              </label>
            </div>
          </div>
        </div>

        <!-- Category 4: Security & TOTP -->
        <div v-if="section === 'security'" class="settings-pane">
          <h2 class="pane-heading">安全与 OTP</h2>
          <div class="form-stack">
            <div class="kv-list inline-kv">
              <div class="kv-row">
                <div class="kv-label">当前管理员</div>
                <div class="kv-value mono">{{ meta.username }}</div>
              </div>
              <div class="kv-row">
                <div class="kv-label">双因素认证</div>
                <div class="kv-value">
                  <StatusDot
                    :tone="meta.totp_enabled ? 'ok' : 'muted'"
                    :label="meta.totp_enabled ? 'TOTP 已启用' : '未启用（可选）'"
                  />
                </div>
              </div>
            </div>

            <h3 class="sub-section-title">修改密码</h3>
            <form class="sec-form" @submit.prevent="changePassword">
              <div class="form-group">
                <label class="form-label" for="pw-cur">当前密码</label>
                <input id="pw-cur" v-model="pwCurrent" type="password" class="input" required />
              </div>
              <div class="form-group">
                <label class="form-label" for="pw-new">新密码（至少 8 位）</label>
                <input id="pw-new" v-model="pwNew" type="password" class="input" required minlength="8" />
              </div>
              <div v-if="meta.totp_enabled" class="form-group">
                <label class="form-label" for="pw-otp">当前 OTP 动态码</label>
                <input id="pw-otp" v-model.trim="pwOtp" type="text" maxlength="6" class="input mono" required />
              </div>
              <button type="submit" class="btn btn-primary">更新密码</button>
            </form>

            <h3 class="sub-section-title">TOTP 与会话</h3>
            <div class="action-row">
              <button type="button" class="btn" @click="startTotpRebind">
                {{ meta.totp_enabled ? '更换 TOTP 密钥' : '启用 TOTP' }}
              </button>
              <button v-if="meta.totp_enabled" type="button" class="btn" @click="disableDrawerOpen = true">
                关闭 TOTP
              </button>
              <button type="button" class="btn btn-danger" @click="revokeSessions">注销全部会话</button>
            </div>
          </div>
        </div>
      </section>
    </div>

    <!-- L3 Side Drawer: Enable / Re-bind TOTP -->
    <SideDrawer :open="totpDrawerOpen" :title="meta.totp_enabled ? '更换 TOTP 密钥' : '启用 TOTP'" @close="totpDrawerOpen = false">
      <div v-if="pendingTotp">
        <div class="qr-box">
          <div class="qr-svg" v-html="pendingTotp.qr_svg" />
        </div>
        <div class="form-group">
          <label class="form-label">Base32 密钥</label>
          <FingerprintField :value="pendingTotp.secret_base32" />
        </div>
        <div class="form-group">
          <label class="form-label" for="rebind-pw">当前密码</label>
          <input id="rebind-pw" v-model="rebindPassword" type="password" class="input" required />
        </div>
        <div class="form-group">
          <label class="form-label" for="rebind-otp">验证 6 位 OTP</label>
          <input id="rebind-otp" v-model.trim="rebindOtp" type="text" maxlength="6" class="input mono" required />
        </div>
      </div>
      <template #footer>
        <button type="button" class="btn" @click="totpDrawerOpen = false">取消</button>
        <button type="button" class="btn btn-primary" @click="confirmTotpRebind">确认启用</button>
      </template>
    </SideDrawer>

    <!-- L3 Side Drawer: Disable TOTP -->
    <SideDrawer :open="disableDrawerOpen" title="关闭 TOTP" @close="disableDrawerOpen = false">
      <div class="form-group">
        <label class="form-label" for="disable-pw">输入当前密码确认关闭</label>
        <input id="disable-pw" v-model="disablePassword" type="password" class="input" required />
      </div>
      <template #footer>
        <button type="button" class="btn" @click="disableDrawerOpen = false">取消</button>
        <button type="button" class="btn btn-danger" @click="confirmDisableTotp">确认关闭</button>
      </template>
    </SideDrawer>
  </AppShell>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { HardDrive, KeyRound, Network, Server } from 'lucide-vue-next'
import { api, type PendingTotpSetup } from '../api'
import { refreshAuthStatus } from '../router'
import AppShell from '../components/AppShell.vue'
import FingerprintField from '../components/FingerprintField.vue'
import SideDrawer from '../components/SideDrawer.vue'
import StatusDot from '../components/StatusDot.vue'

const router = useRouter()
const section = ref<'node' | 'adapter' | 'network' | 'security'>('node')

const categories = [
  { id: 'node' as const, label: '节点与角色', icon: Server },
  { id: 'adapter' as const, label: '证书源适配器', icon: HardDrive },
  { id: 'network' as const, label: '网络与同步', icon: Network },
  { id: 'security' as const, label: '安全与 OTP', icon: KeyRound },
]

const config = ref<any>(null)
const health = ref<any>(null)
const meta = ref<any>({})
const saving = ref(false)
const notice = ref<{ ok: boolean; text: string } | null>(null)

const pwCurrent = ref('')
const pwNew = ref('')
const pwOtp = ref('')

const totpDrawerOpen = ref(false)
const pendingTotp = ref<PendingTotpSetup | null>(null)
const rebindPassword = ref('')
const rebindOtp = ref('')
const disableDrawerOpen = ref(false)
const disablePassword = ref('')

async function load() {
  const res = await api.getSettings()
  config.value = res.config
  health.value = res.adapter_health
  meta.value = res
}

async function saveConfig() {
  saving.value = true
  notice.value = null
  try {
    const res = await api.saveSettings(config.value)
    health.value = res.adapter_health
    await refreshAuthStatus()
    notice.value = { ok: true, text: '配置已写入 config.toml' }
  } catch (e: any) {
    notice.value = { ok: false, text: e.message }
  } finally {
    saving.value = false
  }
}

async function changePassword() {
  notice.value = null
  try {
    await api.changePassword(pwCurrent.value, pwNew.value, pwOtp.value)
    pwCurrent.value = ''
    pwNew.value = ''
    pwOtp.value = ''
    notice.value = { ok: true, text: '密码已更新' }
  } catch (e: any) {
    notice.value = { ok: false, text: e.message }
  }
}

async function startTotpRebind() {
  pendingTotp.value = await api.initTotpRebind()
  rebindPassword.value = ''
  rebindOtp.value = ''
  totpDrawerOpen.value = true
}

async function confirmTotpRebind() {
  try {
    await api.confirmTotpRebind(rebindPassword.value, rebindOtp.value)
    totpDrawerOpen.value = false
    await load()
    await refreshAuthStatus()
    notice.value = { ok: true, text: 'TOTP 已启用' }
  } catch (e: any) {
    notice.value = { ok: false, text: e.message }
  }
}

async function confirmDisableTotp() {
  try {
    await api.disableTotp(disablePassword.value)
    disableDrawerOpen.value = false
    disablePassword.value = ''
    await load()
    await refreshAuthStatus()
    notice.value = { ok: true, text: 'TOTP 已关闭' }
  } catch (e: any) {
    notice.value = { ok: false, text: e.message }
  }
}

async function revokeSessions() {
  await api.revokeSessions()
  await refreshAuthStatus()
  router.replace('/login')
}

onMounted(load)
</script>

<style scoped>
.settings-layout {
  display: grid;
  grid-template-columns: 188px minmax(0, 1fr);
  min-height: calc(100vh - var(--topbar-height));
  background: var(--bg-surface);
}

.settings-nav {
  border-right: 1px solid var(--border-hairline);
  background: var(--bg-subtle);
  padding: 12px 8px;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.settings-nav-item {
  display: flex;
  align-items: center;
  gap: 8px;
  height: 34px;
  padding: 0 10px;
  border: 1px solid transparent;
  border-radius: var(--radius-sm);
  background: transparent;
  color: var(--text-secondary);
  font-weight: 500;
  cursor: pointer;
  text-align: left;
  transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
}

.settings-nav-item:hover {
  background: var(--bg-hover);
  color: var(--text-primary);
}

.settings-nav-item.active {
  background: var(--accent-subtle);
  border-color: var(--border-selected);
  color: var(--accent-text);
  font-weight: 600;
}

.settings-content {
  padding: 24px 32px;
  background: var(--bg-surface);
}

.settings-pane {
  max-width: 600px;
}

.pane-heading {
  margin: 0 0 18px;
  font-size: 15px;
  font-weight: 600;
  padding-bottom: 12px;
  border-bottom: 1px solid var(--border-hairline);
}

.sub-section-title {
  margin: 22px 0 12px;
  font-size: 12px;
  font-weight: 600;
  color: var(--text-tertiary);
  text-transform: uppercase;
  letter-spacing: 0.03em;
}

.inline-kv {
  margin-top: 16px;
  border: 1px solid var(--border-hairline);
}

.status-strip {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 10px 12px;
  margin-bottom: 16px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-hairline);
}

.check-row {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  cursor: pointer;
}

.action-row {
  display: flex;
  gap: 8px;
}

.qr-box {
  width: 192px;
  height: 192px;
  margin-bottom: 14px;
  border: 1px solid var(--border-hairline);
  display: flex;
  align-items: center;
  justify-content: center;
}

.qr-svg :deep(svg) {
  display: block;
  width: 184px;
  height: 184px;
}

@media (max-width: 767px) {
  .settings-layout {
    grid-template-columns: 1fr;
    grid-template-rows: auto 1fr;
  }
  .settings-nav {
    border-right: none;
    border-bottom: 1px solid var(--border-hairline);
    flex-direction: row;
    overflow-x: auto;
  }
  .settings-content {
    padding: 20px 16px;
  }
}
</style>
