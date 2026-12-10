<template>
  <div class="auth-stage">
    <div class="setup-shell" :class="{ wide: enableTotp }">
      <header class="setup-header">
        <div class="setup-brand">
          <img src="/logo.png" alt="3PonSSLSync" class="setup-logo" />
          <span class="setup-title">3PonSSLSync</span>
        </div>
        <span class="tag tag-accent">初始化节点</span>
      </header>

      <div v-if="errorMsg" class="notice-bar notice-err">{{ errorMsg }}</div>

      <form class="setup-grid" :class="{ 'two-col': enableTotp }" @submit.prevent="onComplete">
        <!-- Account & Role -->
        <section class="setup-col">
          <h2 class="section-label">管理员与节点</h2>

          <div class="form-group">
            <label class="form-label" for="setup-user">用户名</label>
            <input
              id="setup-user"
              v-model.trim="username"
              type="text"
              class="input"
              required
              minlength="3"
              autocomplete="username"
              placeholder="admin"
            />
          </div>

          <div class="form-group">
            <label class="form-label" for="setup-pass">密码（至少 8 位）</label>
            <input
              id="setup-pass"
              v-model="password"
              type="password"
              class="input"
              required
              minlength="8"
              autocomplete="new-password"
            />
          </div>

          <div class="form-group">
            <label class="form-label" for="setup-pass2">确认密码</label>
            <input
              id="setup-pass2"
              v-model="confirmPassword"
              type="password"
              class="input"
              required
              minlength="8"
              autocomplete="new-password"
            />
          </div>

          <div class="form-group">
            <label class="form-label" for="setup-node">节点名称</label>
            <input id="setup-node" v-model.trim="nodeName" type="text" class="input" required />
          </div>

          <div class="form-group">
            <label class="form-label">节点角色</label>
            <div class="segmented">
              <button type="button" :class="{ active: role === 'master' }" @click="role = 'master'">
                母机
              </button>
              <button type="button" :class="{ active: role === 'client' }" @click="role = 'client'">
                子机
              </button>
            </div>
          </div>

          <div class="form-group" style="margin-top: 16px">
            <label class="check-row">
              <input v-model="enableTotp" type="checkbox" @change="onToggleTotp" />
              <span>同时启用 TOTP 动态口令（可选）</span>
            </label>
          </div>

          <div v-if="!enableTotp" class="setup-submit">
            <button type="submit" class="btn btn-primary" :disabled="submitting">
              {{ submitting ? '初始化中...' : '完成初始化' }}
            </button>
          </div>
        </section>

        <!-- Optional Right Column: TOTP Binding -->
        <section v-if="enableTotp" class="setup-col setup-col-right">
          <div class="totp-head">
            <h2 class="section-label">TOTP 动态口令</h2>
            <button type="button" class="btn btn-sm" :disabled="loadingQr" @click="loadTotp">
              <RefreshCw :size="12" />
              <span>刷新密钥</span>
            </button>
          </div>

          <div class="qr-box">
            <div v-if="totp" class="qr-svg" v-html="totp.qr_svg" />
            <div v-else class="qr-placeholder">加载中...</div>
          </div>

          <div v-if="totp" class="form-group">
            <label class="form-label">Base32 密钥</label>
            <div class="secret-line">
              <FingerprintField :value="totp.secret_base32" />
            </div>
          </div>

          <div class="form-group">
            <label class="form-label" for="setup-otp">输入 6 位验证码确认绑定</label>
            <input
              id="setup-otp"
              v-model.trim="otpCode"
              type="text"
              inputmode="numeric"
              maxlength="6"
              class="input mono"
              :required="enableTotp"
              placeholder="000000"
            />
          </div>

          <div class="setup-submit">
            <button type="submit" class="btn btn-primary" :disabled="submitting || !totp">
              {{ submitting ? '初始化中...' : '完成初始化' }}
            </button>
          </div>
        </section>
      </form>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { RefreshCw } from 'lucide-vue-next'
import { api, type PendingTotpSetup } from '../api'
import { refreshAuthStatus, sessionState } from '../router'
import FingerprintField from '../components/FingerprintField.vue'

const router = useRouter()
const username = ref('admin')
const password = ref('')
const confirmPassword = ref('')
const nodeName = ref(sessionState.status?.node_name || '3pon-node')
const role = ref<'master' | 'client'>(sessionState.status?.role || 'master')
const enableTotp = ref(false)
const otpCode = ref('')
const totp = ref<PendingTotpSetup | null>(null)
const loadingQr = ref(false)
const submitting = ref(false)
const errorMsg = ref('')

async function loadTotp() {
  loadingQr.value = true
  errorMsg.value = ''
  try {
    totp.value = await api.setupInit(username.value || 'admin')
  } catch (e: any) {
    errorMsg.value = e.message
  } finally {
    loadingQr.value = false
  }
}

function onToggleTotp() {
  if (enableTotp.value && !totp.value) {
    loadTotp()
  }
}

async function onComplete() {
  errorMsg.value = ''
  if (password.value !== confirmPassword.value) {
    errorMsg.value = '两次输入的密码不一致'
    return
  }
  submitting.value = true
  try {
    await api.setupComplete({
      username: username.value,
      password: password.value,
      enable_totp: enableTotp.value,
      otp_code: enableTotp.value ? otpCode.value : '',
      role: role.value,
      node_name: nodeName.value,
    })
    await refreshAuthStatus()
    router.replace('/overview')
  } catch (e: any) {
    errorMsg.value = e.message
  } finally {
    submitting.value = false
  }
}
</script>

<style scoped>
.auth-stage {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
  background:
    linear-gradient(180deg, rgba(0, 152, 129, 0.08), transparent 46%),
    var(--bg-canvas);
}

.setup-shell {
  width: 100%;
  max-width: 440px;
  background: var(--bg-surface);
  border: 1px solid var(--border-hairline);
  border-radius: var(--radius-md);
  overflow: hidden;
}

.setup-shell.wide {
  max-width: 780px;
}

.setup-header {
  height: 52px;
  padding: 0 20px;
  border-bottom: 1px solid var(--border-hairline);
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.setup-brand {
  display: flex;
  align-items: center;
  gap: 10px;
}

.setup-logo {
  width: 24px;
  height: 24px;
  border-radius: 4px;
}

.setup-title {
  font-size: 14px;
  font-weight: 600;
}

.setup-grid {
  display: grid;
  grid-template-columns: 1fr;
}

.setup-grid.two-col {
  grid-template-columns: 1fr 1fr;
}

.setup-col {
  padding: 24px;
}

.setup-col-right {
  border-left: 1px solid var(--border-hairline);
  background: var(--bg-subtle);
}

.section-label {
  margin: 0 0 16px;
  font-size: 13px;
  font-weight: 600;
  color: var(--text-primary);
}

.check-row {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 12px;
  color: var(--text-secondary);
  cursor: pointer;
}

.totp-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 12px;
}

.totp-head .section-label {
  margin: 0;
}

.qr-box {
  width: 196px;
  height: 196px;
  margin-bottom: 14px;
  background: #ffffff;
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

.qr-placeholder {
  font-size: 12px;
  color: var(--text-tertiary);
}

.secret-line {
  padding: 6px 8px;
  background: var(--bg-surface);
  border: 1px solid var(--border-hairline);
  border-radius: var(--radius-sm);
}

.setup-submit {
  margin-top: 18px;
  display: flex;
  justify-content: flex-end;
}

@media (max-width: 720px) {
  .setup-grid.two-col {
    grid-template-columns: 1fr;
  }
  .setup-col-right {
    border-left: none;
    border-top: 1px solid var(--border-hairline);
  }
}
</style>
