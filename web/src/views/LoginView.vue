<template>
  <div class="auth-stage">
    <div class="login-shell">
      <header class="login-header">
        <img src="/logo.png" alt="3PonSSLSync" class="login-logo" />
        <div class="login-brand">
          <div class="login-title">3PonSSLSync</div>
          <div class="login-node mono">{{ nodeName }}</div>
        </div>
      </header>

      <div v-if="errorMsg" class="notice-bar notice-err">{{ errorMsg }}</div>

      <form class="login-body" @submit.prevent="onLogin">
        <div class="form-group">
          <label class="form-label" for="login-user">用户名</label>
          <input
            id="login-user"
            v-model.trim="username"
            type="text"
            class="input"
            required
            autocomplete="username"
          />
        </div>

        <div class="form-group">
          <label class="form-label" for="login-pass">密码</label>
          <input
            id="login-pass"
            v-model="password"
            type="password"
            class="input"
            required
            autocomplete="current-password"
          />
        </div>

        <div v-if="totpRequired" class="form-group">
          <label class="form-label" for="login-otp">OTP 动态口令</label>
          <input
            id="login-otp"
            v-model.trim="otpCode"
            type="text"
            inputmode="numeric"
            maxlength="6"
            class="input mono"
            required
            autocomplete="one-time-code"
            placeholder="6 位数字"
          />
        </div>

        <div class="login-actions">
          <button type="submit" class="btn btn-primary" :disabled="loading">
            {{ loading ? '验证中...' : '登录' }}
          </button>
        </div>
      </form>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '../api'
import { refreshAuthStatus, sessionState } from '../router'

const router = useRouter()
const username = ref('')
const password = ref('')
const otpCode = ref('')
const loading = ref(false)
const errorMsg = ref('')

const nodeName = computed(() => sessionState.status?.node_name || '')
const totpRequired = computed(() => Boolean(sessionState.status?.totp_enabled))

async function onLogin() {
  loading.value = true
  errorMsg.value = ''
  try {
    await api.login({
      username: username.value,
      password: password.value,
      otp_code: totpRequired.value ? otpCode.value : '',
    })
    await refreshAuthStatus()
    router.replace('/overview')
  } catch (e: any) {
    errorMsg.value = e.message
  } finally {
    loading.value = false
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

.login-shell {
  width: 100%;
  max-width: 360px;
  background: var(--bg-surface);
  border: 1px solid var(--border-hairline);
  border-radius: var(--radius-md);
  overflow: hidden;
}

.login-header {
  padding: 16px 20px;
  border-bottom: 1px solid var(--border-hairline);
  display: flex;
  align-items: center;
  gap: 10px;
}

.login-logo {
  width: 28px;
  height: 28px;
  border-radius: 5px;
}

.login-title {
  font-size: 14px;
  font-weight: 600;
}

.login-node {
  font-size: 11px;
  color: var(--text-tertiary);
}

.login-body {
  padding: 20px;
}

.login-actions {
  margin-top: 16px;
  display: flex;
  justify-content: flex-end;
}

.login-actions .btn {
  min-width: 96px;
}
</style>
