<template>
  <div class="workbench">
    <!-- L1 Fixed Desktop Navigation Rail (Xilaili Workbench Light Rail) -->
    <aside class="sidebar" :class="{ open: mobileNavOpen }">
      <div class="brand-bar">
        <img src="/logo.png" alt="3PonSSLSync" class="brand-logo" />
        <div class="brand-meta">
          <div class="brand-name">3PonSSLSync</div>
          <div class="brand-sub">
            <span class="tag" :class="role === 'master' ? 'tag-accent' : ''">
              {{ role === 'master' ? '母机' : '子机' }}
            </span>
            <span class="node-label">{{ nodeName }}</span>
          </div>
        </div>
      </div>

      <nav class="nav-list" aria-label="主导航">
        <router-link
          v-for="item in navItems"
          :key="item.to"
          :to="item.to"
          class="nav-item"
          :class="{ active: isNavActive(item.to) }"
          @click="mobileNavOpen = false"
        >
          <component :is="item.icon" :size="16" :stroke-width="1.75" />
          <span>{{ item.label }}</span>
        </router-link>
      </nav>

      <div class="sidebar-footer">
        <div class="footer-meta">
          <span class="user-name">{{ username }}</span>
          <span class="mono version-tag">v{{ version }}</span>
        </div>
        <button type="button" class="logout-action" @click="onLogout">
          <LogOut :size="14" :stroke-width="1.8" />
          <span>退出登录</span>
        </button>
      </div>
    </aside>

    <div v-if="mobileNavOpen" class="mobile-mask" @click="mobileNavOpen = false" />

    <!-- Desktop Fluid Main Workspace -->
    <div class="workspace-col">
      <header class="topbar">
        <div class="topbar-left">
          <button
            type="button"
            class="btn btn-ghost btn-sm mobile-menu-btn"
            aria-label="导航菜单"
            @click="mobileNavOpen = !mobileNavOpen"
          >
            <Menu :size="16" />
          </button>
          <div class="header-titles">
            <div class="eyebrow">{{ eyebrowLabel }}</div>
            <div class="breadcrumb">
              <slot name="breadcrumb">
                <span class="page-heading">{{ title }}</span>
              </slot>
            </div>
          </div>
        </div>
        <div class="topbar-actions">
          <slot name="actions" />
        </div>
      </header>

      <main class="main-scroll">
        <slot />
      </main>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { Activity, LogOut, Menu, Network, Settings, ShieldCheck } from 'lucide-vue-next'
import { api } from '../api'
import { refreshAuthStatus, sessionState } from '../router'

const props = defineProps<{
  title?: string
  eyebrow?: string
}>()

const route = useRoute()
const router = useRouter()
const mobileNavOpen = ref(false)

const role = computed(() => sessionState.status?.role || 'client')
const nodeName = computed(() => sessionState.status?.node_name || '-')
const username = computed(() => sessionState.status?.username || 'admin')
const version = computed(() => sessionState.status?.version || '0.1.0')

const eyebrowLabel = computed(() => {
  if (props.eyebrow) return props.eyebrow
  if (route.path.startsWith('/certificates')) return '证书管理'
  if (route.path.startsWith('/groups')) return 'Mesh 网络'
  if (route.path.startsWith('/settings')) return '系统配置'
  return '工作台'
})

const navItems = [
  { to: '/overview', label: '概览', icon: Activity },
  { to: '/certificates', label: '证书', icon: ShieldCheck },
  { to: '/groups', label: '共享组', icon: Network },
  { to: '/settings', label: '设置', icon: Settings },
]

function isNavActive(prefix: string): boolean {
  return route.path === prefix || route.path.startsWith(`${prefix}/`)
}

async function onLogout() {
  await api.logout()
  await refreshAuthStatus()
  router.replace('/login')
}
</script>

<style scoped>
.workbench {
  display: flex;
  width: 100vw;
  height: 100vh;
  overflow: hidden;
  background: var(--bg-canvas);
}

.sidebar {
  width: var(--sidebar-width);
  flex-shrink: 0;
  background: var(--bg-subtle);
  border-right: 1px solid var(--border-hairline);
  display: flex;
  flex-direction: column;
}

.brand-bar {
  height: 62px;
  padding: 0 14px;
  border-bottom: 1px solid var(--border-hairline);
  display: flex;
  align-items: center;
  gap: 10px;
}

.brand-logo {
  width: 30px;
  height: 30px;
  border-radius: 6px;
  object-fit: cover;
  flex-shrink: 0;
  border: 1px solid var(--border-hairline);
}

.brand-meta {
  min-width: 0;
  flex: 1;
}

.brand-name {
  font-size: 13px;
  font-weight: 700;
  color: var(--text-primary);
  line-height: 1.25;
}

.brand-sub {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-top: 2px;
}

.node-label {
  font-size: 11px;
  color: var(--text-tertiary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.nav-list {
  flex: 1;
  padding: 12px 10px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.nav-item {
  display: flex;
  align-items: center;
  gap: 9px;
  height: 36px;
  padding: 0 11px;
  border-radius: var(--radius-md);
  border: 1px solid transparent;
  color: var(--text-secondary);
  font-weight: 500;
  transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
}

.nav-item:hover {
  background: var(--bg-hover);
  color: var(--text-primary);
}

/* Xilaili Workbench active nav item: soft Finnish Green fill + 1px fine border, zero left thick bar */
.nav-item.active {
  background: var(--accent-subtle);
  border-color: var(--border-selected);
  color: var(--accent-text);
  font-weight: 600;
}

.sidebar-footer {
  padding: 10px 12px 12px;
  border-top: 1px solid var(--border-hairline);
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.footer-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 6px;
}

.user-name {
  font-size: 12px;
  font-weight: 500;
  color: var(--text-secondary);
  overflow: hidden;
  text-overflow: ellipsis;
}

.version-tag {
  font-size: 11px;
  color: var(--text-tertiary);
}

.logout-action {
  display: flex;
  align-items: center;
  gap: 8px;
  height: 32px;
  padding: 0 8px;
  border: none;
  border-radius: var(--radius-sm);
  background: transparent;
  color: var(--status-err);
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  transition: background var(--transition-fast);
}

.logout-action:hover {
  background: var(--status-err-bg);
}

.workspace-col {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  height: 100vh;
}

.topbar {
  height: var(--topbar-height);
  flex-shrink: 0;
  padding: 0 24px;
  background: var(--bg-surface);
  border-bottom: 1px solid var(--border-hairline);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}

.topbar-left {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.header-titles {
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.eyebrow {
  font-size: 11px;
  font-weight: 600;
  color: var(--accent-hover);
  line-height: 1.2;
}

.breadcrumb {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 17px;
  font-weight: 700;
  color: var(--text-primary);
  line-height: 1.25;
}

.page-heading {
  font-size: 17px;
  font-weight: 700;
}

.topbar-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.main-scroll {
  flex: 1;
  overflow-y: auto;
  overflow-x: hidden;
}

.mobile-menu-btn {
  display: none;
}

.mobile-mask {
  display: none;
}

@media (max-width: 767px) {
  .sidebar {
    position: fixed;
    left: 0;
    top: 0;
    bottom: 0;
    z-index: 50;
    transform: translateX(-100%);
    transition: transform var(--transition-fast);
  }
  .sidebar.open {
    transform: translateX(0);
  }
  .mobile-menu-btn {
    display: inline-flex;
  }
  .mobile-mask {
    display: block;
    position: fixed;
    inset: 0;
    background: rgba(16, 32, 29, 0.35);
    z-index: 40;
  }
  .topbar {
    padding: 0 14px;
  }
}
</style>
