import { reactive } from 'vue'
import { createRouter, createWebHistory } from 'vue-router'
import { api, type AuthStatus } from './api'

export const sessionState = reactive<{
  loaded: boolean
  status: AuthStatus | null
}>({
  loaded: false,
  status: null,
})

export async function refreshAuthStatus(): Promise<AuthStatus> {
  const status = await api.authStatus()
  sessionState.status = status
  sessionState.loaded = true
  return status
}

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', redirect: '/overview' },
    {
      path: '/setup',
      name: 'setup',
      component: () => import('./views/SetupView.vue'),
      meta: { public: true },
    },
    {
      path: '/login',
      name: 'login',
      component: () => import('./views/LoginView.vue'),
      meta: { public: true },
    },
    {
      path: '/overview',
      name: 'overview',
      component: () => import('./views/OverviewView.vue'),
    },
    {
      path: '/certificates',
      name: 'certificates',
      component: () => import('./views/CertificatesView.vue'),
    },
    {
      path: '/certificates/:id',
      name: 'certificate-detail',
      component: () => import('./views/CertificateDetailView.vue'),
    },
    {
      path: '/groups',
      name: 'groups',
      component: () => import('./views/GroupsView.vue'),
    },
    {
      path: '/settings',
      name: 'settings',
      component: () => import('./views/SettingsView.vue'),
    },
  ],
})

router.beforeEach(async (to) => {
  try {
    const status = sessionState.loaded && sessionState.status
      ? sessionState.status
      : await refreshAuthStatus()

    if (!status.initialized) {
      if (to.path !== '/setup') return '/setup'
      return true
    }

    if (to.path === '/setup') {
      return status.authenticated ? '/overview' : '/login'
    }

    if (!status.authenticated && to.path !== '/login') {
      return '/login'
    }

    if (status.authenticated && to.path === '/login') {
      return '/overview'
    }
  } catch {
    // Allow navigation fallback if backend temporarily unreachable
  }
  return true
})

export default router
