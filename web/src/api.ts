export interface AuthStatus {
  initialized: boolean
  authenticated: boolean
  totp_enabled: boolean
  username: string | null
  node_name: string
  node_id: string
  role: 'master' | 'client'
  version: string
}

export interface PendingTotpSetup {
  secret_base32: string
  otpauth_uri: string
  qr_svg: string
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((options.headers as Record<string, string>) || {}),
  }
  const resp = await fetch(path, {
    credentials: 'same-origin',
    ...options,
    headers,
  })
  const text = await resp.text()
  const data = text ? JSON.parse(text) : {}
  if (!resp.ok) {
    throw new ApiError(resp.status, data.error || `HTTP ${resp.status}`)
  }
  return data as T
}

export const api = {
  // Auth
  authStatus: () => request<AuthStatus>('/api/v1/auth/status'),
  setupInit: (username: string) =>
    request<PendingTotpSetup>('/api/v1/auth/setup/init', {
      method: 'POST',
      body: JSON.stringify({ username }),
    }),
  setupComplete: (body: {
    username: string
    password: string
    enable_totp: boolean
    otp_code?: string
    role: string
    node_name: string
  }) =>
    request<{ ok: boolean; username: string }>('/api/v1/auth/setup/complete', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  login: (body: { username: string; password: string; otp_code?: string }) =>
    request<{ ok: boolean; username: string }>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  logout: () => request<{ ok: boolean }>('/api/v1/auth/logout', { method: 'POST' }),

  // Overview
  overview: () => request<any>('/api/v1/overview'),

  // Certificates
  certs: () => request<any>('/api/v1/certs'),
  certDetail: (id: string) => request<any>(`/api/v1/certs/${encodeURIComponent(id)}`),
  publishCert: (group_id: string, local_cert_id: string) =>
    request<any>('/api/v1/certs/publish', {
      method: 'POST',
      body: JSON.stringify({ group_id, local_cert_id }),
    }),
  unpublishCert: (group_id: string, local_cert_id: string) =>
    request<any>('/api/v1/certs/unpublish', {
      method: 'POST',
      body: JSON.stringify({ group_id, local_cert_id }),
    }),
  pushCert: (group_id: string, local_cert_id: string) =>
    request<any>('/api/v1/certs/push', {
      method: 'POST',
      body: JSON.stringify({ group_id, local_cert_id }),
    }),
  bindCert: (group_id: string, cert_key: string, local_cert_id: string) =>
    request<any>('/api/v1/certs/bind', {
      method: 'POST',
      body: JSON.stringify({ group_id, cert_key, local_cert_id, auto_sync: true }),
    }),
  syncCert: (group_id: string, cert_key: string) =>
    request<any>('/api/v1/certs/sync', {
      method: 'POST',
      body: JSON.stringify({ group_id, cert_key }),
    }),
  syncAllCerts: () => request<any>('/api/v1/certs/sync-all', { method: 'POST' }),

  // Groups & Mesh
  groups: () => request<{ groups: any[] }>('/api/v1/groups'),
  createGroup: (name: string) =>
    request<any>('/api/v1/groups', {
      method: 'POST',
      body: JSON.stringify({ name }),
    }),
  joinGroup: (token: string, endpoint_override?: string) =>
    request<any>('/api/v1/groups/join', {
      method: 'POST',
      body: JSON.stringify({
        token,
        endpoint_override: endpoint_override || undefined,
      }),
    }),
  deleteGroup: (group_id: string) =>
    request<any>(`/api/v1/groups/${encodeURIComponent(group_id)}`, { method: 'DELETE' }),
  createInvite: (group_id: string, rotate = false) =>
    request<any>(`/api/v1/groups/${encodeURIComponent(group_id)}/invite`, {
      method: 'POST',
      body: JSON.stringify({ rotate }),
    }),
  removePeer: (group_id: string, node_id: string) =>
    request<any>(
      `/api/v1/groups/${encodeURIComponent(group_id)}/peers/${encodeURIComponent(node_id)}`,
      { method: 'DELETE' }
    ),
  gossipNow: () => request<any>('/api/v1/mesh/gossip', { method: 'POST' }),

  // Logs & Settings & Security
  logs: (limit = 100) => request<{ logs: any[] }>(`/api/v1/logs?limit=${limit}`),
  getSettings: () => request<any>('/api/v1/settings'),
  saveSettings: (config: any) =>
    request<any>('/api/v1/settings', {
      method: 'PUT',
      body: JSON.stringify(config),
    }),
  changePassword: (current_password: string, new_password: string, otp_code?: string) =>
    request<any>('/api/v1/security/password', {
      method: 'POST',
      body: JSON.stringify({ current_password, new_password, otp_code: otp_code || '' }),
    }),
  initTotpRebind: () =>
    request<PendingTotpSetup>('/api/v1/security/totp/init', { method: 'POST' }),
  confirmTotpRebind: (current_password: string, new_otp_code: string) =>
    request<any>('/api/v1/security/totp/confirm', {
      method: 'POST',
      body: JSON.stringify({ current_password, new_otp_code }),
    }),
  disableTotp: (current_password: string) =>
    request<any>('/api/v1/security/totp/disable', {
      method: 'POST',
      body: JSON.stringify({ current_password }),
    }),
  revokeSessions: () =>
    request<any>('/api/v1/security/revoke-sessions', { method: 'POST' }),
}

export function daysRemaining(unixSec: number): number {
  return Math.floor((unixSec * 1000 - Date.now()) / 86400000)
}

export function formatDateTime(unixSecOrMs: number, isMs = false): string {
  if (!unixSecOrMs) return '-'
  const d = new Date(isMs ? unixSecOrMs : unixSecOrMs * 1000)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}

export function formatShortTime(ms: number): string {
  if (!ms) return '-'
  const d = new Date(ms)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

export function roleLabel(role: string): string {
  return role === 'master' ? '母机' : '子机'
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    return false
  }
}
