import { defineStore } from 'pinia'
import { api } from '../api/client'

export interface UserInfo {
  id: number
  username: string
  display_name: string
  role: 'employee' | 'admin' | 'auditor'
}

export const ROLE_LABELS: Record<string, string> = {
  employee: '员工',
  admin: '安全管理员',
  auditor: '审计员',
}

function readUser(): UserInfo | null {
  try {
    const raw = localStorage.getItem('pg_user')
    return raw ? (JSON.parse(raw) as UserInfo) : null
  } catch {
    return null
  }
}

export const useAuthStore = defineStore('auth', {
  state: () => ({
    token: localStorage.getItem('pg_token') || '',
    user: readUser() as UserInfo | null,
  }),
  getters: {
    isAuthenticated: (s) => !!s.token && !!s.user,
    role: (s) => s.user?.role || '',
    roleLabel: (s) => ROLE_LABELS[s.user?.role || ''] || '',
  },
  actions: {
    async login(username: string, password: string) {
      const data = await api<{ access_token: string; user: UserInfo }>('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      })
      this.token = data.access_token
      this.user = data.user
      localStorage.setItem('pg_token', this.token)
      localStorage.setItem('pg_user', JSON.stringify(this.user))
    },
    logout() {
      this.token = ''
      this.user = null
      localStorage.removeItem('pg_token')
      localStorage.removeItem('pg_user')
    },
  },
})
