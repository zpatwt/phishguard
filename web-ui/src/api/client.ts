export interface ApiError extends Error {
  status?: number
}

const API_BASE = (import.meta.env.VITE_API_BASE as string | undefined) || ''

let unauthorizedHandler: (() => void) | null = null

export function setUnauthorizedHandler(fn: () => void) {
  unauthorizedHandler = fn
}

export async function api<T = any>(path: string, options: RequestInit = {}): Promise<T> {
  const token = localStorage.getItem('pg_token')
  const headers: Record<string, string> = { ...((options.headers as Record<string, string>) || {}) }
  if (options.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json'
  }
  if (token) {
    headers['Authorization'] = `Bearer ${token}`
  }
  const res = await fetch(`${API_BASE}${path}`, { ...options, headers })
  if (res.status === 401) {
    localStorage.removeItem('pg_token')
    localStorage.removeItem('pg_user')
    if (unauthorizedHandler) unauthorizedHandler()
  }
  const ct = res.headers.get('Content-Type') || ''
  const data = ct.includes('application/json') ? await res.json() : await res.text()
  if (!res.ok) {
    let detail = `HTTP ${res.status}`
    if (data && typeof data === 'object' && 'detail' in data) {
      const d = (data as any).detail
      detail = typeof d === 'string' ? d : JSON.stringify(d)
    }
    const err: ApiError = new Error(detail)
    err.status = res.status
    throw err
  }
  return data as T
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    const el = document.createElement('textarea')
    el.value = text
    document.body.appendChild(el)
    el.select()
    const ok = document.execCommand('copy')
    document.body.removeChild(el)
    return ok
  }
}
