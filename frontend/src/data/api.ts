import { useCall } from 'frappe-ui'

const base = '/api/v2/method/frappe_defender'

export function useDashboard() {
  return useCall<any>({ url: `${base}.api.dashboard.get_dashboard`, method: 'GET', cacheKey: 'sg-dashboard' })
}

export function useAccess() {
  return useCall<any>({ url: `${base}.api.incident.get_access`, method: 'GET', cacheKey: 'wt-access' })
}

export function useCode() {
  return useCall<any>({ url: `${base}.code_scan.get_findings`, method: 'GET', cacheKey: 'wt-code' })
}

export function useFinding(name: () => string) {
  return useCall<any>({ url: `${base}.code_scan.get_finding`, method: 'GET', params: () => ({ name: name() }) })
}

export function useIncident(name: () => string) {
  return useCall<any>({ url: `${base}.api.incident.get_incident`, method: 'GET', params: () => ({ name: name() }) })
}

export function useAction<T = any>(path: string) {
  return useCall<T, any>({ url: `${base}.${path}`, method: 'POST', immediate: false })
}

export const boot = {
  site: (window as any).site_name || window.location.hostname,
  user: (window as any).frappe_defender_user?.full_name || '',
  email: (window as any).frappe_defender_user?.name || '',
  image: (window as any).frappe_defender_user?.user_image || '',
}
