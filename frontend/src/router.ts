import { createRouter, createWebHistory } from 'vue-router'

const routes = [
  { path: '/', name: 'Dashboard', component: () => import('@/pages/Dashboard.vue') },
  { path: '/alerts', name: 'Alerts', component: () => import('@/pages/Alerts.vue') },
  { path: '/alerts/:name', name: 'Alert', component: () => import('@/pages/AlertDetail.vue') },
  { path: '/checks', name: 'Checks', component: () => import('@/pages/Checks.vue') },
  { path: '/access', name: 'Access', component: () => import('@/pages/Access.vue') },
  { path: '/code', name: 'Code', component: () => import('@/pages/Code.vue') },
  { path: '/code/:name', name: 'CodeFinding', component: () => import('@/pages/CodeFinding.vue') },
  { path: '/secrets', name: 'Secrets', component: () => import('@/pages/Secrets.vue') },
  { path: '/settings', name: 'Settings', component: () => import('@/pages/Settings.vue') },
  { path: '/:pathMatch(.*)*', redirect: '/' },
]

export default createRouter({
  history: createWebHistory('/watchtower'),
  routes,
})
