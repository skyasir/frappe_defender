import vue from '@vitejs/plugin-vue'
import frappeui from 'frappe-ui/vite'
import path from 'path'
import { defineConfig } from 'vite'

// frontend/ sits in the app repo root, next to the frappe_defender/ Python package.
const pkg = path.resolve(__dirname, '../frappe_defender')

export default defineConfig({
  plugins: [
    frappeui({
      frontendRoute: '/defender',
      buildConfig: {
        outDir: path.join(pkg, 'public/frontend'),
        indexHtmlPath: path.join(pkg, 'www/defender.html'),
        baseUrl: '/assets/frappe_defender/frontend/',
      },
    }),
    vue(),
  ],
  server: { allowedHosts: true },
  resolve: {
    alias: { '@': path.resolve(__dirname, 'src') },
  },
})
