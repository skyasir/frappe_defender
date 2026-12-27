import vue from '@vitejs/plugin-vue'
import frappeui from 'frappe-ui/vite'
import path from 'path'
import { defineConfig } from 'vite'

// frontend/ sits in the app repo root, next to the watchtower/ Python package.
const pkg = path.resolve(__dirname, '../watchtower')

export default defineConfig({
  plugins: [
    frappeui({
      frontendRoute: '/watchtower',
      buildConfig: {
        outDir: path.join(pkg, 'public/frontend'),
        indexHtmlPath: path.join(pkg, 'www/watchtower.html'),
        baseUrl: '/assets/watchtower/frontend/',
      },
    }),
    vue(),
  ],
  server: { allowedHosts: true },
  resolve: {
    alias: { '@': path.resolve(__dirname, 'src') },
  },
})
