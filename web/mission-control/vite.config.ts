import { fileURLToPath } from 'node:url'
import { existsSync } from 'node:fs'
import { defineConfig } from 'vite'

const hasCoreEntry = existsSync(new URL('./core.html', import.meta.url)) &&
  existsSync(new URL('./src/core.ts', import.meta.url))

export default defineConfig(({ mode }) => ({
  base: mode === 'bench' ? '/static/mission-bench/' : '/static/mission/',
  build: {
    outDir: fileURLToPath(new URL(mode === 'bench' ? '../static/mission-bench' : '../static/mission', import.meta.url)),
    emptyOutDir: true,
    target: 'es2022',
    chunkSizeWarningLimit: 600,
    rollupOptions: {
      input: (mode === 'bench' ? ['bench.html'] : hasCoreEntry ? ['index.html', 'core.html'] : ['index.html'])
        .map(entry => fileURLToPath(new URL(entry, import.meta.url)))
    }
  },
  server: {
    host: '127.0.0.1',
    proxy: { '/api': { target: 'http://127.0.0.1:7000', ws: true }, '/login': 'http://127.0.0.1:7000' }
  }
}))
