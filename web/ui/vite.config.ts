/// <reference types="vitest/config" />
import path from 'node:path'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  // Build straight into the Python package so the wheel ships the frontend
  // and `hellhound run` serves it via app.py's SPA fallback. Keep this in
  // sync with _packaged_ui_dist() in src/hellhound/web/api/app.py.
  build: {
    outDir: path.resolve(__dirname, '../../src/hellhound/web/static'),
    emptyOutDir: true,
  },
  test: {
    environment: 'jsdom',
    include: ['src/**/*.test.{ts,tsx}'],
    setupFiles: ['./src/test/setup.ts'],
  },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://localhost:7331',
      '/health': 'http://localhost:7331',
      '/ws': { target: 'ws://localhost:7331', ws: true },
    },
  },
})
