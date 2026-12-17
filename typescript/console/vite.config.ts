/// <reference types="vitest/config" />
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';
import { SECURITY_HEADERS } from './security-headers.ts';

// The console is served same-origin with its backends: /console/v1 is the control service's
// session gateway, /v1/admin the supervisor's independent admin route. In development and preview
// these are proxied to local services when their URLs are given; the console never talks to any
// other origin. Proxy targets come from the environment of the machine running the console, never
// from the browser.
const control = process.env['FUZEGATE_CONTROL_URL'];
const supervisor = process.env['FUZEGATE_SUPERVISOR_URL'];
const proxy = {
  ...(control ? { '/console/v1': { target: control, changeOrigin: false } } : {}),
  ...(supervisor ? { '/v1/admin': { target: supervisor, changeOrigin: false } } : {}),
};

// `--mode pages` builds the public, synthetic-data preview (relative base, its own output folder).
export default defineConfig(({ mode }) => ({
  plugins: [react()],
  base: mode === 'pages' ? './' : '/',
  server: { host: '127.0.0.1', port: 5173, strictPort: true, proxy },
  preview: { host: '127.0.0.1', port: 4173, strictPort: true, headers: SECURITY_HEADERS, proxy },
  build: {
    outDir: mode === 'pages' ? 'dist-pages' : 'dist',
    target: 'es2023',
    sourcemap: false,
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
    restoreMocks: true,
  },
}));
