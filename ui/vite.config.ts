import react from '@vitejs/plugin-react'
import { execSync } from 'node:child_process'
import { defineConfig } from 'vite'

const host = process.env.TAURI_DEV_HOST

// The commit the interface is built from, shown after the version in
// "À propos": `FORENSICS_COMMIT` when the build has no repository at hand
// (the Windows build copies the sources without `.git`), else git's own.
function buildCommit(): string {
  if (process.env.FORENSICS_COMMIT) return process.env.FORENSICS_COMMIT
  try {
    return execSync('git rev-parse --short HEAD', { stdio: ['ignore', 'pipe', 'ignore'] })
      .toString()
      .trim()
  } catch {
    return ''
  }
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  define: {
    __BUILD_COMMIT__: JSON.stringify(buildCommit()),
  },

  // Tauri expects a fixed dev server port matching `devUrl` in
  // tauri.conf.json, and needs to know about its own source changes without
  // Vite's watcher tripping over the Rust build output.
  clearScreen: false,
  server: {
    host: host || false,
    port: 5173,
    strictPort: true,
    watch: {
      ignored: ['**/src-tauri/**'],
    },
  },
})
