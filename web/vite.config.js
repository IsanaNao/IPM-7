import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Im Entwicklungsmodus (npm run dev) gehen /api-Aufrufe direkt an M4 (docker compose: 127.0.0.1:8004).
// Im Container liefert nginx den Build aus und reicht /api/ an M4 weiter (nginx.conf).
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: { '/api': process.env.M4_URL || 'http://localhost:8004' },
  },
})
