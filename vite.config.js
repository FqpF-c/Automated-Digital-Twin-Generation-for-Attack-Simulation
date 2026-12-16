import { defineConfig } from 'vite';

export default defineConfig({
  // relative asset paths so the production build also works from any folder or static host
  base: './',
  server: { port: 5173, open: true },
  build: { chunkSizeWarningLimit: 1200 },
});
