import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The RP server hosts the build under /app and whitelists only that prefix
// (its auth middleware matches public paths by prefix, so "/" must not be used).
export default defineConfig({
  plugins: [react()],
  base: '/app/',
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
  },
});
