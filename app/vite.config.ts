import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// Tauri 的 devUrl 指向这里的固定端口，所以端口被占用时直接报错而不是换一个。
export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
  },
  build: {
    // 只在 WebView2（Chromium）和现代浏览器里运行。
    target: 'es2022',
    outDir: 'dist',
    emptyOutDir: true,
  },
});
