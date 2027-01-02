import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { defineConfig, loadEnv } from 'vite'
import { fileURLToPath } from 'node:url'

export default defineConfig(({ mode }) => {
  const env = { ...process.env, ...loadEnv(mode, process.cwd(), 'VITE_') }
  const mock = env.VITE_BACKEND === 'mock'
  return {
    plugins: [react(), tailwindcss()],
    base: './',
    resolve: {
      alias: {
        '@backend': fileURLToPath(new URL(mock ? './src/backend/mock.ts' : './src/backend/tauri.ts', import.meta.url)),
      },
    },
    define: { 'import.meta.env.VITE_BACKEND': JSON.stringify(mock ? 'mock' : 'tauri') },
    // 禁用资产内联为 data: URI，确保所有 .woff2 字体子集作为同源静态文件输出，严格遵守 CSP `font-src 'self'`。
    build: {
      outDir: mock ? 'dist-mock' : 'dist',
      sourcemap: false,
      assetsInlineLimit: 0,
      // 字典和第三方库按内容独立缓存，页面仍通过各自的动态入口加载。
      rolldownOptions: {
        output: {
          codeSplitting: {
            groups: [
              { name: 'vendor', test: /[\\/]node_modules[\\/]/ },
              { name: 'locales', test: /[\\/]src[\\/]i18n[\\/](?:en|zh-CN)\.ts$/ },
            ],
          },
        },
      },
    },
  }
})
