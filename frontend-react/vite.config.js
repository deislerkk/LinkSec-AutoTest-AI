import {defineConfig} from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import {viteSingleFile} from "vite-plugin-singlefile";

// base './'：构建产物支持任意子路径托管
// LINKSEC_SINGLEFILE=1 时输出单文件离线 demo（dist-demo/index.html，双击可开）
const single = process.env.LINKSEC_SINGLEFILE === "1";

export default defineConfig({
  base: "./",
  plugins: [react(), tailwindcss(), ...(single ? [viteSingleFile()] : [])],
  server: {
    port: 5180,
    proxy: {
      "/api": {
        target: process.env.LINKSEC_DEV_API || "http://127.0.0.1:15001",
        changeOrigin: true,
      },
    },
  },
  preview: {
    port: 4173,
    proxy: {
      "/api": {
        target: process.env.LINKSEC_DEV_API || "http://127.0.0.1:15001",
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: single ? "dist-demo" : "dist",
    chunkSizeWarningLimit: 1200,
    ...(single
      ? {
          cssCodeSplit: false,
          inlineDynamicImports: true,
          assetsInlineLimit: 100000000,
        }
      : {}),
  },
});
