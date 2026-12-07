import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// https://vitejs.dev/config/
export default defineConfig({
  resolve: {
    tsconfigPaths: true,
  },
  plugins: [react(), tailwindcss()],
  server: {
    host: "0.0.0.0",
    port: 7000,
    strictPort: true,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:15001",
        changeOrigin: true,
      },
    },
  },
  preview: {
    host: "0.0.0.0",
    port: 7000,
    strictPort: true,
  },
});
