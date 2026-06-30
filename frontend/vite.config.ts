import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
  },
  build: {
    chunkSizeWarningLimit: 600,
    rollupOptions: {
      output: {
        manualChunks: {
          // React core
          "vendor-react": ["react", "react-dom"],
          // Charts
          "vendor-charts": ["recharts"],
          // Icons (large library)
          "vendor-icons": ["lucide-react"],
        },
      },
    },
  },
});
