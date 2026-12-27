import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const services = ["auth", "ingestion", "inventaire", "scoring", "priorisation", "ia"];

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: { alias: { "@": path.resolve(import.meta.dirname, "src") } },
  // En développement, les appels partent vers Traefik. La barre finale évite de capter /ia-modele.
  server: { proxy: Object.fromEntries(services.map((s) => [`/${s}/`, "http://localhost"])) },
  build: {
    rollupOptions: {
      output: { manualChunks: { graphiques: ["recharts"], react: ["react", "react-dom", "react-router"] } },
    },
  },
});
