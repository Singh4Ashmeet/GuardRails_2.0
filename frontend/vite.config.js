import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const backendProxy = {
  "/api": "http://localhost:8000",
  "/analyze": "http://localhost:8000",
  "/alerts": "http://localhost:8000",
  "/analyst": "http://localhost:8000",
  "/admin": "http://localhost:8000",
  "/auth": "http://localhost:8000",
  "/metrics": "http://localhost:8000",
  "/internal": "http://localhost:8000"
};

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    host: "0.0.0.0",
    proxy: backendProxy
  },
  preview: {
    port: 4173,
    host: "0.0.0.0",
    proxy: backendProxy
  }
});
