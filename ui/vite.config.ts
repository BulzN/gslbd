import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The build lands in internal/admin/ui, which is committed and embedded in
// the binary (go:embed), so building gslbd needs no Node. npm run dev serves
// the page here and sends the API to a gslbd on its default admin address.
const admin = process.env.GSLBD_ADMIN ?? "http://127.0.0.1:9353";

export default defineConfig({
  plugins: [react()],
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  build: {
    outDir: "../internal/admin/ui",
    emptyOutDir: true,
    // The page's Content-Security-Policy allows scripts from 'self' only.
    modulePreload: { polyfill: false },
    chunkSizeWarningLimit: 1024,
  },
  server: { proxy: { "/api": admin, "/readyz": admin } },
});
