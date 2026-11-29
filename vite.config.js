import { defineConfig } from "vite";

export default defineConfig({
  base: "./",
  build: {
    assetsInlineLimit: 0,
    outDir: "static/homepage",
    emptyOutDir: true,
    rollupOptions: {
      input: "frontend/homepage.js",
      output: {
        entryFileNames: "homepage.js",
        chunkFileNames: "chunks/[name]-[hash].js",
        assetFileNames: (assetInfo) =>
          assetInfo.name?.endsWith(".css")
            ? "homepage.css"
            : "assets/[name]-[hash][extname]",
      },
    },
  },
});
