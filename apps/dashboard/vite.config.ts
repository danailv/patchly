import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

/**
 * Reports can contain anything, so the built page may not load, send or run anything that
 * is not part of it. The development server needs inline code, so this only affects builds.
 */
const contentSecurityPolicy: Plugin = {
  name: "content-security-policy",
  apply: "build",
  transformIndexHtml: () => [
    {
      tag: "meta",
      injectTo: "head-prepend",
      attrs: {
        "http-equiv": "Content-Security-Policy",
        content:
          "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'none'",
      },
    },
  ],
};

export default defineConfig({
  // Relative addresses, so the build works from any folder on a static host.
  base: "./",
  plugins: [react(), tailwindcss(), contentSecurityPolicy],
  build: {
    modulePreload: { polyfill: false },
    // The licenses of the bundled packages ask for their notices to be included.
    license: { fileName: "licenses.md" },
  },
});
