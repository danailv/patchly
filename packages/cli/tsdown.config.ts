import { defineConfig } from "tsdown";

// Workspace packages are private, so they are bundled into the published CLI.
// Third-party packages stay external and are installed from package.json.
export default defineConfig({
  entry: ["src/main.ts"],
  format: "esm",
  platform: "node",
  target: "node22.18",
  dts: false,
  fixedExtension: false,
  deps: { alwaysBundle: [/^@patchly-cli\//] },
});
