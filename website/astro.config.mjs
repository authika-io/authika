import { defineConfig } from "astro/config";

export default defineConfig({
  site: "https://authika-io.github.io",
  base: "/authika",
  build: { inlineStylesheets: "always" },
  markdown: { shikiConfig: { theme: "css-variables" } },
});
