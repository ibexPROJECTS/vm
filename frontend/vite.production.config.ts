import { defineConfig } from "vite";
import vinext from "vinext";
import { cloudflare } from "@cloudflare/vite-plugin";
import { validateProductionBuildEnv } from "./cloudflare/productionGuard.mjs";

export default defineConfig(({ command }) => {
  if (command === "build") {
    validateProductionBuildEnv(process.env);
  }

  return {
    build: {
      outDir: "dist-production",
    },
    plugins: [
      vinext(),
      cloudflare({
        configPath: "./wrangler.production.jsonc",
        persistState: { path: "./.wrangler-production/state" },
        viteEnvironment: {
          name: "rsc",
          childEnvironments: ["ssr"],
        },
      }),
    ],
  };
});
