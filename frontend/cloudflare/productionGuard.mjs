const EXPECTED_PRODUCTION_SITE_URL = "https://vmindfashion.com";

const FORBIDDEN_HOST_PATTERNS = [
  "localhost",
  "127.0.0.1",
  "0.0.0.0",
  "vm-brown.vercel.app",
  "workers.dev",
  "vmind-staging-api.onrender.com"
];

function validateProductionUrl(rawValue, label, { requireExact = "" } = {}) {
  const value = String(rawValue || "").trim().replace(/\/+$/, "");
  if (!value) {
    throw new Error(
      `Production build blocked: ${label} is required and cannot fall back to staging or localhost.`
    );
  }

  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`Production build blocked: ${label}="${value}" is not a valid URL.`);
  }

  if (parsed.protocol !== "https:") {
    throw new Error(`Production build blocked: ${label} must use https:// (got "${parsed.protocol}").`);
  }

  const hostLower = parsed.hostname.toLowerCase();
  const fullLower = value.toLowerCase();
  for (const forbidden of FORBIDDEN_HOST_PATTERNS) {
    if (hostLower.includes(forbidden) || fullLower.includes(forbidden)) {
      throw new Error(
        `Production build blocked: ${label} must not reference non-production host "${forbidden}".`
      );
    }
  }

  if (requireExact && value !== requireExact) {
    throw new Error(
      `Production build blocked: ${label} must be "${requireExact}" (got "${value}").`
    );
  }

  return value;
}

export function validateProductionBuildEnv(env = process.env) {
  const siteUrl = validateProductionUrl(env?.NEXT_PUBLIC_SITE_URL, "NEXT_PUBLIC_SITE_URL", {
    requireExact: EXPECTED_PRODUCTION_SITE_URL
  });
  const apiUrl = validateProductionUrl(env?.NEXT_PUBLIC_API_URL, "NEXT_PUBLIC_API_URL");

  return { siteUrl, apiUrl };
}

const isDirectExecution =
  typeof process !== "undefined" &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/").split("/").pop());

if (isDirectExecution) {
  try {
    const validated = validateProductionBuildEnv(process.env);
    console.log(
      `[productionGuard] Verified production env: NEXT_PUBLIC_SITE_URL=${validated.siteUrl}, NEXT_PUBLIC_API_URL=${validated.apiUrl}`
    );
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }
}
