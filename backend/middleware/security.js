/**
 * Production security middleware for Express:
 * - HTTP hardening headers
 * - Recursive NoSQL operator sanitization
 * - In-memory sliding-window rate limiting
 */

function securityHeaders(req, res, next) {
  res.removeHeader("X-Powered-By");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("X-XSS-Protection", "0");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");

  if (process.env.NODE_ENV === "production") {
    res.setHeader(
      "Strict-Transport-Security",
      "max-age=31536000; includeSubDomains; preload"
    );
  }
  next();
}

function stripMongoOperators(value) {
  if (Array.isArray(value)) {
    return value.map(stripMongoOperators);
  }
  if (value && typeof value === "object" && !(value instanceof Date)) {
    const clean = {};
    for (const [key, val] of Object.entries(value)) {
      if (key.startsWith("$") || key.includes(".")) {
        continue;
      }
      clean[key] = stripMongoOperators(val);
    }
    return clean;
  }
  return value;
}

function sanitizeInput(req, _res, next) {
  if (req.body && typeof req.body === "object") {
    req.body = stripMongoOperators(req.body);
  }
  if (req.query && typeof req.query === "object") {
    req.query = stripMongoOperators(req.query);
  }
  if (req.params && typeof req.params === "object") {
    req.params = stripMongoOperators(req.params);
  }
  next();
}

const ALLOWED_TRUST_PROXY_NAMED = new Set(["loopback", "linklocal", "uniquelocal"]);

function isSafeProxyToken(token) {
  if (!token) return false;
  if (ALLOWED_TRUST_PROXY_NAMED.has(token.toLowerCase())) return true;
  // IPv4 / CIDR or IPv6 / CIDR literals (no booleans, wildcards, or arbitrary strings)
  return /^[0-9a-fA-F:.]+(\/\d{1,3})?$/.test(token);
}

/**
 * Resolve Express `trust proxy` explicitly for the deployment topology:
 * - Default to `false` so direct clients cannot spoof `X-Forwarded-For` without verification.
 * - Accept only explicitly documented safe `TRUST_PROXY` values:
 *   `false` / `0`, positive integer hop count (1..5), or comma-separated IP/CIDR/`loopback` presets.
 * - Reject ambiguous/unsafe `TRUST_PROXY=true` / `on` / `yes` / invalid values.
 */
function resolveTrustProxySetting(env = process.env) {
  const raw = env?.TRUST_PROXY;
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    return false;
  }

  const val = String(raw).trim();
  if (/^(false|0)$/i.test(val)) return false;

  if (/^(true|on|yes)$/i.test(val)) {
    throw new Error(
      "Invalid TRUST_PROXY='true'. Explicit hop count (e.g. '1'), 'false', or explicit IP/CIDR list is required."
    );
  }

  if (/^\d+$/.test(val)) {
    const hops = Number(val);
    if (hops < 1 || hops > 5) {
      throw new Error(`Invalid TRUST_PROXY hop count '${val}'. Allowed integer range is 1..5.`);
    }
    return hops;
  }

  const tokens = val
    .split(",")
    .map((t) => t.trim())
    .filter(Boolean);
  if (tokens.length === 0 || !tokens.every(isSafeProxyToken)) {
    throw new Error(
      `Invalid TRUST_PROXY value '${val}'. Use 'false', integer hops (1-5), or explicit IP/CIDR/loopback entries.`
    );
  }
  return tokens.length === 1 ? tokens[0] : tokens;
}

function expandIpv6Hextets(ip) {
  const clean = ip.split("%")[0].toLowerCase();
  if (!clean.includes(":")) return null;
  const parts = clean.split("::");
  if (parts.length > 2) return null;
  const left = parts[0] ? parts[0].split(":").filter(Boolean) : [];
  const right = parts[1] ? parts[1].split(":").filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;
  const filled = [...left, ...Array(missing).fill("0000"), ...right];
  if (filled.length !== 8) return null;
  return filled.map((h) => h.padStart(4, "0"));
}

/**
 * Normalize IPv4, IPv4-mapped IPv6 (::ffff:a.b.c.d -> a.b.c.d), and IPv6 (/64 prefix bucket)
 * so dual-stack sockets align and rotating low-64-bit interface IDs share one rate-limit bucket.
 */
function normalizeRateLimitIp(rawIp) {
  const clean = String(rawIp || "").trim().split("%")[0];
  if (!clean) return "unknown";

  const v4Mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(clean);
  if (v4Mapped) {
    return v4Mapped[1];
  }

  if (clean === "::1") {
    return "::1";
  }

  if (clean.includes(":")) {
    const hextets = expandIpv6Hextets(clean);
    if (hextets) {
      return `${hextets.slice(0, 4).join(":")}::/64`;
    }
  }

  return clean;
}

function resolveRateLimitClientIp(req) {
  const trustProxy = req?.app?.get ? req.app.get("trust proxy") : false;
  const chosen = trustProxy
    ? req.ip || req.socket?.remoteAddress || "unknown"
    : req.socket?.remoteAddress || req.ip || "unknown";
  return normalizeRateLimitIp(chosen);
}

function createRateLimiter({
  windowMs = 15 * 60 * 1000,
  max = 200,
  message = "Too many requests, please try again shortly."
} = {}) {
  const hits = new Map();

  const cleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [key, entry] of hits.entries()) {
      if (entry.resetAt <= now) {
        hits.delete(key);
      }
    }
  }, Math.min(windowMs, 5 * 60 * 1000));

  if (typeof cleanupTimer.unref === "function") {
    cleanupTimer.unref();
  }

  return function rateLimitMiddleware(req, res, next) {
    const now = Date.now();
    const clientIp = resolveRateLimitClientIp(req);

    let entry = hits.get(clientIp);
    if (!entry || entry.resetAt <= now) {
      entry = { count: 0, resetAt: now + windowMs };
      hits.set(clientIp, entry);
    }

    entry.count += 1;
    const remaining = Math.max(0, max - entry.count);
    res.setHeader("X-RateLimit-Limit", String(max));
    res.setHeader("X-RateLimit-Remaining", String(remaining));

    if (entry.count > max) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      res.setHeader("Retry-After", String(retryAfterSec));
      return res.status(429).json({
        success: false,
        message
      });
    }

    next();
  };
}

module.exports = {
  securityHeaders,
  stripMongoOperators,
  sanitizeInput,
  createRateLimiter,
  resolveTrustProxySetting,
  resolveRateLimitClientIp,
  normalizeRateLimitIp
};
