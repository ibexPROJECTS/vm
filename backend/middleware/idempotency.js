const crypto = require("node:crypto");

const inFlightCache = new Map();

function buildAuthorizationContextKey(req) {
  const parts = [];
  if (req.user?._id) {
    parts.push(`u:${String(req.user._id)}:${String(req.user.role || "customer")}`);
  } else {
    parts.push("guest");
  }
  const rawReconcileToken = String(
    req.headers?.["x-reconcile-token"] || req.body?.reconcileToken || ""
  ).trim();
  if (rawReconcileToken) {
    const digest = crypto
      .createHash("sha256")
      .update(rawReconcileToken)
      .digest("hex")
      .slice(0, 24);
    parts.push(`rtok:${digest}`);
  } else {
    parts.push("notok");
  }
  return parts.join("|");
}

function cleanupExpired(ttlMs, maxInFlightMs = 2 * 60 * 1000) {
  const now = Date.now();
  for (const [k, entry] of inFlightCache.entries()) {
    if (entry.inFlight && entry.startedAt && now - entry.startedAt > maxInFlightMs) {
      inFlightCache.delete(k);
    } else if (!entry.inFlight && entry.expiresAt && now > entry.expiresAt) {
      inFlightCache.delete(k);
    }
  }
}

function clearIdempotencyStore() {
  inFlightCache.clear();
}

/**
 * Middleware to prevent duplicate concurrent mutations and replay identical completed
 * responses when clients pass X-Idempotency-Key (or body.idempotencyKey).
 */
function idempotencyGuard({ scope = "default", ttlMs = 5 * 60 * 1000 } = {}) {
  return (req, res, next) => {
    const rawKey = String(
      req.headers["x-idempotency-key"] ||
        req.headers["idempotency-key"] ||
        req.body?.idempotencyKey ||
        ""
    ).trim();

    if (!rawKey) {
      return next();
    }

    cleanupExpired(ttlMs);

    const actor = req.user?._id ? String(req.user._id) : req.ip || "anon";
    const authCtx = buildAuthorizationContextKey(req);
    const namespacedKey = `${scope}:${req.method}:${actor}:${authCtx}:${rawKey.slice(0, 128)}`;

    const existing = inFlightCache.get(namespacedKey);
    if (existing) {
      if (existing.inFlight) {
        return res.status(409).json({
          success: false,
          code: "DUPLICATE_IN_FLIGHT",
          message: "A matching request is already in progress. Please wait for it to finish."
        });
      }
      if (Date.now() <= existing.expiresAt) {
        return res.status(existing.statusCode).json({
          ...(existing.body || {}),
          idempotent: true
        });
      }
      inFlightCache.delete(namespacedKey);
    }

    inFlightCache.set(namespacedKey, {
      inFlight: true,
      startedAt: Date.now()
    });

    const originalJson = res.json.bind(res);
    let finalized = false;

    const releaseInFlightOnAbort = () => {
      if (finalized) return;
      finalized = true;
      const current = inFlightCache.get(namespacedKey);
      if (current?.inFlight) {
        inFlightCache.delete(namespacedKey);
      }
    };

    res.on("close", releaseInFlightOnAbort);
    res.on("finish", releaseInFlightOnAbort);

    res.json = (body) => {
      finalized = true;
      if (res.statusCode >= 200 && res.statusCode < 300) {
        inFlightCache.set(namespacedKey, {
          inFlight: false,
          statusCode: res.statusCode,
          body,
          expiresAt: Date.now() + ttlMs
        });
      } else {
        inFlightCache.delete(namespacedKey);
      }
      return originalJson(body);
    };

    return next();
  };
}

module.exports = {
  idempotencyGuard,
  clearIdempotencyStore
};
