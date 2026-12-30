const crypto = require("node:crypto");

const SHIPROCKET_BASE_URL = "https://apiv2.shiprocket.in/v1/external";
const DEFAULT_TOKEN_TTL_MS = 9 * 24 * 60 * 60 * 1000; // Refresh proactively ahead of 10-day Shiprocket expiry
const DEFAULT_TIMEOUT_MS = 15000;

let tokenCache = {
  token: "",
  expiresAtMs: 0,
  cacheKey: "",
  pendingPromise: null
};

function resetTokenCache() {
  tokenCache = {
    token: "",
    expiresAtMs: 0,
    cacheKey: "",
    pendingPromise: null
  };
}

function getShiprocketConfig() {
  const enabledRaw = String(process.env.SHIPROCKET_ENABLED || "false").trim().toLowerCase();
  const enabled = enabledRaw === "true" || enabledRaw === "1";
  const email = String(process.env.SHIPROCKET_EMAIL || "").trim();
  const password = String(process.env.SHIPROCKET_PASSWORD || "").trim();
  const pickupLocation = String(process.env.SHIPROCKET_PICKUP_LOCATION || "").trim();
  const pickupPincode = String(process.env.SHIPROCKET_PICKUP_PINCODE || "").trim();
  const webhookToken = String(process.env.SHIPROCKET_WEBHOOK_TOKEN || "").trim();
  const configured = Boolean(email && password);

  return {
    enabled,
    configured,
    active: enabled && configured,
    email,
    password,
    pickupLocation,
    pickupPincode,
    webhookToken
  };
}

function getPublicShiprocketStatus() {
  const cfg = getShiprocketConfig();
  return {
    enabled: cfg.enabled,
    configured: cfg.configured,
    active: cfg.active,
    pickupLocation: cfg.pickupLocation || null,
    pickupPincode: cfg.pickupPincode || null,
    webhookConfigured: Boolean(cfg.webhookToken)
  };
}

function parseJwtExpiryMs(jwtToken) {
  try {
    const parts = String(jwtToken || "").split(".");
    if (parts.length !== 3) return null;
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    if (typeof payload.exp === "number" && Number.isFinite(payload.exp)) {
      return payload.exp * 1000;
    }
  } catch {
    // Ignore non-JWT or malformed expiry
  }
  return null;
}

function isValidIndianPincode(pincode) {
  return /^[1-9][0-9]{5}$/.test(String(pincode || "").trim());
}

async function fetchWithTimeout(url, options = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...options,
      signal: controller.signal
    });
  } catch (err) {
    if (err?.name === "AbortError") {
      const timeoutErr = new Error("Shiprocket API request timed out.");
      timeoutErr.statusCode = 504;
      timeoutErr.isTimeout = true;
      throw timeoutErr;
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

async function authenticateShiprocket(forceRefresh = false) {
  const cfg = getShiprocketConfig();
  if (!cfg.configured) {
    const err = new Error(
      "Shiprocket credentials are not configured. Set SHIPROCKET_EMAIL and SHIPROCKET_PASSWORD."
    );
    err.statusCode = 503;
    throw err;
  }

  const now = Date.now();
  if (
    !forceRefresh &&
    tokenCache.token &&
    tokenCache.cacheKey === cfg.email &&
    now < tokenCache.expiresAtMs - 5 * 60 * 1000
  ) {
    return tokenCache.token;
  }

  if (!forceRefresh && tokenCache.pendingPromise) {
    return tokenCache.pendingPromise;
  }

  tokenCache.pendingPromise = (async () => {
    try {
      const res = await fetchWithTimeout(`${SHIPROCKET_BASE_URL}/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: cfg.email, password: cfg.password })
      });

      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data?.token) {
        const authErr = new Error(
          data?.message || "Shiprocket authentication failed. Verify API user credentials."
        );
        authErr.statusCode = res.status >= 400 && res.status < 500 ? 502 : res.status || 502;
        throw authErr;
      }

      const parsedExp = parseJwtExpiryMs(data.token);
      tokenCache = {
        token: data.token,
        expiresAtMs: parsedExp || Date.now() + DEFAULT_TOKEN_TTL_MS,
        cacheKey: cfg.email,
        pendingPromise: null
      };
      return tokenCache.token;
    } catch (err) {
      tokenCache.pendingPromise = null;
      throw err;
    }
  })();

  return tokenCache.pendingPromise;
}

async function shiprocketRequest(
  endpoint,
  { method = "GET", query = null, body = null, timeoutMs = DEFAULT_TIMEOUT_MS, maxGetRetries = 1 } = {}
) {
  const cfg = getShiprocketConfig();
  if (!cfg.enabled) {
    const err = new Error("Shiprocket integration is currently disabled (SHIPROCKET_ENABLED=false).");
    err.statusCode = 503;
    throw err;
  }

  const normalizedPath = endpoint.startsWith("/") ? endpoint : `/${endpoint}`;
  let fullUrl = `${SHIPROCKET_BASE_URL}${normalizedPath}`;
  if (query && typeof query === "object") {
    const sp = new URLSearchParams();
    for (const [k, v] of Object.entries(query)) {
      if (v !== undefined && v !== null && v !== "") {
        sp.set(k, String(v));
      }
    }
    const qs = sp.toString();
    if (qs) fullUrl += `?${qs}`;
  }

  let authRetried = false;
  let forceAuthRefresh = false;
  let attempt = 0;

  while (true) {
    const token = await authenticateShiprocket(forceAuthRefresh);
    forceAuthRefresh = false;
    try {
      const headers = {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`
      };
      const res = await fetchWithTimeout(
        fullUrl,
        {
          method,
          headers,
          body: body !== null && body !== undefined && method !== "GET" ? JSON.stringify(body) : undefined
        },
        timeoutMs
      );

      if (res.status === 401 && !authRetried) {
        authRetried = true;
        forceAuthRefresh = true;
        resetTokenCache();
        continue;
      }

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const message =
          data?.message ||
          (Array.isArray(data?.errors) ? data.errors.join(", ") : null) ||
          `Shiprocket API error (${res.status})`;
        const apiErr = new Error(message);
        apiErr.statusCode = res.status >= 400 && res.status < 500 ? res.status : 502;
        apiErr.shiprocketData = data;
        throw apiErr;
      }

      return data;
    } catch (err) {
      const canRetryTransientGet =
        method === "GET" &&
        attempt < maxGetRetries &&
        (err.isTimeout || !err.statusCode || err.statusCode >= 500);
      if (canRetryTransientGet) {
        attempt += 1;
        continue;
      }
      throw err;
    }
  }
}

async function checkServiceability({ pickupPostcode, deliveryPostcode, weightKg, cod = 0 }) {
  if (!isValidIndianPincode(pickupPostcode)) {
    const err = new Error("Valid 6-digit pickup PIN code is required for serviceability lookup.");
    err.statusCode = 400;
    throw err;
  }
  if (!isValidIndianPincode(deliveryPostcode)) {
    const err = new Error("Please enter a valid 6-digit Indian delivery PIN code.");
    err.statusCode = 400;
    throw err;
  }
  const numericWeight = Number(weightKg);
  if (!Number.isFinite(numericWeight) || numericWeight <= 0) {
    const err = new Error("Valid shipment weight (> 0 kg) is required for courier rate calculation.");
    err.statusCode = 400;
    throw err;
  }

  const raw = await shiprocketRequest("/courier/serviceability/", {
    method: "GET",
    query: {
      pickup_postcode: String(pickupPostcode).trim(),
      delivery_postcode: String(deliveryPostcode).trim(),
      weight: numericWeight.toFixed(2),
      cod: cod ? 1 : 0
    }
  });

  const companies = Array.isArray(raw?.data?.available_courier_companies)
    ? raw.data.available_courier_companies
    : [];
  const recommendedId = raw?.data?.recommended_courier_company_id || null;

  const normalizedCouriers = companies
    .map((c) => ({
      courierId: c.courier_company_id,
      courierName: c.courier_name,
      rate: Number(c.rate ?? c.freight_charge ?? 0),
      freightCharge: Number(c.freight_charge ?? c.rate ?? 0),
      codCharges: Number(c.cod_charges ?? 0),
      etd: c.etd || "",
      estimatedDeliveryDays: c.estimated_delivery_days || "",
      codSupported: Boolean(c.cod),
      rating: Number(c.rating || 0),
      isRecommended:
        (recommendedId && c.courier_company_id === recommendedId) ||
        c.courier_company_id === raw?.data?.shiprocket_recommended_courier_id
    }))
    .sort((a, b) => Number(b.isRecommended) - Number(a.isRecommended) || a.rate - b.rate);

  const primaryCourier = normalizedCouriers[0] || null;

  return {
    serviceable: normalizedCouriers.length > 0,
    pickupPostcode: String(pickupPostcode).trim(),
    deliveryPostcode: String(deliveryPostcode).trim(),
    weightKg: Number(numericWeight.toFixed(2)),
    cod: Boolean(cod),
    courierCount: normalizedCouriers.length,
    recommendedCourier: primaryCourier,
    actualBestCourierCharge: primaryCourier ? primaryCourier.rate : null,
    estimatedDelivery: primaryCourier
      ? primaryCourier.etd || (primaryCourier.estimatedDeliveryDays ? `${primaryCourier.estimatedDeliveryDays} days` : "")
      : "",
    couriers: normalizedCouriers.slice(0, 8)
  };
}

function normalizeShiprocketOrderSnapshot(match) {
  if (!match) return null;
  const shipment = Array.isArray(match.shipments) ? match.shipments[0] : null;
  const rawStatus = match.status || shipment?.status || "";
  return {
    orderId: match.id ? Number(match.id) : null,
    shipmentId: shipment?.id ? Number(shipment.id) : null,
    awb: shipment?.awb || match.awb_code || "",
    courierName: shipment?.courier || match.courier_name || "",
    pickupTokenNumber: match.pickup_token_number || shipment?.pickup_token_number || "",
    pickupScheduledDate: match.pickup_scheduled_date || shipment?.pickup_scheduled_date || "",
    status: rawStatus,
    mappedStatus: rawStatus ? mapShiprocketStatus(rawStatus, match.status_code || null) : ""
  };
}

async function findExistingShiprocketOrderByChannelId(channelOrderId) {
  if (!channelOrderId) return null;
  try {
    const res = await shiprocketRequest("/orders", {
      method: "GET",
      query: { search: channelOrderId }
    });
    const list = Array.isArray(res?.data) ? res.data : [];
    const match = list.find(
      (item) => String(item.channel_order_id || "").toUpperCase() === String(channelOrderId).toUpperCase()
    );
    return normalizeShiprocketOrderSnapshot(match);
  } catch {
    return null;
  }
}

async function fetchShiprocketOrderById(shiprocketOrderId) {
  const numId = Number(shiprocketOrderId);
  if (!Number.isFinite(numId) || numId <= 0) return null;
  const res = await shiprocketRequest(`/orders/show/${numId}`, {
    method: "GET"
  });
  const entity = res?.data || res;
  if (!entity || (!entity.id && !entity.shipments)) return null;
  return normalizeShiprocketOrderSnapshot(entity);
}

async function reconcileShiprocketState({ channelOrderId = "", shiprocketOrderId = null }) {
  if (shiprocketOrderId) {
    try {
      const byId = await fetchShiprocketOrderById(shiprocketOrderId);
      if (byId) return byId;
    } catch (err) {
      // Fallback to search by channelOrderId if /orders/show is unavailable or returns 404
      if (!channelOrderId) throw err;
    }
  }
  if (channelOrderId) {
    const res = await shiprocketRequest("/orders", {
      method: "GET",
      query: { search: channelOrderId }
    });
    const list = Array.isArray(res?.data) ? res.data : [];
    const match = list.find(
      (item) => String(item.channel_order_id || "").toUpperCase() === String(channelOrderId).toUpperCase()
    );
    return normalizeShiprocketOrderSnapshot(match);
  }
  return null;
}

async function createAdhocOrder(orderPayload) {
  try {
    const res = await shiprocketRequest("/orders/create/adhoc", {
      method: "POST",
      body: orderPayload
    });
    if (!res?.order_id || !res?.shipment_id) {
      const err = new Error(res?.message || "Shiprocket did not return order_id and shipment_id.");
      err.statusCode = 502;
      throw err;
    }
    return {
      orderId: Number(res.order_id),
      shipmentId: Number(res.shipment_id),
      awb: res.awb_code || "",
      courierName: res.courier_name || "",
      status: res.status || "NEW",
      reconciled: false
    };
  } catch (err) {
    // Reconcile uncertain timeouts or 5xx before surfacing failure so duplicates aren't retried blindly
    if (err.isTimeout || !err.statusCode || err.statusCode >= 500) {
      const existing = await findExistingShiprocketOrderByChannelId(orderPayload.order_id);
      if (existing?.orderId && existing?.shipmentId) {
        return {
          ...existing,
          reconciled: true
        };
      }
    }
    throw err;
  }
}

async function assignAwb({ shipmentId, courierId = null }) {
  const body = { shipment_id: Number(shipmentId) };
  if (courierId) body.courier_id = Number(courierId);

  const res = await shiprocketRequest("/courier/assign/awb", {
    method: "POST",
    body
  });

  const payload = res?.response?.data || res?.data || res;
  const awbCode = payload?.awb_code || "";
  if (!awbCode) {
    const err = new Error(
      payload?.awb_assign_error || res?.message || "Shiprocket did not return an AWB code."
    );
    err.statusCode = 400;
    throw err;
  }

  return {
    awb: awbCode,
    courierId: payload?.courier_company_id ? Number(payload.courier_company_id) : null,
    courierName: payload?.courier_name || "",
    appliedWeight: payload?.applied_weight || null,
    assignedDate: payload?.assigned_date_time?.date || ""
  };
}

async function generatePickup({ shipmentId }) {
  const res = await shiprocketRequest("/courier/generate/pickup", {
    method: "POST",
    body: { shipment_id: [Number(shipmentId)] }
  });

  const respData = res?.response || res;
  return {
    pickupStatus: res?.pickup_status ?? respData?.status ?? 1,
    pickupTokenNumber: respData?.pickup_token_number || "",
    pickupScheduledDate: respData?.pickup_scheduled_date || "",
    message: respData?.data || res?.message || "Pickup scheduled."
  };
}

async function generateLabel({ shipmentId }) {
  const res = await shiprocketRequest("/courier/generate/label", {
    method: "POST",
    body: { shipment_id: [Number(shipmentId)] }
  });

  if (!res?.label_url) {
    const err = new Error(res?.message || "Failed to generate Shiprocket shipping label URL.");
    err.statusCode = 502;
    throw err;
  }

  return {
    labelUrl: res.label_url,
    labelCreated: Boolean(res.label_created)
  };
}

async function generateManifest({ shipmentId }) {
  const res = await shiprocketRequest("/manifests/generate", {
    method: "POST",
    body: { shipment_id: [Number(shipmentId)] }
  });

  if (!res?.manifest_url) {
    const err = new Error(res?.message || "Failed to generate Shiprocket manifest URL.");
    err.statusCode = 502;
    throw err;
  }

  return {
    manifestUrl: res.manifest_url,
    status: res.status || 1
  };
}

async function trackByAwb(awb) {
  const cleanAwb = String(awb || "").trim();
  if (!cleanAwb) {
    const err = new Error("AWB code is required for courier tracking.");
    err.statusCode = 400;
    throw err;
  }

  const res = await shiprocketRequest(`/courier/track/awb/${encodeURIComponent(cleanAwb)}`, {
    method: "GET"
  });

  const track = res?.tracking_data || res;
  const shipmentTrack = Array.isArray(track?.shipment_track) ? track.shipment_track[0] : null;
  const activities = Array.isArray(track?.shipment_track_activities)
    ? track.shipment_track_activities
    : [];

  const currentStatusText =
    shipmentTrack?.current_status || track?.current_status || "";
  const statusId = track?.shipment_status || null;
  const mappedStatus = mapShiprocketStatus(currentStatusText, statusId);

  return {
    awb: cleanAwb,
    trackUrl: track?.track_url || "",
    etd: track?.etd || shipmentTrack?.edd || "",
    courierName: shipmentTrack?.courier_name || "",
    currentStatusText,
    shipmentStatus: mappedStatus,
    events: activities.map((evt) => ({
      date: evt.date || "",
      status: evt.status || evt["sr-status-label"] || "",
      activity: evt.activity || "",
      location: evt.location || "",
      srStatus: String(evt["sr-status"] || "")
    }))
  };
}

async function cancelShiprocketOrders(shiprocketOrderIds = []) {
  const ids = shiprocketOrderIds.map((id) => Number(id)).filter((n) => Number.isFinite(n) && n > 0);
  if (ids.length === 0) {
    const err = new Error("Valid Shiprocket order ID is required for cancellation.");
    err.statusCode = 400;
    throw err;
  }

  const res = await shiprocketRequest("/orders/cancel", {
    method: "POST",
    body: { ids }
  });

  return {
    cancelled: true,
    message: res?.message || "Shiprocket order cancelled."
  };
}

function mapShiprocketStatus(statusText = "", statusId = null) {
  const text = String(statusText || "").trim().toLowerCase();
  const idNum = statusId !== null && statusId !== undefined && statusId !== "" ? Number(statusId) : null;

  if (idNum === 7 || text === "delivered") return "Delivered";
  if (idNum === 8 || idNum === 16 || text.includes("cancel")) return "Cancelled";
  if (
    [9, 10, 11, 12, 13, 14, 15, 21, 22, 23, 24, 25, 26].includes(idNum) ||
    text.includes("rto") ||
    text.includes("undelivered") ||
    text.includes("exception") ||
    text.includes("lost") ||
    text.includes("damaged") ||
    text.includes("failed")
  ) {
    return "Delivery Exception";
  }
  if (idNum === 17 || text.includes("out for delivery")) return "Out for Delivery";
  if (
    [6, 18, 19, 20, 38, 42].includes(idNum) ||
    text.includes("in transit") ||
    text.includes("shipped") ||
    text.includes("picked up") ||
    text.includes("dispatched") ||
    text.includes("reached")
  ) {
    return "In Transit";
  }
  if (idNum === 3 || idNum === 4 || text.includes("pickup scheduled") || text.includes("out for pickup")) {
    return "Pickup Scheduled";
  }
  if (idNum === 2 || text.includes("awb")) return "AWB Assigned";
  if (idNum === 1 || text === "new" || text === "created") return "Created";

  return text ? "In Transit" : "Created";
}

function verifyShiprocketWebhookToken(req) {
  const { webhookToken } = getShiprocketConfig();
  if (!webhookToken) {
    return { ok: false, statusCode: 503, reason: "webhook_not_configured" };
  }

  const incoming = String(req.headers["x-api-key"] || "").trim();
  if (!incoming) {
    return { ok: false, statusCode: 401, reason: "missing_webhook_token" };
  }

  const expectedBuf = Buffer.from(webhookToken, "utf8");
  const actualBuf = Buffer.from(incoming, "utf8");
  if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
    return { ok: false, statusCode: 401, reason: "invalid_webhook_token" };
  }

  return { ok: true, statusCode: 200 };
}

module.exports = {
  SHIPROCKET_BASE_URL,
  resetTokenCache,
  getShiprocketConfig,
  getPublicShiprocketStatus,
  isValidIndianPincode,
  authenticateShiprocket,
  shiprocketRequest,
  checkServiceability,
  findExistingShiprocketOrderByChannelId,
  fetchShiprocketOrderById,
  reconcileShiprocketState,
  createAdhocOrder,
  assignAwb,
  generatePickup,
  generateLabel,
  generateManifest,
  trackByAwb,
  cancelShiprocketOrders,
  mapShiprocketStatus,
  verifyShiprocketWebhookToken
};
