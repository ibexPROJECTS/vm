export const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:5000/api";

export const TOKEN_STORAGE_KEY = "vmind_auth_token";
export const USER_SESSION_KEY = "vmind_user_session";
export const CHECKOUT_RECONCILE_SESSION_KEY = "vmind_checkout_reconcile_session";
export const GUEST_TRACKING_TOKENS_KEY = "vmind_guest_track_tokens";

function getSafeSessionStorage(explicitStorage = null) {
  if (explicitStorage) return explicitStorage;
  if (typeof window === "undefined") return null;
  try {
    return window.sessionStorage || null;
  } catch {
    return null;
  }
}

export function buildCheckoutFingerprint({
  items = [],
  total = 0,
  subtotal = 0,
  shippingMethod = "standard",
  discountCode = "",
  pincode = "",
  cartLength
} = {}) {
  const normalizedItems = Array.isArray(items)
    ? items
        .map((it) => {
          const pid = String(it?.productId || it?.id || "").trim();
          const variant = String(it?.size || it?.variant || "").trim().toUpperCase();
          const fallbackIdentity = pid
            ? ""
            : String(it?.itemKey || it?.slug || it?.name || "").trim();
          const rawQty = Number(it?.quantity ?? it?.qty ?? 0);
          const qty = Number.isFinite(rawQty) ? rawQty : 0;
          const price = Number(it?.price || 0);
          return JSON.stringify([pid, variant, qty, price, fallbackIdentity]);
        })
        .sort()
    : [];
  const effectiveLength =
    cartLength !== undefined && cartLength !== null
      ? Number(cartLength) || 0
      : normalizedItems.length;

  return JSON.stringify([
    Number(total) || 0,
    Number(subtotal) || 0,
    String(shippingMethod || "standard").trim(),
    String(discountCode || "").trim().toUpperCase(),
    String(pincode || "").trim(),
    effectiveLength,
    normalizedItems
  ]);
}

export function persistCheckoutRecoverySession(payload, explicitStorage = null) {
  const storage = getSafeSessionStorage(explicitStorage);
  if (!storage) return false;
  try {
    if (!payload || !payload.reconcileToken) {
      storage.removeItem(CHECKOUT_RECONCILE_SESSION_KEY);
      return true;
    }
    const sanitizedPending = payload.pendingVerification
      ? {
          razorpay_order_id: String(payload.pendingVerification.razorpay_order_id || ""),
          razorpay_payment_id: String(payload.pendingVerification.razorpay_payment_id || ""),
          razorpay_signature: String(payload.pendingVerification.razorpay_signature || ""),
          paymentLabel: String(payload.pendingVerification.paymentLabel || "Razorpay Online"),
          isTimeout: Boolean(payload.pendingVerification.isTimeout),
          message: String(payload.pendingVerification.message || "")
        }
      : null;

    storage.setItem(
      CHECKOUT_RECONCILE_SESSION_KEY,
      JSON.stringify({
        reconcileToken: String(payload.reconcileToken),
        razorpayOrderId: String(payload.razorpayOrderId || ""),
        pricingFingerprint: String(payload.pricingFingerprint || ""),
        pendingVerification: sanitizedPending
      })
    );
    return true;
  } catch {
    return false;
  }
}

export function readCheckoutRecoverySession(explicitStorage = null) {
  const storage = getSafeSessionStorage(explicitStorage);
  if (!storage) return null;
  try {
    const raw = storage.getItem(CHECKOUT_RECONCILE_SESSION_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed.reconcileToken !== "string" || !parsed.reconcileToken) {
      return null;
    }
    return {
      reconcileToken: parsed.reconcileToken,
      razorpayOrderId: typeof parsed.razorpayOrderId === "string" ? parsed.razorpayOrderId : "",
      pricingFingerprint: typeof parsed.pricingFingerprint === "string" ? parsed.pricingFingerprint : "",
      pendingVerification:
        parsed.pendingVerification && typeof parsed.pendingVerification === "object"
          ? parsed.pendingVerification
          : null
    };
  } catch {
    return null;
  }
}

export function clearCheckoutRecoverySession(explicitStorage = null) {
  return persistCheckoutRecoverySession(null, explicitStorage);
}

/**
 * Reconcile persisted checkout recovery session once CartContext and saved addresses
 * have finished hydrating. Rejects stale tokens whose pricing/destination fingerprint or
 * bound Razorpay order ID no longer matches, clearing them safely from sessionStorage.
 */
export function reconcileHydratedCheckoutSession({
  hydratedFingerprint,
  expectedOrderId = "",
  explicitStorage = null
} = {}) {
  const stored = readCheckoutRecoverySession(explicitStorage);
  if (!stored) {
    return { restored: false, cleared: false, reason: "empty", session: null };
  }

  if (
    stored.pricingFingerprint &&
    hydratedFingerprint &&
    stored.pricingFingerprint !== hydratedFingerprint
  ) {
    clearCheckoutRecoverySession(explicitStorage);
    return { restored: false, cleared: true, reason: "fingerprint_mismatch", session: null };
  }

  if (
    expectedOrderId &&
    stored.razorpayOrderId &&
    stored.razorpayOrderId !== String(expectedOrderId).trim()
  ) {
    clearCheckoutRecoverySession(explicitStorage);
    return { restored: false, cleared: true, reason: "order_mismatch", session: null };
  }

  return { restored: true, cleared: false, reason: "matched", session: stored };
}

export function resolveReconcileTokenForOrder(
  razorpayOrderId,
  inMemoryToken = "",
  explicitStorage = null
) {
  const cleanOrderId = String(razorpayOrderId || "").trim();
  const stored = readCheckoutRecoverySession(explicitStorage);
  if (stored?.reconcileToken) {
    if (!cleanOrderId || !stored.razorpayOrderId || stored.razorpayOrderId === cleanOrderId) {
      return stored.reconcileToken;
    }
    return "";
  }
  return typeof inMemoryToken === "string" ? inMemoryToken : "";
}

export function storeGuestTrackingToken(orderId, trackingToken, explicitStorage = null) {
  const storage = getSafeSessionStorage(explicitStorage);
  const cleanId = String(orderId || "").trim().toUpperCase();
  if (!storage || !cleanId || !trackingToken) return false;
  try {
    const raw = storage.getItem(GUEST_TRACKING_TOKENS_KEY);
    const map = raw ? JSON.parse(raw) : {};
    const safeMap = map && typeof map === "object" ? map : {};
    safeMap[cleanId] = String(trackingToken);
    storage.setItem(GUEST_TRACKING_TOKENS_KEY, JSON.stringify(safeMap));
    return true;
  } catch {
    return false;
  }
}

export function readGuestTrackingToken(orderId, explicitStorage = null) {
  const storage = getSafeSessionStorage(explicitStorage);
  const cleanId = String(orderId || "").trim().toUpperCase();
  if (!storage || !cleanId) return "";
  try {
    const raw = storage.getItem(GUEST_TRACKING_TOKENS_KEY);
    if (!raw) return "";
    const parsed = JSON.parse(raw);
    return typeof parsed?.[cleanId] === "string" ? parsed[cleanId] : "";
  } catch {
    return "";
  }
}

export function getAuthToken() {
  if (typeof window === "undefined") return null;
  try {
    return (
      localStorage.getItem(TOKEN_STORAGE_KEY) ||
      sessionStorage.getItem(TOKEN_STORAGE_KEY)
    );
  } catch {
    return null;
  }
}

export function setAuthToken(token, remember = true) {
  if (typeof window === "undefined") return;
  try {
    if (!token) {
      localStorage.removeItem(TOKEN_STORAGE_KEY);
      sessionStorage.removeItem(TOKEN_STORAGE_KEY);
      return;
    }
    if (remember) {
      localStorage.setItem(TOKEN_STORAGE_KEY, token);
      sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    } else {
      sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
      localStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // ignore storage quota errors
  }
}

export function setUserSession(user, remember = true) {
  if (typeof window === "undefined") return;
  try {
    if (!user) {
      localStorage.removeItem(USER_SESSION_KEY);
      sessionStorage.removeItem(USER_SESSION_KEY);
      return;
    }
    const serialized = JSON.stringify(user);
    if (remember) {
      localStorage.setItem(USER_SESSION_KEY, serialized);
      sessionStorage.removeItem(USER_SESSION_KEY);
    } else {
      sessionStorage.setItem(USER_SESSION_KEY, serialized);
      localStorage.removeItem(USER_SESSION_KEY);
    }
  } catch {
    // ignore
  }
}

export function getUserSession() {
  if (typeof window === "undefined") return null;
  try {
    const raw =
      localStorage.getItem(USER_SESSION_KEY) ||
      sessionStorage.getItem(USER_SESSION_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function clearAuthSession() {
  if (typeof window === "undefined") return;
  try {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
    localStorage.removeItem(USER_SESSION_KEY);
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    sessionStorage.removeItem(USER_SESSION_KEY);
  } catch {
    // ignore
  }
}

export async function apiRequest(path, options = {}) {
  const url = path.startsWith("http")
    ? path
    : `${API_BASE_URL}${path.startsWith("/") ? path : `/${path}`}`;

  const { timeoutMs = 10000, headers: customHeaders = {}, ...fetchOptions } = options;

  const headers = {
    "Content-Type": "application/json",
    ...customHeaders
  };

  const token = getAuthToken();
  if (token && !headers.Authorization) {
    headers.Authorization = `Bearer ${token}`;
  }

  const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timeoutId =
    controller && timeoutMs > 0
      ? setTimeout(() => controller.abort(), timeoutMs)
      : null;

  let res;
  try {
    res = await fetch(url, {
      ...fetchOptions,
      headers,
      signal: fetchOptions.signal || controller?.signal
    });
  } catch (err) {
    if (err?.name === "AbortError") {
      const timeoutErr = new Error("Request timed out while contacting V-MIND API.");
      timeoutErr.isTimeout = true;
      throw timeoutErr;
    }
    throw err;
  } finally {
    if (timeoutId) clearTimeout(timeoutId);
  }

  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }

  if (!res.ok) {
    const error = new Error(data?.message || `Request failed with status ${res.status}`);
    error.status = res.status;
    error.data = data;
    throw error;
  }

  return data;
}
