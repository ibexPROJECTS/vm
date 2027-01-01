const crypto = require("node:crypto");
const mongoose = require("mongoose");
const Order = require("../models/Order");
const CheckoutIntent = require("../models/CheckoutIntent");
const Product = require("../models/Product");
const Coupon = require("../models/Coupon");
const RollbackFailure = require("../models/RollbackFailure");
const RollbackAppliedKey = require("../models/RollbackAppliedKey");
const { isProductionRuntime } = require("../config/db");
const { getJwtSecret } = require("../middleware/auth");

// Documented lease durations for checkout finalization and rollback reconciliation.
const CHECKOUT_FINALIZATION_LEASE_MS = 30 * 1000;
const CHECKOUT_FINALIZATION_HEARTBEAT_MS = 10 * 1000;
const RECONCILIATION_LEASE_MS = 30 * 1000;
const TRACKING_TOKEN_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const {
  getShiprocketConfig,
  isValidIndianPincode,
  checkServiceability
} = require("../config/shiprocket");
const {
  resolveStoreShippingSettings,
  computeOrderShipmentMetrics
} = require("./shippingHelper");

function supportsMongoTransactions() {
  if (mongoose.connection?.readyState !== 1) return false;
  const topoType = mongoose.connection?.client?.topology?.description?.type || "";
  return ["ReplicaSetWithPrimary", "ReplicaSetNoPrimary", "Sharded"].includes(topoType);
}

function isConnectedStandaloneMongo() {
  return mongoose.connection?.readyState === 1 && !supportsMongoTransactions();
}

function isUnsafeStandaloneFallbackAllowed() {
  return (
    !isProductionRuntime(process.env) &&
    process.env.ALLOW_STANDALONE_UNSAFE_CHECKOUT === "true"
  );
}

/**
 * Sanitize route error responses in production so unexpected 500 exceptions
 * never leak internal DB/driver messages, while preserving 4xx & safe recovery codes.
 */
function sendSafeRouteError(res, error, fallbackMessage, logLabel = "Route error") {
  const status = Number(error?.status) || 500;
  const isProd = isProductionRuntime(process.env);
  const isExplicitRecovery503 =
    status === 503 && Boolean(error?.code === "TRANSACTIONS_REQUIRED" || error?.recoverable);

  if (status >= 500) {
    console.error(
      JSON.stringify({
        level: "error",
        event: "ROUTE_ERROR",
        label: logLabel,
        status,
        code: error?.code || "",
        name: error?.name || "Error",
        message: error?.message || fallbackMessage,
        timestamp: new Date().toISOString()
      })
    );
  }

  const clientMessage =
    status < 500 || isExplicitRecovery503 || !isProd
      ? error?.message || fallbackMessage
      : fallbackMessage;

  return res.status(status).json({
    success: false,
    ...(error?.code ? { code: error.code } : {}),
    ...(error?.retryable ? { retryable: true } : {}),
    ...(error?.recoverable ? { recoverable: true } : {}),
    ...(error?.statusLabel ? { status: error.statusLabel } : {}),
    message: clientMessage
  });
}

function attachFinalizationMeta(order, meta = {}) {
  if (!order || typeof order !== "object") return order;
  try {
    Object.defineProperty(order, "_finalizationMeta", {
      value: { ...(order._finalizationMeta || {}), ...meta },
      enumerable: false,
      configurable: true
    });
  } catch {
    // non-extensible fallback
  }
  return order;
}

function canRunModelMethod(Model, methodName) {
  return (
    mongoose.connection?.readyState === 1 ||
    (typeof Model?.[methodName] === "function" &&
      Model[methodName] !== mongoose.Model[methodName])
  );
}

function isCheckoutFinalizationLeaseExpired(intent, at = new Date()) {
  if (!intent) return true;
  if (!intent.finalizationClaimExpiresAt) return true;
  return new Date(intent.finalizationClaimExpiresAt).getTime() <= at.getTime();
}

/**
 * Atomically acquire an exclusive, time-bounded lease on a CheckoutIntent before
 * running inventory/coupon deductions and Order creation.
 * Allowed states:
 *   A. status === "created"
 *   B. status === "recovery_required"
 *   C. status === "paid_pending_finalization" ONLY when lease is expired or missing
 */
async function acquireCheckoutFinalizationLease(
  { intentId = null, razorpayOrderId = "", razorpayPaymentId = "", customerSnapshot = null },
  { leaseMs = CHECKOUT_FINALIZATION_LEASE_MS } = {}
) {
  const now = new Date();
  const expiresAt = new Date(now.getTime() + leaseMs);
  const claimId = `claim_${now.getTime()}_${crypto.randomBytes(12).toString("hex")}`;
  const cleanPayId = String(razorpayPaymentId || "").trim();
  const idFilter = intentId ? { _id: intentId } : { razorpayOrderId: String(razorpayOrderId || "").trim() };

  const stalePendingFilter = {
    status: "paid_pending_finalization",
    $and: [
      {
        $or: [
          { finalizationClaimExpiresAt: { $lte: now } },
          { finalizationClaimExpiresAt: null },
          { finalizationClaimExpiresAt: { $exists: false } }
        ]
      },
      ...(cleanPayId
        ? [
            {
              $or: [
                { razorpayPaymentId: "" },
                { razorpayPaymentId: { $exists: false } },
                { razorpayPaymentId: cleanPayId }
              ]
            }
          ]
        : [])
    ]
  };

  const claimed = await CheckoutIntent.findOneAndUpdate(
    {
      ...idFilter,
      $or: [{ status: "created" }, { status: "recovery_required" }, stalePendingFilter]
    },
    {
      $set: {
        status: "paid_pending_finalization",
        finalizationClaimId: claimId,
        finalizationClaimedAt: now,
        finalizationClaimExpiresAt: expiresAt,
        ...(cleanPayId ? { razorpayPaymentId: cleanPayId } : {}),
        ...(customerSnapshot ? { customerSnapshot } : {})
      }
    },
    { new: true }
  );

  if (!claimed) {
    return { acquired: false, intent: null, claimId: "", expiresAt: null };
  }

  return {
    acquired: true,
    intent: claimed,
    claimId: claimed.finalizationClaimId || claimId,
    expiresAt: claimed.finalizationClaimExpiresAt || expiresAt
  };
}

/**
 * Verify caller still owns the active finalizationClaimId and extend lease expiry atomically.
 * Throws err with err.isClaimLost = true (409) if lease expired or another worker superseded it.
 */
async function assertAndRenewCheckoutFinalizationLease(
  intentId,
  claimId,
  { leaseMs = CHECKOUT_FINALIZATION_LEASE_MS, heartbeat = null } = {}
) {
  if (!intentId || !claimId) {
    const err = new Error("Missing exclusive finalization claim ownership identifier.");
    err.status = 409;
    err.code = "FINALIZATION_IN_PROGRESS";
    err.isClaimLost = true;
    throw err;
  }

  if (heartbeat && typeof heartbeat.isLost === "function" && heartbeat.isLost()) {
    const err = new Error(
      "Checkout finalization lease expired or was superseded during processing. Aborting safely."
    );
    err.status = 409;
    err.code = "FINALIZATION_IN_PROGRESS";
    err.isClaimLost = true;
    throw err;
  }

  const now = new Date();
  const expiresAt = new Date(now.getTime() + leaseMs);
  const renewed = await CheckoutIntent.findOneAndUpdate(
    {
      _id: intentId,
      finalizationClaimId: claimId,
      status: "paid_pending_finalization",
      finalizationClaimExpiresAt: { $gt: now }
    },
    {
      $set: {
        finalizationClaimExpiresAt: expiresAt
      }
    },
    { new: true }
  );

  if (!renewed) {
    const err = new Error(
      "Checkout finalization ownership was lost or lease expired before completion. Aborting safely."
    );
    err.status = 409;
    err.code = "FINALIZATION_IN_PROGRESS";
    err.isClaimLost = true;
    throw err;
  }

  return renewed;
}

/**
 * Periodic lease renewal heartbeat while order creation runs.
 */
function startCheckoutFinalizationHeartbeat(
  intentId,
  claimId,
  { leaseMs = CHECKOUT_FINALIZATION_LEASE_MS, intervalMs = CHECKOUT_FINALIZATION_HEARTBEAT_MS } = {}
) {
  let lost = false;
  let stopped = false;
  let paused = false;
  const period = Math.min(intervalMs, Math.max(25, Math.floor(leaseMs / 3)));

  const timer = setInterval(async () => {
    if (stopped || paused || lost || !intentId || !claimId) return;
    try {
      if (!canRunModelMethod(CheckoutIntent, "findOneAndUpdate")) return;
      const now = new Date();
      const doc = await CheckoutIntent.findOneAndUpdate(
        {
          _id: intentId,
          finalizationClaimId: claimId,
          status: "paid_pending_finalization",
          finalizationClaimExpiresAt: { $gt: now }
        },
        {
          $set: {
            finalizationClaimExpiresAt: new Date(now.getTime() + leaseMs)
          }
        },
        { new: true }
      );
      if (!doc) lost = true;
    } catch {
      // Pre/post ownership assertions verify authoritative DB state
    }
  }, period);

  if (typeof timer.unref === "function") timer.unref();

  return {
    pause() {
      paused = true;
    },
    resume() {
      if (!stopped) paused = false;
    },
    isPaused() {
      return paused;
    },
    stop() {
      stopped = true;
      paused = true;
      clearInterval(timer);
    },
    isLost() {
      return lost;
    }
  };
}

/**
 * Owner-checked transition to finalized, clearing claim fields.
 */
async function markCheckoutFinalizedWithClaim(
  intentId,
  claimId,
  { orderId, razorpayPaymentId = "" }
) {
  const cleanPayId = String(razorpayPaymentId || "").trim();
  return CheckoutIntent.updateOne(
    {
      _id: intentId,
      finalizationClaimId: claimId,
      status: "paid_pending_finalization"
    },
    {
      $set: {
        status: "finalized",
        orderId,
        ...(cleanPayId ? { razorpayPaymentId: cleanPayId } : {}),
        finalizationClaimId: "",
        finalizationClaimExpiresAt: null,
        lastError: ""
      }
    }
  );
}

/**
 * Owner-checked fallback transition (recovery_required or failed).
 * Never mutates an intent if claim ownership moved to another worker or finalized.
 */
async function markCheckoutRecoveryWithClaim(
  intentId,
  claimId,
  { status = "recovery_required", razorpayPaymentId = "", lastError = "" }
) {
  const cleanPayId = String(razorpayPaymentId || "").trim();
  return CheckoutIntent.updateOne(
    {
      _id: intentId,
      finalizationClaimId: claimId,
      status: "paid_pending_finalization"
    },
    {
      $set: {
        status,
        ...(cleanPayId ? { razorpayPaymentId: cleanPayId } : {}),
        finalizationClaimId: "",
        finalizationClaimExpiresAt: null,
        lastError
      }
    }
  );
}

function buildRecoveryKey({
  operation = "checkout_stock_rollback",
  orderId = "",
  razorpayOrderId = "",
  razorpayPaymentId = "",
  idempotencyKey = "",
  claimId = ""
} = {}) {
  if (orderId) {
    return `${operation}:${String(orderId).trim().toUpperCase()}`;
  }
  const ref = String(razorpayPaymentId || razorpayOrderId || idempotencyKey || "").trim();
  if (ref) {
    const scope = String(claimId || "").trim();
    return scope ? `checkout_rollback:${ref}:${scope}` : `checkout_rollback:${ref}`;
  }
  return "";
}

function isAmbiguousRollbackError(err) {
  if (!err) return false;
  const msg = String(err.message || "");
  return Boolean(
    err.isTimeout ||
      err.name === "MongoNetworkTimeoutError" ||
      err.name === "MongoNetworkError" ||
      /timeout|timed out|ETIMEDOUT|ECONNRESET|socket/i.test(msg)
  );
}

async function recordRollbackFailure({
  recoveryKey = "",
  operation,
  orderId = "",
  razorpayOrderId = "",
  razorpayPaymentId = "",
  idempotencyKey = "",
  items = [],
  couponCode = "",
  couponRestorationState = "none",
  couponLastError = "",
  primaryError = "",
  rollbackError = "Rollback operation failed."
}) {
  const effectiveRecoveryKey =
    recoveryKey ||
    buildRecoveryKey({
      operation,
      orderId,
      razorpayOrderId,
      razorpayPaymentId,
      idempotencyKey
    });

  const normalizedItems = (items || []).map((it) => ({
    id: it.id || it.productId || "",
    productId: it.productId || it.id || "",
    name: it.name || "",
    qty: Number(it.qty || 1),
    restorationState:
      it.restorationState === "restored" || it.restorationState === "ambiguous"
        ? it.restorationState
        : "pending",
    restoredAt: it.restorationState === "restored" ? it.restoredAt || new Date() : null,
    lastError: String(it.lastError || it.reason || "")
  }));

  const payload = {
    level: "error",
    event: "ROLLBACK_FAILURE",
    recoveryKey: effectiveRecoveryKey,
    operation,
    orderId,
    razorpayOrderId,
    razorpayPaymentId,
    idempotencyKey,
    couponCode,
    couponRestorationState,
    items: normalizedItems,
    primaryError: String(primaryError || ""),
    rollbackError: String(rollbackError || ""),
    timestamp: new Date().toISOString()
  };

  console.error(JSON.stringify(payload));

  try {
    const canUpsert =
      effectiveRecoveryKey && canRunModelMethod(RollbackFailure, "findOneAndUpdate");
    if (canUpsert) {
      if (canRunModelMethod(RollbackFailure, "findOne")) {
        const existingQ = RollbackFailure.findOne({ recoveryKey: effectiveRecoveryKey });
        const existingDoc = typeof existingQ?.lean === "function" ? await existingQ.lean() : await existingQ;
        if (existingDoc?.status === "resolved") {
          return;
        }
      }
      await RollbackFailure.findOneAndUpdate(
        { recoveryKey: effectiveRecoveryKey, status: { $ne: "resolved" } },
        {
          $set: {
            recoveryKey: effectiveRecoveryKey,
            operation,
            status: "pending_recovery",
            orderId,
            razorpayOrderId,
            razorpayPaymentId,
            idempotencyKey,
            items: normalizedItems,
            couponCode,
            couponRestorationState,
            couponLastError: String(couponLastError || ""),
            primaryError: payload.primaryError,
            rollbackError: payload.rollbackError,
            resolvedAt: null
          },
          $inc: { attempts: 1 }
        },
        { upsert: true, new: true }
      );
    } else if (canRunModelMethod(RollbackFailure, "create")) {
      await RollbackFailure.create({
        recoveryKey: effectiveRecoveryKey,
        operation,
        status: "pending_recovery",
        orderId,
        razorpayOrderId,
        razorpayPaymentId,
        idempotencyKey,
        items: normalizedItems,
        couponCode,
        couponRestorationState,
        couponLastError: String(couponLastError || ""),
        primaryError: payload.primaryError,
        rollbackError: payload.rollbackError
      });
    }
  } catch (persistErr) {
    console.error(
      JSON.stringify({
        level: "error",
        event: "ROLLBACK_FAILURE_PERSIST_ERROR",
        recoveryKey: effectiveRecoveryKey,
        operation,
        orderId,
        razorpayPaymentId,
        error: persistErr?.message || "Failed to persist RollbackFailure record",
        timestamp: new Date().toISOString()
      })
    );
  }
}

/**
 * Compute authoritative INR totals strictly from MongoDB Product & Coupon records
 * and validate aggregated variant/product stock without mutating inventory yet.
 * Never trusts client-supplied product prices.
 */
async function computeOrderPricingAndValidateStock({
  items = [],
  discountCode = "",
  shippingMethod = "standard",
  deliveryPincode = "",
  paymentMethod = "razorpay"
}) {
  if (!Array.isArray(items) || items.length === 0) {
    const err = new Error("Order must include at least one product item.");
    err.status = 400;
    throw err;
  }

  const resolvedItems = [];
  const productMap = new Map();
  const aggregatedQtyByProduct = new Map();
  let subtotal = 0;

  for (const item of items) {
    if (!item || typeof item !== "object") {
      const err = new Error("Malformed cart item payload.");
      err.status = 400;
      throw err;
    }

    const cleanProductId = String(item.productId || "").trim();
    if (!cleanProductId) {
      const err = new Error("Every cart item must include a valid productId.");
      err.status = 400;
      throw err;
    }

    const rawQty = item.qty !== undefined ? item.qty : item.quantity !== undefined ? item.quantity : 1;
    const numericQty = Number(rawQty);
    if (!Number.isFinite(numericQty) || Math.floor(numericQty) !== numericQty || numericQty < 1 || numericQty > 50) {
      const err = new Error(`Invalid quantity (${rawQty}) for product "${cleanProductId}". Quantity must be between 1 and 50.`);
      err.status = 400;
      throw err;
    }

    let dbProduct = productMap.get(cleanProductId);
    if (!dbProduct) {
      dbProduct = await Product.findOne({ id: cleanProductId });
      if (!dbProduct) {
        const err = new Error(`Product "${cleanProductId}" was not found or is no longer available.`);
        err.status = 400;
        throw err;
      }
      productMap.set(cleanProductId, dbProduct);
    }

    const unitPrice = Number(dbProduct.price);
    if (!Number.isFinite(unitPrice) || unitPrice < 0) {
      const err = new Error(`Product "${dbProduct.name || cleanProductId}" does not have a valid catalog price.`);
      err.status = 500;
      throw err;
    }

    let resolvedSize = String(item.size || "").trim();
    const availableSizes = Array.isArray(dbProduct.sizes) ? dbProduct.sizes.filter(Boolean) : [];
    if (availableSizes.length > 0) {
      if (resolvedSize) {
        const matchedSize = availableSizes.find(
          (s) => String(s).trim().toLowerCase() === resolvedSize.toLowerCase()
        );
        if (!matchedSize) {
          const err = new Error(`Size "${resolvedSize}" is unavailable for "${dbProduct.name}".`);
          err.status = 400;
          throw err;
        }
        resolvedSize = matchedSize;
      } else {
        resolvedSize = availableSizes.includes("L") ? "L" : availableSizes[0];
      }
    } else if (!resolvedSize) {
      resolvedSize = "L";
    }

    aggregatedQtyByProduct.set(
      cleanProductId,
      (aggregatedQtyByProduct.get(cleanProductId) || 0) + numericQty
    );

    subtotal += unitPrice * numericQty;
    resolvedItems.push({
      productId: dbProduct.id || cleanProductId,
      name: dbProduct.name,
      size: resolvedSize,
      qty: numericQty,
      price: unitPrice,
      image: dbProduct.primaryImage || item.image || ""
    });
  }

  // Validate aggregated inventory across duplicate SKU / multi-size cart lines
  const stockDeductions = [];
  for (const [productId, totalRequestedQty] of aggregatedQtyByProduct.entries()) {
    const dbProduct = productMap.get(productId);
    if (typeof dbProduct.stock === "number") {
      if (dbProduct.stock < totalRequestedQty) {
        const stockErr = new Error(
          dbProduct.stock === 0
            ? `"${dbProduct.name}" is currently sold out.`
            : `Only ${dbProduct.stock} unit(s) of "${dbProduct.name}" left in stock (${totalRequestedQty} requested).`
        );
        stockErr.status = 400;
        stockErr.isResourceShortage = true;
        throw stockErr;
      }
      stockDeductions.push({ id: dbProduct.id || productId, name: dbProduct.name, qty: totalRequestedQty });
    }
  }

  let appliedCode = "";
  let discountPercent = 0;
  let discountAmount = 0;
  let isFreeShippingCoupon = false;
  let couponDoc = null;

  if (discountCode && discountCode.trim()) {
    const cleanCode = discountCode.trim().toUpperCase();
    const coupon = await Coupon.findOne({ code: cleanCode, status: "Active" });
    if (coupon) {
      if (typeof coupon.maxUses === "number" && coupon.uses >= coupon.maxUses) {
        const couponErr = new Error("This coupon has reached its maximum usage limit.");
        couponErr.status = 400;
        couponErr.isResourceShortage = true;
        throw couponErr;
      }
      couponDoc = coupon;
      appliedCode = coupon.code;
      if (coupon.type === "shipping") {
        isFreeShippingCoupon = true;
      } else {
        discountPercent = coupon.discount;
        discountAmount = Math.round((subtotal * discountPercent) / 100);
      }
    }
  }

  const cleanShippingMethod = shippingMethod === "express" ? "express" : "standard";
  const shippingFee =
    cleanShippingMethod === "express" && subtotal < 1999 && !isFreeShippingCoupon ? 99 : 0;
  const total = Math.max(0, subtotal - discountAmount + shippingFee);

  // Check Shiprocket delivery serviceability & quote actual courier charge separately when active
  let courierQuote = {
    checked: false,
    serviceable: null,
    actualCourierCharge: null,
    courierName: "",
    etd: ""
  };

  const cleanPin = String(deliveryPincode || "").trim();
  if (cleanPin && !isValidIndianPincode(cleanPin)) {
    const pinErr = new Error("Please enter a valid 6-digit Indian delivery PIN code.");
    pinErr.status = 400;
    throw pinErr;
  }

  const srCfg = getShiprocketConfig();
  if (srCfg.active) {
    if (!cleanPin) {
      const pinErr = new Error("Delivery PIN code is required when Shiprocket shipping is enabled.");
      pinErr.status = 400;
      throw pinErr;
    }

    const storeSettings = await resolveStoreShippingSettings();
    const metrics = await computeOrderShipmentMetrics(resolvedItems, storeSettings);
    if (isValidIndianPincode(storeSettings.pickupPincode) && metrics.hasWeight) {
      const isCod = String(paymentMethod || "").toLowerCase() === "cod";
      const quote = await checkServiceability({
        pickupPostcode: storeSettings.pickupPincode,
        deliveryPostcode: cleanPin,
        weightKg: metrics.weightKg,
        cod: isCod ? 1 : 0
      });

      if (!quote.serviceable) {
        const unservErr = new Error(
          `Delivery is currently unavailable for PIN code ${cleanPin}. Please check another address.`
        );
        unservErr.status = 400;
        throw unservErr;
      }

      courierQuote = {
        checked: true,
        serviceable: true,
        actualCourierCharge: quote.actualBestCourierCharge,
        courierName: quote.recommendedCourier?.courierName || "",
        etd: quote.estimatedDelivery || ""
      };
    }
  }

  return {
    resolvedItems,
    stockDeductions,
    couponDoc,
    courierQuote,
    pricing: {
      subtotal,
      discountCode: appliedCode,
      discountPercent,
      discountAmount,
      shippingFee,
      shippingMethod: cleanShippingMethod,
      total,
      amountPaise: Math.round(total * 100)
    }
  };
}

/**
 * Check if a product's appliedRollbackKeys already records mutationKey to prevent
 * replaying an already-committed increment after ambiguous network timeouts.
 */
async function hasAppliedProductRollbackKey(productId, mutationKey) {
  if (!mutationKey || !canRunModelMethod(Product, "findOne")) return false;
  try {
    const q = Product.findOne({ id: productId });
    const doc = typeof q?.lean === "function" ? await q.lean() : await q;
    return Boolean(
      doc && Array.isArray(doc.appliedRollbackKeys) && doc.appliedRollbackKeys.includes(mutationKey)
    );
  } catch {
    return false;
  }
}

async function hasAppliedCouponRollbackKey(couponCode, mutationKey) {
  if (!mutationKey || !canRunModelMethod(Coupon, "findOne")) return null;
  try {
    const q = Coupon.findOne({ code: couponCode });
    const doc = typeof q?.lean === "function" ? await q.lean() : await q;
    if (!doc) return null;
    return {
      exists: true,
      uses: Number(doc.uses || 0),
      alreadyApplied: Boolean(
        Array.isArray(doc.appliedRollbackKeys) && doc.appliedRollbackKeys.includes(mutationKey)
      )
    };
  } catch {
    return null;
  }
}

/**
 * Check durable RollbackAppliedKey ledger to confirm whether mutationKey was already applied.
 */
async function getRollbackAppliedKeyRecord(mutationKey) {
  if (!mutationKey || !canRunModelMethod(RollbackAppliedKey, "findOne")) return null;
  try {
    const q = RollbackAppliedKey.findOne({ mutationKey });
    return typeof q?.lean === "function" ? await q.lean() : await q;
  } catch {
    return null;
  }
}

/**
 * Execute an atomic single-resource rollback mutation paired with a durable RollbackAppliedKey
 * ledger record inside a MongoDB replica-set transaction.
 * Fails closed when connected to a real non-transactional standalone DB.
 */
async function runTransactionalKeyedRollback({
  mutationKey,
  resourceType,
  resourceId,
  recoveryKey = "",
  orderId = "",
  delta,
  claimedBy = "",
  applyInSession
}) {
  if (supportsMongoTransactions()) {
    const session = await mongoose.startSession();
    let alreadyApplied = false;
    try {
      await session.withTransaction(async () => {
        const keyFilter = { mutationKey };
        const q = RollbackAppliedKey.findOne(keyFilter, null, { session });
        const existingKey = typeof q?.lean === "function" ? await q.lean() : await q;

        if (existingKey?.state === "applied") {
          alreadyApplied = true;
          return;
        }

        if (existingKey) {
          const reclaimed = await RollbackAppliedKey.findOneAndUpdate(
            { mutationKey, state: { $ne: "applied" } },
            {
              $set: {
                state: "applied",
                claimedBy,
                appliedAt: new Date()
              }
            },
            { new: true, session }
          );
          if (!reclaimed) {
            alreadyApplied = true;
            return;
          }
        } else {
          await RollbackAppliedKey.create(
            [
              {
                mutationKey,
                resourceType,
                resourceId,
                recoveryKey,
                orderId,
                delta,
                state: "applied",
                claimedBy,
                appliedAt: new Date()
              }
            ],
            { session }
          );
        }

        await applyInSession(session);
      });

      return { ok: true, alreadyApplied };
    } catch (txErr) {
      if (txErr?.code === 11000) {
        const winnerKey = await getRollbackAppliedKeyRecord(mutationKey);
        if (winnerKey?.state === "applied") {
          return { ok: true, alreadyApplied: true };
        }
      }
      throw txErr;
    } finally {
      await session.endSession();
    }
  }

  // Real connected standalone DB cannot atomically coordinate RollbackAppliedKey + Product/Coupon -> fail closed!
  if (mongoose.connection?.readyState === 1) {
    const txErr = new Error(
      "Rollback mutation requires MongoDB replica-set transactions for atomic deduplication (TRANSACTIONS_REQUIRED)."
    );
    txErr.status = 503;
    txErr.code = "TRANSACTIONS_REQUIRED";
    txErr.recoverable = true;
    throw txErr;
  }

  return null; // Unconnected unit-test harness fallback
}

/**
 * Atomically restore coupon usage once via RollbackAppliedKey transaction ledger
 * (and legacy appliedRollbackKeys check for Phase 5.6 compatibility).
 */
async function restoreCouponUsage(couponCode, context = {}) {
  const cleanCode = String(couponCode || "").trim().toUpperCase();
  if (!cleanCode) {
    return { ok: true, skipped: true, couponRestorationState: "none", error: "" };
  }

  const recoveryKey =
    context.recoveryKey ||
    buildRecoveryKey({
      operation: context.operation || "checkout_coupon_rollback",
      orderId: context.orderId || "",
      razorpayOrderId: context.razorpayOrderId || "",
      razorpayPaymentId: context.razorpayPaymentId || "",
      idempotencyKey: context.idempotencyKey || ""
    });
  const couponKey = recoveryKey ? `${recoveryKey}:coupon:${cleanCode}` : "";

  try {
    const preCheck = await hasAppliedCouponRollbackKey(cleanCode, couponKey);
    if (preCheck?.alreadyApplied) {
      return { ok: true, alreadyApplied: true, couponRestorationState: "restored", error: "" };
    }

    const ledgerKey = await getRollbackAppliedKeyRecord(couponKey);
    if (ledgerKey?.state === "applied") {
      return { ok: true, alreadyApplied: true, couponRestorationState: "restored", error: "" };
    }

    if (couponKey) {
      const txResult = await runTransactionalKeyedRollback({
        mutationKey: couponKey,
        resourceType: "coupon",
        resourceId: cleanCode,
        recoveryKey,
        orderId: context.orderId || "",
        delta: -1,
        claimedBy: context.reconciliationClaimId || "",
        applyInSession: async (session) => {
          const updatedCoupon = await Coupon.findOneAndUpdate(
            {
              code: cleanCode,
              uses: { $gt: 0 },
              appliedRollbackKeys: { $ne: couponKey }
            },
            { $inc: { uses: -1 } },
            { new: true, session }
          );
          if (!updatedCoupon) {
            const postCheck = await hasAppliedCouponRollbackKey(cleanCode, couponKey);
            if (postCheck?.alreadyApplied || (postCheck?.exists && postCheck.uses === 0)) {
              return;
            }
            throw new Error(`Coupon "${cleanCode}" was not matched for usage restoration.`);
          }
        }
      });

      if (txResult) {
        return {
          ok: true,
          alreadyApplied: Boolean(txResult.alreadyApplied),
          couponRestorationState: "restored",
          error: ""
        };
      }
    }

    const filter = {
      code: cleanCode,
      uses: { $gt: 0 },
      ...(couponKey ? { appliedRollbackKeys: { $ne: couponKey } } : {})
    };
    const update = {
      $inc: { uses: -1 },
      ...(couponKey ? { $addToSet: { appliedRollbackKeys: couponKey } } : {})
    };

    const res = await Coupon.updateOne(filter, update);
    if (res && typeof res.matchedCount === "number" && res.matchedCount === 0) {
      const postCheck = await hasAppliedCouponRollbackKey(cleanCode, couponKey);
      if (postCheck?.alreadyApplied || (postCheck?.exists && postCheck.uses === 0)) {
        return { ok: true, alreadyApplied: true, couponRestorationState: "restored", error: "" };
      }
      return {
        ok: false,
        couponRestorationState: "pending",
        error: `Coupon "${cleanCode}" was not matched for usage restoration.`
      };
    }

    return { ok: true, couponRestorationState: "restored", error: "" };
  } catch (err) {
    return {
      ok: false,
      couponRestorationState: isAmbiguousRollbackError(err) ? "ambiguous" : "pending",
      error: err?.message || "Failed to decrement coupon uses during rollback."
    };
  }
}

/**
 * Atomically restore product stock on failed order compensation or cancellation.
 * Prefers transactional RollbackAppliedKey ledger coordination while maintaining full
 * compatibility with Phase 5.6 appliedRollbackKeys records and unit mocks.
 */
async function restoreOrderStock(items = [], context = {}) {
  const aggregated = new Map();
  for (const item of items || []) {
    const productId = String(item?.id || item?.productId || "").trim();
    const qty = Math.max(1, parseInt(item?.qty || 1, 10));
    if (productId) {
      const existing = aggregated.get(productId) || { id: productId, name: item?.name || productId, qty: 0 };
      existing.qty += qty;
      aggregated.set(productId, existing);
    }
  }

  const alreadyRestoredIds = new Set(
    Array.isArray(context.alreadyRestoredIds) ? context.alreadyRestoredIds : []
  );
  const recoveryKey =
    context.recoveryKey ||
    buildRecoveryKey({
      operation: context.operation || "checkout_stock_rollback",
      orderId: context.orderId || "",
      razorpayOrderId: context.razorpayOrderId || "",
      razorpayPaymentId: context.razorpayPaymentId || "",
      idempotencyKey: context.idempotencyKey || ""
    });

  const restored = [];
  const failures = [];
  const itemOutcomes = [];

  for (const entry of aggregated.values()) {
    const mutationKey = recoveryKey ? `${recoveryKey}:item:${entry.id}` : "";

    if (alreadyRestoredIds.has(entry.id)) {
      const skippedOutcome = {
        ...entry,
        restorationState: "restored",
        alreadyApplied: true
      };
      restored.push(skippedOutcome);
      itemOutcomes.push(skippedOutcome);
      continue;
    }

    try {
      const alreadyAppliedLegacy = await hasAppliedProductRollbackKey(entry.id, mutationKey);
      if (alreadyAppliedLegacy) {
        const reconciledOutcome = {
          ...entry,
          restorationState: "restored",
          alreadyApplied: true
        };
        restored.push(reconciledOutcome);
        itemOutcomes.push(reconciledOutcome);
        continue;
      }

      const ledgerKey = await getRollbackAppliedKeyRecord(mutationKey);
      if (ledgerKey?.state === "applied") {
        const reconciledOutcome = {
          ...entry,
          restorationState: "restored",
          alreadyApplied: true
        };
        restored.push(reconciledOutcome);
        itemOutcomes.push(reconciledOutcome);
        continue;
      }

      if (mutationKey) {
        const txResult = await runTransactionalKeyedRollback({
          mutationKey,
          resourceType: "product",
          resourceId: entry.id,
          recoveryKey,
          orderId: context.orderId || "",
          delta: entry.qty,
          claimedBy: context.reconciliationClaimId || "",
          applyInSession: async (session) => {
            const updatedProd = await Product.findOneAndUpdate(
              { id: entry.id, appliedRollbackKeys: { $ne: mutationKey } },
              { $inc: { stock: entry.qty } },
              { new: true, session }
            );
            if (!updatedProd) {
              const appliedNow = await hasAppliedProductRollbackKey(entry.id, mutationKey);
              if (appliedNow) return;
              throw new Error(`Product "${entry.id}" not found during stock restoration.`);
            }
          }
        });

        if (txResult) {
          const okOutcome = {
            ...entry,
            restorationState: "restored",
            alreadyApplied: Boolean(txResult.alreadyApplied),
            restoredAt: new Date()
          };
          restored.push(okOutcome);
          itemOutcomes.push(okOutcome);
          continue;
        }
      }

      const res = await Product.updateOne(
        {
          id: entry.id,
          ...(mutationKey ? { appliedRollbackKeys: { $ne: mutationKey } } : {})
        },
        {
          $inc: { stock: entry.qty },
          ...(mutationKey ? { $addToSet: { appliedRollbackKeys: mutationKey } } : {})
        }
      );

      if (res && typeof res.matchedCount === "number" && res.matchedCount === 0) {
        const appliedNow = await hasAppliedProductRollbackKey(entry.id, mutationKey);
        if (appliedNow) {
          const reconciledOutcome = {
            ...entry,
            restorationState: "restored",
            alreadyApplied: true
          };
          restored.push(reconciledOutcome);
          itemOutcomes.push(reconciledOutcome);
          continue;
        }
        const reason = `Product "${entry.id}" not found during stock restoration.`;
        const failOutcome = { ...entry, restorationState: "pending", reason, lastError: reason };
        failures.push(failOutcome);
        itemOutcomes.push(failOutcome);
      } else {
        const okOutcome = { ...entry, restorationState: "restored", restoredAt: new Date() };
        restored.push(okOutcome);
        itemOutcomes.push(okOutcome);
      }
    } catch (err) {
      const reason = err?.message || "Database error restoring product stock.";
      const restorationState = isAmbiguousRollbackError(err) ? "ambiguous" : "pending";
      const failOutcome = { ...entry, restorationState, reason, lastError: reason };
      failures.push(failOutcome);
      itemOutcomes.push(failOutcome);
    }
  }

  if (failures.length > 0 && !context.skipRecordFailure) {
    await recordRollbackFailure({
      recoveryKey,
      operation: context.operation || "checkout_stock_rollback",
      orderId: context.orderId || "",
      razorpayOrderId: context.razorpayOrderId || "",
      razorpayPaymentId: context.razorpayPaymentId || "",
      idempotencyKey: context.idempotencyKey || "",
      items: itemOutcomes,
      couponCode: context.couponCode || "",
      couponRestorationState: context.couponRestorationState || "none",
      primaryError: context.primaryError || "",
      rollbackError: failures.map((f) => `${f.id}(+${f.qty}): ${f.reason}`).join("; ")
    });
  }

  return {
    ok: failures.length === 0,
    recoveryKey,
    restored,
    failures,
    itemOutcomes
  };
}

/**
 * Idempotent stock restoration for cancelled orders with per-item tracking
 * so partial multi-SKU failures never double-restore already succeeded items.
 */
async function restoreOrderStockForCancellation(orderDoc, context = {}) {
  if (!orderDoc || !orderDoc.id) {
    return { ok: false, failures: [{ reason: "Missing order document for stock restoration." }] };
  }
  if (orderDoc.inventoryRestored === true) {
    return { ok: true, alreadyRestored: true, restored: [], failures: [] };
  }

  const recoveryKey = buildRecoveryKey({
    operation: "order_cancel_stock_rollback",
    orderId: orderDoc.id
  });

  const result = await restoreOrderStock(orderDoc.items || [], {
    recoveryKey,
    operation: "order_cancel_stock_rollback",
    orderId: orderDoc.id,
    razorpayOrderId: orderDoc.razorpayOrderId || "",
    razorpayPaymentId: orderDoc.razorpayPaymentId || "",
    idempotencyKey: orderDoc.idempotencyKey || "",
    alreadyRestoredIds: orderDoc.restoredProductIds || [],
    primaryError: context.primaryError || "Order cancellation inventory restoration"
  });

  const errorMessages = result.failures.map((f) => `${f.id || "item"}: ${f.reason}`);
  const restoredIds = result.restored.map((r) => r.id).filter(Boolean);

  if (result.ok) {
    if (canRunModelMethod(Order, "updateOne")) {
      try {
        await Order.updateOne(
          { id: orderDoc.id },
          {
            $set: {
              inventoryRestored: true,
              rollbackStatus: "succeeded",
              rollbackErrors: []
            },
            ...(restoredIds.length > 0 ? { $addToSet: { restoredProductIds: { $each: restoredIds } } } : {})
          }
        );
      } catch (metaErr) {
        console.error(
          JSON.stringify({
            level: "error",
            event: "ORDER_RESTOCK_FLAG_UPDATE_FAILED",
            orderId: orderDoc.id,
            error: metaErr?.message || "Failed to set inventoryRestored=true",
            timestamp: new Date().toISOString()
          })
        );
      }
    }
    if (canRunModelMethod(RollbackFailure, "updateOne")) {
      await RollbackFailure.updateOne(
        { recoveryKey, status: "pending_recovery" },
        {
          $set: {
            status: "resolved",
            items: result.itemOutcomes,
            rollbackError: "",
            resolvedAt: new Date()
          }
        }
      ).catch(() => {});
    }
    return result;
  }

  if (canRunModelMethod(Order, "updateOne")) {
    try {
      await Order.updateOne(
        { id: orderDoc.id },
        {
          $set: {
            rollbackStatus: "failed",
            rollbackErrors: errorMessages
          },
          ...(restoredIds.length > 0 ? { $addToSet: { restoredProductIds: { $each: restoredIds } } } : {})
        }
      );
    } catch (metaErr) {
      console.error(
        JSON.stringify({
          level: "error",
          event: "ORDER_ROLLBACK_FAILURE_FLAG_ERROR",
          orderId: orderDoc.id,
          error: metaErr?.message || "Failed to set rollbackStatus=failed",
          timestamp: new Date().toISOString()
        })
      );
    }
  }

  return result;
}

/**
 * Verify caller still owns the reconciliation lease for this RollbackFailure record.
 */
async function assertReconciliationLease(recordId, claimId, leaseMs = RECONCILIATION_LEASE_MS) {
  const now = new Date();
  const doc = await RollbackFailure.findOneAndUpdate(
    {
      _id: recordId,
      reconciliationClaimId: claimId,
      status: "pending_recovery",
      reconciliationClaimExpiresAt: { $gt: now }
    },
    {
      $set: {
        reconciliationClaimExpiresAt: new Date(now.getTime() + leaseMs)
      }
    },
    { new: true }
  );
  if (!doc) {
    const err = new Error("Rollback reconciliation ownership lost or superseded by another worker.");
    err.status = 409;
    err.code = "RECONCILIATION_IN_PROGRESS";
    err.retryable = true;
    err.isReconcileLeaseLost = true;
    throw err;
  }
  return doc;
}

/**
 * Concurrency-safe, lease-fenced reconciliation for a persisted RollbackFailure record.
 * Atomically claims a pending_recovery lease before executing RollbackAppliedKey-guarded
 * mutations, prevents concurrent duplicate execution, and never reverts a resolved record.
 */
async function reconcileRollbackFailure(
  recoveryKeyOrId,
  { leaseMs = RECONCILIATION_LEASE_MS } = {}
) {
  const key = String(recoveryKeyOrId || "").trim();
  if (!key) {
    const err = new Error("Recovery identifier is required.");
    err.status = 400;
    throw err;
  }

  const now = new Date();
  const claimId = `reconcile_${now.getTime()}_${crypto.randomBytes(8).toString("hex")}`;
  const expiresAt = new Date(now.getTime() + leaseMs);
  const idOrs = [{ recoveryKey: key }, ...(/^[a-f0-9]{24}$/i.test(key) ? [{ _id: key }] : [])];

  const claimed = await RollbackFailure.findOneAndUpdate(
    {
      $and: [
        { $or: idOrs },
        { status: "pending_recovery" },
        {
          $or: [
            { reconciliationClaimId: "" },
            { reconciliationClaimId: { $exists: false } },
            { reconciliationClaimExpiresAt: { $lte: now } },
            { reconciliationClaimExpiresAt: null },
            { reconciliationClaimExpiresAt: { $exists: false } }
          ]
        }
      ]
    },
    {
      $set: {
        reconciliationClaimId: claimId,
        reconciliationClaimedAt: now,
        reconciliationClaimExpiresAt: expiresAt
      },
      $inc: { attempts: 1 }
    },
    { new: true }
  );

  if (!claimed) {
    const currentQ = RollbackFailure.findOne({ $or: idOrs });
    const current = typeof currentQ?.lean === "function" ? await currentQ.lean() : await currentQ;
    if (!current) {
      const err = new Error("Rollback failure record not found.");
      err.status = 404;
      throw err;
    }
    if (current.status === "resolved") {
      return { ok: true, alreadyResolved: true, resolved: true, record: current };
    }
    const err = new Error("Rollback reconciliation is already in progress under another worker.");
    err.status = 409;
    err.code = "RECONCILIATION_IN_PROGRESS";
    err.retryable = true;
    err.inProgress = true;
    throw err;
  }

  const record = typeof claimed.toObject === "function" ? claimed.toObject() : claimed;
  const effectiveKey =
    record.recoveryKey ||
    buildRecoveryKey({
      operation: record.operation,
      orderId: record.orderId,
      razorpayOrderId: record.razorpayOrderId,
      razorpayPaymentId: record.razorpayPaymentId,
      idempotencyKey: record.idempotencyKey
    });

  try {
    await assertReconciliationLease(record._id, claimId, leaseMs);

    const pendingItems = (record.items || []).filter((it) => it.restorationState !== "restored");
    const alreadyRestoredItems = (record.items || []).filter((it) => it.restorationState === "restored");

    const stockRes =
      pendingItems.length > 0
        ? await restoreOrderStock(pendingItems, {
            recoveryKey: effectiveKey,
            operation: record.operation,
            orderId: record.orderId,
            razorpayOrderId: record.razorpayOrderId,
            razorpayPaymentId: record.razorpayPaymentId,
            idempotencyKey: record.idempotencyKey,
            alreadyRestoredIds: alreadyRestoredItems.map((it) => it.id || it.productId).filter(Boolean),
            reconciliationClaimId: claimId,
            skipRecordFailure: true
          })
        : { ok: true, restored: [], failures: [], itemOutcomes: [] };

    await assertReconciliationLease(record._id, claimId, leaseMs);

    const mergedItems = [
      ...alreadyRestoredItems,
      ...(stockRes.itemOutcomes || [])
    ];

    let nextCouponState = record.couponRestorationState || (record.couponCode ? "pending" : "none");
    let nextCouponErr = "";
    if (record.couponCode && nextCouponState !== "restored") {
      const couponRes = await restoreCouponUsage(record.couponCode, {
        recoveryKey: effectiveKey,
        orderId: record.orderId,
        reconciliationClaimId: claimId
      });
      nextCouponState = couponRes.couponRestorationState;
      nextCouponErr = couponRes.error || "";
    }

    const allItemsRestored = mergedItems.every((it) => it.restorationState === "restored");
    const couponClear = !record.couponCode || nextCouponState === "restored" || nextCouponState === "none";
    const fullyResolved = allItemsRestored && couponClear;

    const combinedErrors = [
      ...(stockRes.failures || []).map((f) => `${f.id}(+${f.qty}): ${f.reason}`),
      ...(nextCouponErr ? [`coupon(${record.couponCode}): ${nextCouponErr}`] : [])
    ].join("; ");

    const updated = await RollbackFailure.findOneAndUpdate(
      {
        _id: record._id,
        reconciliationClaimId: claimId,
        status: "pending_recovery"
      },
      {
        $set: {
          items: mergedItems,
          couponRestorationState: nextCouponState,
          couponLastError: nextCouponErr,
          ...(nextCouponState === "restored" ? { couponRestoredAt: new Date() } : {}),
          status: fullyResolved ? "resolved" : "pending_recovery",
          rollbackError: fullyResolved ? "" : combinedErrors || record.rollbackError,
          reconciliationClaimId: "",
          reconciliationClaimExpiresAt: null,
          resolvedAt: fullyResolved ? new Date() : null
        }
      },
      { new: true }
    );

    if (!updated) {
      const currentAfter = await RollbackFailure.findOne({ _id: record._id });
      const curObj = typeof currentAfter?.lean === "function" ? await currentAfter.lean() : await currentAfter;
      if (curObj?.status === "resolved") {
        return { ok: true, alreadyResolved: true, resolved: true, record: curObj };
      }
      const lostErr = new Error("Rollback reconciliation lost ownership before saving completion state.");
      lostErr.status = 409;
      lostErr.code = "RECONCILIATION_IN_PROGRESS";
      lostErr.retryable = true;
      lostErr.isReconcileLeaseLost = true;
      throw lostErr;
    }

    if (fullyResolved && record.orderId && canRunModelMethod(Order, "updateOne")) {
      await Order.updateOne(
        { id: record.orderId },
        {
          $set: {
            inventoryRestored: true,
            rollbackStatus: "succeeded",
            rollbackErrors: []
          },
          ...(mergedItems.length > 0
            ? {
                $addToSet: {
                  restoredProductIds: {
                    $each: mergedItems.map((it) => it.id || it.productId).filter(Boolean)
                  }
                }
              }
            : {})
        }
      ).catch(() => {});
    }

    return {
      ok: fullyResolved,
      resolved: fullyResolved,
      record: updated,
      failures: stockRes.failures || [],
      couponError: nextCouponErr
    };
  } catch (err) {
    if (!err?.isReconcileLeaseLost) {
      await RollbackFailure.findOneAndUpdate(
        {
          _id: record._id,
          reconciliationClaimId: claimId,
          status: "pending_recovery"
        },
        {
          $set: {
            reconciliationClaimId: "",
            reconciliationClaimExpiresAt: null,
            rollbackError: err?.message || record.rollbackError
          }
        },
        { new: true }
      ).catch(() => {});
    }
    throw err;
  }
}

function generateOrderId() {
  return `VM-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
}

function timingSafeHexMatch(a, b) {
  if (!a || !b) return false;
  const bufA = Buffer.from(String(a).trim(), "utf8");
  const bufB = Buffer.from(String(b).trim(), "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Derive a short-lived, expiring HMAC-SHA256 tracking token scoped strictly to public
 * shipment tracking history for a single order (never grants cancellation or PII access).
 */
function signOrderTrackingToken(order, { ttlMs = TRACKING_TOKEN_TTL_MS, nowMs = Date.now() } = {}) {
  const orderId = String(order?.id || "").trim().toUpperCase();
  if (!orderId) return "";
  const safeTtlMs = Math.max(1000, Number(ttlMs) || TRACKING_TOKEN_TTL_MS);
  const expMs = Math.floor(Number(nowMs) + safeTtlMs);
  const emailSeed = String(order?.email || "").trim().toLowerCase();
  const sig = crypto
    .createHmac("sha256", getJwtSecret())
    .update(`order-tracking-v2|${orderId}|${emailSeed}|${expMs}`)
    .digest("hex");
  return `${expMs}.${sig}`;
}

function verifyOrderTrackingToken(order, candidateToken, { nowMs = Date.now() } = {}) {
  if (!order || typeof candidateToken !== "string") return false;
  const cleanToken = candidateToken.trim();
  const match = /^(\d+)\.([a-f0-9]{64})$/i.exec(cleanToken);
  if (!match) return false;

  const expMs = Number(match[1]);
  const providedSig = match[2].toLowerCase();
  if (!Number.isSafeInteger(expMs) || expMs <= Number(nowMs)) {
    return false;
  }

  const orderId = String(order?.id || "").trim().toUpperCase();
  if (!orderId) return false;
  const emailSeed = String(order?.email || "").trim().toLowerCase();
  const expectedSig = crypto
    .createHmac("sha256", getJwtSecret())
    .update(`order-tracking-v2|${orderId}|${emailSeed}|${expMs}`)
    .digest("hex");
  return timingSafeHexMatch(expectedSig, providedSig);
}

function aggregateStockDeductions(items = []) {
  const map = new Map();
  for (const item of items || []) {
    const id = String(item?.productId || item?.id || "").trim();
    if (!id) continue;
    const qty = Math.max(1, parseInt(item?.qty || 1, 10));
    const cur = map.get(id) || { id, name: item?.name || id, qty: 0 };
    cur.qty += qty;
    map.set(id, cur);
  }
  return Array.from(map.values());
}

/**
 * Atomically deduct inventory, increment coupon usage with limit guards, and persist Order.
 * Uses native MongoDB multi-document transactions on replica sets / mongos when available,
 * and falls back cleanly to single-document conditional findOneAndUpdate + persistent
 * RollbackFailure recovery on standalone instances or mocked test environments.
 */
async function finalizeVerifiedOrder({
  user = null,
  customer,
  email,
  phone = "",
  address,
  apartment = "",
  city,
  state = "Rajasthan",
  pincode = "302012",
  shippingMethod = "standard",
  discountCode = "",
  items = [],
  trustedIntent = null,
  finalizationClaimId = "",
  finalizationHeartbeat = null,
  leaseMs = CHECKOUT_FINALIZATION_LEASE_MS,
  paymentLabel = "Razorpay Online",
  paymentMethod = "razorpay",
  paymentStatus = "Paid",
  paymentId = "",
  razorpayOrderId = "",
  razorpayPaymentId = "",
  razorpaySignature = "",
  idempotencyKey = ""
}) {
  const cleanIdemKey = String(idempotencyKey || "").trim();
  const cleanRzpPayId = typeof razorpayPaymentId === "string" ? razorpayPaymentId.trim() : "";
  const cleanRzpOrderId =
    typeof razorpayOrderId === "string" && razorpayOrderId.trim()
      ? razorpayOrderId.trim()
      : String(trustedIntent?.razorpayOrderId || "").trim();
  const expectedUserId = user?._id
    ? String(user._id)
    : user
      ? String(user)
      : trustedIntent?.user
        ? String(trustedIntent.user)
        : "";
  const expectedEmail =
    typeof email === "string" && email.trim()
      ? email.trim().toLowerCase()
      : String(trustedIntent?.customerSnapshot?.email || "").trim().toLowerCase();
  const expectedIntentOrderId = trustedIntent?.orderId ? String(trustedIntent.orderId).trim() : "";
  const rzpPayOrderFilter = buildRazorpayPaymentIdFilter(cleanRzpPayId);

  const doesOrderMatchCheckoutIdentity = (candidate) => {
    if (!candidate) return false;
    const candPayId = String(candidate.razorpayPaymentId || "").trim();
    const candRzpOrderId = String(candidate.razorpayOrderId || "").trim();
    const candUserId = candidate.user ? String(candidate.user) : "";
    const candEmail = String(candidate.email || "").trim().toLowerCase();

    if (cleanRzpPayId) {
      if (candPayId !== cleanRzpPayId) return false;
    } else if (candPayId) {
      return false;
    }

    if (cleanRzpOrderId) {
      if (candRzpOrderId !== cleanRzpOrderId) return false;
    } else if (candRzpOrderId) {
      return false;
    }

    if (expectedIntentOrderId && candidate.id !== expectedIntentOrderId) {
      return false;
    }

    // Authenticated orders (non-empty candidate.user) must always match the expected caller/intent user;
    // unauthenticated/guest callers cannot claim an authenticated order by payment or idempotencyKey.
    if (candUserId && candUserId !== expectedUserId) {
      return false;
    }

    // On non-Razorpay idempotencyKey-only flows, require symmetric user parity (blocking auth caller -> guest/legacy order)
    // and email parity when available.
    if (!cleanRzpPayId && !cleanRzpOrderId) {
      if (expectedUserId !== candUserId) return false;
      if (expectedEmail && candEmail && candEmail !== expectedEmail) return false;
    }

    return true;
  };

  if (rzpPayOrderFilter) {
    const existingByPay = await Order.findOne(rzpPayOrderFilter).lean();
    if (existingByPay) {
      if (!doesOrderMatchCheckoutIdentity(existingByPay)) {
        const payConflictErr = new Error(
          "Payment identifier is already associated with a different checkout order."
        );
        payConflictErr.status = 409;
        payConflictErr.code = "PAYMENT_IDENTITY_CONFLICT";
        throw payConflictErr;
      }
      return attachFinalizationMeta(existingByPay, { created: false, idempotent: true });
    }
  }

  if (cleanIdemKey) {
    const existingByIdem = await Order.findOne({ idempotencyKey: cleanIdemKey }).lean();
    if (existingByIdem) {
      if (!doesOrderMatchCheckoutIdentity(existingByIdem)) {
        const idemConflictErr = new Error(
          "Idempotency key is already associated with a different order or payment."
        );
        idemConflictErr.status = 409;
        idemConflictErr.code = "IDEMPOTENCY_KEY_CONFLICT";
        throw idemConflictErr;
      }
      return attachFinalizationMeta(existingByIdem, { created: false, idempotent: true });
    }
  }

  const activeClaimId = String(
    finalizationClaimId || trustedIntent?.finalizationClaimId || ""
  ).trim();
  const claimedIntentId = trustedIntent?._id || null;
  const ensureStillOwnsClaim = async () => {
    if (claimedIntentId && activeClaimId) {
      await assertAndRenewCheckoutFinalizationLease(claimedIntentId, activeClaimId, {
        leaseMs,
        heartbeat: finalizationHeartbeat
      });
    }
  };

  await ensureStillOwnsClaim();

  const findExistingWinningOrder = async () => {
    if (rzpPayOrderFilter) {
      const byPay = await Order.findOne(rzpPayOrderFilter).lean();
      if (byPay) {
        return doesOrderMatchCheckoutIdentity(byPay) ? byPay : null;
      }
    }
    if (cleanIdemKey) {
      const byIdem = await Order.findOne({ idempotencyKey: cleanIdemKey }).lean();
      if (byIdem) {
        return doesOrderMatchCheckoutIdentity(byIdem) ? byIdem : null;
      }
    }
    return null;
  };

  let resolvedItems;
  let stockDeductions;
  let couponCodeToRedeem = "";
  let courierQuote;
  let pricing;

  if (trustedIntent && Array.isArray(trustedIntent.items) && trustedIntent.pricing) {
    resolvedItems = trustedIntent.items;
    stockDeductions = aggregateStockDeductions(resolvedItems);
    pricing = trustedIntent.pricing;
    couponCodeToRedeem = String(pricing.discountCode || "").trim().toUpperCase();
    courierQuote = trustedIntent.courierQuote || { etd: "", courierName: "", actualCourierCharge: null };
  } else {
    let computed;
    try {
      computed = await computeOrderPricingAndValidateStock({
        items,
        discountCode,
        shippingMethod,
        deliveryPincode: pincode,
        paymentMethod
      });
    } catch (preValidateErr) {
      if (preValidateErr?.isResourceShortage === true) {
        const winner = await findExistingWinningOrder();
        if (winner) {
          return attachFinalizationMeta(winner, { created: false, idempotent: true });
        }
      }
      throw preValidateErr;
    }
    resolvedItems = computed.resolvedItems;
    stockDeductions = computed.stockDeductions;
    couponCodeToRedeem = computed.couponDoc ? computed.couponDoc.code : "";
    courierQuote = computed.courierQuote;
    pricing = computed.pricing;
  }

  const fullAddress = apartment ? `${address}, ${apartment}` : address;

  const buildOrderPayload = (orderId) => ({
    id: orderId,
    user: user ? (user._id || user) : null,
    customer: customer.trim(),
    email: email.trim().toLowerCase(),
    phone,
    city: state ? `${city}, ${state}` : city,
    state: state || "Rajasthan",
    pincode: pincode || "302012",
    address: `${fullAddress}, ${city}${state ? `, ${state}` : ""}${pincode ? ` - ${pincode}` : ""}`,
    apartment,
    date: "Just now",
    items: resolvedItems,
    subtotal: pricing.subtotal,
    discountCode: pricing.discountCode,
    discountPercent: pricing.discountPercent,
    discountAmount: pricing.discountAmount,
    shipping: pricing.shippingFee,
    shippingMethod: pricing.shippingMethod,
    total: pricing.total,
    payment: paymentLabel,
    paymentMethod,
    paymentStatus,
    paymentId: paymentId || razorpayPaymentId || `PAY-VM-${Date.now().toString().slice(-6)}`,
    razorpayOrderId,
    razorpayPaymentId: cleanRzpPayId,
    razorpaySignature,
    ...(cleanIdemKey ? { idempotencyKey: cleanIdemKey } : {}),
    awb: "",
    estimatedDelivery: courierQuote?.etd || "",
    status: "Processing",
    shipmentStatus: "Not Created",
    shiprocket: {
      actualCourierCharge:
        courierQuote?.actualCourierCharge !== undefined ? courierQuote.actualCourierCharge : null,
      courierName: courierQuote?.courierName || "",
      etd: courierQuote?.etd || ""
    }
  });

  // Path A: Native MongoDB ACID multi-document transaction on replica set / mongos
  if (supportsMongoTransactions()) {
    // Pause background heartbeat so external lease writes never contend (WriteConflict) with session transaction
    if (finalizationHeartbeat && typeof finalizationHeartbeat.pause === "function") {
      finalizationHeartbeat.pause();
    }

    try {
      for (let txAttempt = 0; txAttempt < 3; txAttempt++) {
        const session = await mongoose.startSession();
        let createdOrder = null;
        try {
          await session.withTransaction(async () => {
            if (claimedIntentId && activeClaimId) {
              const ownerFilter = {
                _id: claimedIntentId,
                finalizationClaimId: activeClaimId,
                status: "paid_pending_finalization",
                finalizationClaimExpiresAt: { $gt: new Date() }
              };
              const txOwnerQ = CheckoutIntent.findOne(ownerFilter, null, { session });
              const txOwned = typeof txOwnerQ?.lean === "function" ? await txOwnerQ.lean() : await txOwnerQ;
              if (!txOwned) {
                const lostErr = new Error(
                  "Checkout finalization claim ownership was lost before transaction execution."
                );
                lostErr.status = 409;
                lostErr.code = "FINALIZATION_IN_PROGRESS";
                lostErr.isClaimLost = true;
                throw lostErr;
              }
            }

            for (const entry of stockDeductions) {
              const updatedProd = await Product.findOneAndUpdate(
                { id: entry.id, stock: { $gte: entry.qty } },
                { $inc: { stock: -entry.qty } },
                { new: true, session }
              );
              if (!updatedProd) {
                const stockErr = new Error(
                  `"${entry.name}" no longer has sufficient stock (${entry.qty} requested).`
                );
                stockErr.status = 400;
                stockErr.isResourceShortage = true;
                throw stockErr;
              }
            }

            if (couponCodeToRedeem) {
              const updatedCoupon = await Coupon.findOneAndUpdate(
                {
                  code: couponCodeToRedeem,
                  status: "Active",
                  $or: [
                    { maxUses: null },
                    { maxUses: { $exists: false } },
                    { $expr: { $lt: ["$uses", "$maxUses"] } }
                  ]
                },
                { $inc: { uses: 1 } },
                { new: true, session }
              );
              if (!updatedCoupon) {
                const couponErr = new Error("Applied coupon is inactive or has reached its usage limit.");
                couponErr.status = 400;
                couponErr.isResourceShortage = true;
                throw couponErr;
              }
            }

            const [orderDoc] = await Order.create([buildOrderPayload(generateOrderId())], { session });
            createdOrder = orderDoc.toObject();

            if (claimedIntentId && activeClaimId) {
              const txClaimed = await CheckoutIntent.findOneAndUpdate(
                {
                  _id: claimedIntentId,
                  finalizationClaimId: activeClaimId,
                  status: "paid_pending_finalization",
                  finalizationClaimExpiresAt: { $gt: new Date() }
                },
                {
                  $set: {
                    status: "finalized",
                    orderId: createdOrder.id,
                    ...(cleanRzpPayId ? { razorpayPaymentId: cleanRzpPayId } : {}),
                    finalizationClaimId: "",
                    finalizationClaimExpiresAt: null,
                    lastError: ""
                  }
                },
                { new: true, session }
              );
              if (!txClaimed) {
                const lostErr = new Error(
                  "Checkout finalization claim ownership was lost before transaction commit."
                );
                lostErr.status = 409;
                lostErr.code = "FINALIZATION_IN_PROGRESS";
                lostErr.isClaimLost = true;
                throw lostErr;
              }
            }
          });

          if (createdOrder) {
            return attachFinalizationMeta(createdOrder, {
              created: true,
              finalizedInTransaction: Boolean(claimedIntentId && activeClaimId),
              claimId: activeClaimId
            });
          }
        } catch (txErr) {
          const isDuplicate = txErr?.code === 11000;
          const isPaymentDuplicate = Boolean(
            isDuplicate && (txErr?.keyPattern?.razorpayPaymentId || txErr?.keyPattern?.idempotencyKey)
          );
          const isIdCollisionOnly = Boolean(
            isDuplicate &&
              !isPaymentDuplicate &&
              (txErr?.keyPattern?.id || /index:\s*id_/i.test(String(txErr?.message || "")))
          );

          if (isIdCollisionOnly && txAttempt < 2) {
            // Transaction aborted and rolled back all stock/coupon mutations; retry only with a new generated Order.id
            continue;
          }

          if ((isDuplicate || txErr?.isResourceShortage === true) && (cleanIdemKey || rzpPayOrderFilter) && !isIdCollisionOnly) {
            const winner = await findExistingWinningOrder();
            if (winner) {
              return attachFinalizationMeta(winner, { created: false, idempotent: true });
            }
            if (isDuplicate && txErr?.keyPattern?.idempotencyKey && !txErr?.keyPattern?.razorpayPaymentId) {
              const idemConflictErr = new Error(
                "Idempotency key is already associated with a different order or payment."
              );
              idemConflictErr.status = 409;
              idemConflictErr.code = "IDEMPOTENCY_KEY_CONFLICT";
              throw idemConflictErr;
            }
          }
          throw txErr;
        } finally {
          await session.endSession();
        }
      }

      const idAllocErr = new Error("Failed to allocate unique order identifier during transaction.");
      idAllocErr.status = 500;
      throw idAllocErr;
    } finally {
      if (finalizationHeartbeat && typeof finalizationHeartbeat.resume === "function") {
        finalizationHeartbeat.resume();
      }
    }
  }

  // Standalone MongoDB cannot guarantee cross-collection lease fencing between Product/Coupon and CheckoutIntent.
  // Fail closed when connected to a real non-transactional MongoDB instance unless explicitly allowed for non-prod dev.
  if (isConnectedStandaloneMongo() && !isUnsafeStandaloneFallbackAllowed()) {
    const txRequiredErr = new Error(
      "Order finalization requires MongoDB replica-set transactions to guarantee atomic inventory and payment consistency. Payment remains safely recoverable."
    );
    txRequiredErr.status = 503;
    txRequiredErr.code = "TRANSACTIONS_REQUIRED";
    txRequiredErr.recoverable = true;
    throw txRequiredErr;
  }

  // Path B: Test-harness / explicit non-prod single-node fallback with per-step claim checks & idempotent compensation
  const completedDeductions = [];
  const rollbackScopeId = activeClaimId || `att_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`;
  const rollbackContext = {
    recoveryKey: buildRecoveryKey({
      operation: "checkout_compensation_rollback",
      razorpayOrderId,
      razorpayPaymentId: cleanRzpPayId,
      idempotencyKey: cleanIdemKey,
      claimId: rollbackScopeId
    }),
    razorpayOrderId,
    razorpayPaymentId: cleanRzpPayId,
    idempotencyKey: cleanIdemKey
  };

  try {
    for (const entry of stockDeductions) {
      await ensureStillOwnsClaim();
      const updatedProd = await Product.findOneAndUpdate(
        { id: entry.id, stock: { $gte: entry.qty } },
        { $inc: { stock: -entry.qty } },
        { new: true }
      );
      if (!updatedProd) {
        const stockErr = new Error(
          `"${entry.name}" no longer has sufficient stock (${entry.qty} requested).`
        );
        stockErr.status = 400;
        stockErr.isResourceShortage = true;
        throw stockErr;
      }
      completedDeductions.push({ id: entry.id, name: entry.name, qty: entry.qty });
    }
  } catch (stockErr) {
    let stockRollbackOk = true;
    if (completedDeductions.length > 0) {
      const stockRbRes = await restoreOrderStock(completedDeductions, {
        ...rollbackContext,
        operation: "checkout_stock_rollback",
        primaryError: stockErr?.message || "Partial stock deduction failure"
      });
      stockRollbackOk = stockRbRes?.ok !== false;
    }
    if (stockErr?.isResourceShortage === true && stockRollbackOk) {
      const winner = await findExistingWinningOrder();
      if (winner) {
        return attachFinalizationMeta(winner, { created: false, idempotent: true });
      }
    }
    throw stockErr;
  }

  let couponIncrementedCode = "";
  if (couponCodeToRedeem) {
    try {
      await ensureStillOwnsClaim();
    } catch (claimErr) {
      if (completedDeductions.length > 0) {
        await restoreOrderStock(completedDeductions, {
          ...rollbackContext,
          operation: "checkout_stock_rollback",
          primaryError: claimErr?.message || "Finalization claim lost before coupon update."
        });
      }
      throw claimErr;
    }

    const updatedCoupon = await Coupon.findOneAndUpdate(
      {
        code: couponCodeToRedeem,
        status: "Active",
        $or: [
          { maxUses: null },
          { maxUses: { $exists: false } },
          { $expr: { $lt: ["$uses", "$maxUses"] } }
        ]
      },
      { $inc: { uses: 1 } },
      { new: true }
    );
    if (!updatedCoupon) {
      const couponStockRbRes =
        completedDeductions.length > 0
          ? await restoreOrderStock(completedDeductions, {
              ...rollbackContext,
              operation: "checkout_stock_rollback",
              primaryError: "Coupon usage limit or inactive failure after stock deduction"
            })
          : { ok: true };
      const couponErr = new Error("Applied coupon is inactive or has reached its usage limit.");
      couponErr.status = 400;
      couponErr.isResourceShortage = true;
      if (couponStockRbRes?.ok !== false) {
        const winner = await findExistingWinningOrder();
        if (winner) {
          return attachFinalizationMeta(winner, { created: false, idempotent: true });
        }
      }
      throw couponErr;
    }
    couponIncrementedCode = couponCodeToRedeem;
  }

  const rollbackInventoryAndCoupon = async (primaryErrorMessage = "") => {
    const stockRes =
      completedDeductions.length > 0
        ? await restoreOrderStock(completedDeductions, {
            ...rollbackContext,
            operation: "checkout_stock_rollback",
            couponCode: couponIncrementedCode,
            skipRecordFailure: true,
            primaryError: primaryErrorMessage
          })
        : { ok: true, restored: [], failures: [], itemOutcomes: [] };

    let couponRes = { ok: true, couponRestorationState: couponIncrementedCode ? "restored" : "none", error: "" };
    if (couponIncrementedCode) {
      couponRes = await restoreCouponUsage(couponIncrementedCode, {
        recoveryKey: rollbackContext.recoveryKey
      });
    }

    const ok = stockRes.ok && couponRes.ok;
    if (!ok) {
      const combinedError = [
        ...(stockRes.failures || []).map((f) => `${f.id}(+${f.qty}): ${f.reason}`),
        ...(couponRes.error ? [`coupon(${couponIncrementedCode}): ${couponRes.error}`] : [])
      ].join("; ");

      await recordRollbackFailure({
        recoveryKey: rollbackContext.recoveryKey,
        operation: couponIncrementedCode && stockRes.failures.length === 0
          ? "checkout_coupon_rollback"
          : "checkout_compensation_rollback",
        razorpayOrderId,
        razorpayPaymentId: cleanRzpPayId,
        idempotencyKey: cleanIdemKey,
        items: stockRes.itemOutcomes || [],
        couponCode: couponIncrementedCode,
        couponRestorationState: couponRes.couponRestorationState,
        couponLastError: couponRes.error || "",
        primaryError: primaryErrorMessage,
        rollbackError: combinedError || "Checkout compensation rollback failed."
      });
    }

    return {
      ok,
      recoveryKey: rollbackContext.recoveryKey,
      stockFailures: stockRes.failures,
      couponRollbackError: couponRes.error
    };
  };

  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      await ensureStillOwnsClaim();
    } catch (claimErr) {
      await rollbackInventoryAndCoupon(claimErr?.message || "Finalization claim lost before order creation.");
      throw claimErr;
    }
    const orderId = generateOrderId();
    try {
      const order = await Order.create(buildOrderPayload(orderId));
      return attachFinalizationMeta(order.toObject(), {
        created: true,
        finalizedInTransaction: false
      });
    } catch (err) {
      const isDuplicate = err?.code === 11000;
      const isIdCollisionOnly =
        isDuplicate &&
        (err?.keyPattern?.id || /index:\s*id_/i.test(String(err?.message || ""))) &&
        !err?.keyPattern?.idempotencyKey &&
        !err?.keyPattern?.razorpayPaymentId;

      if (isIdCollisionOnly && attempt < 2) {
        continue;
      }

      const rollbackRes = await rollbackInventoryAndCoupon(err?.message || "Order persistence failed.");
      if (!rollbackRes.ok) {
        err.rollbackFailed = true;
        err.rollbackDetails = rollbackRes;
      }

      if (isDuplicate && (cleanIdemKey || rzpPayOrderFilter) && !isIdCollisionOnly && rollbackRes.ok) {
        const winner = await findExistingWinningOrder();
        if (winner) {
          return attachFinalizationMeta(winner, { created: false, idempotent: true });
        }
        if (err?.keyPattern?.idempotencyKey && !err?.keyPattern?.razorpayPaymentId) {
          const idemConflictErr = new Error(
            "Idempotency key is already associated with a different order or payment."
          );
          idemConflictErr.status = 409;
          idemConflictErr.code = "IDEMPOTENCY_KEY_CONFLICT";
          throw idemConflictErr;
        }
      }

      throw err;
    }
  }

  await rollbackInventoryAndCoupon("Failed to allocate unique order identifier.");
  throw new Error("Failed to allocate unique order identifier.");
}

/**
 * Build a partial-index-compatible Order filter matching razorpayPaymentId_partial_unique_v1:
 * { razorpayPaymentId: { $type: "string", $gt: "" } }.
 * Returns null for empty strings, whitespace, null, undefined, or non-string values.
 */
function buildRazorpayPaymentIdFilter(paymentId) {
  if (typeof paymentId !== "string") {
    return null;
  }
  const clean = paymentId.trim();
  if (!clean) {
    return null;
  }
  return {
    razorpayPaymentId: {
      $type: "string",
      $gt: "",
      $eq: clean
    }
  };
}

module.exports = {
  CHECKOUT_FINALIZATION_LEASE_MS,
  CHECKOUT_FINALIZATION_HEARTBEAT_MS,
  RECONCILIATION_LEASE_MS,
  TRACKING_TOKEN_TTL_MS,
  signOrderTrackingToken,
  verifyOrderTrackingToken,
  buildRazorpayPaymentIdFilter,
  supportsMongoTransactions,
  isConnectedStandaloneMongo,
  isUnsafeStandaloneFallbackAllowed,
  sendSafeRouteError,
  isCheckoutFinalizationLeaseExpired,
  acquireCheckoutFinalizationLease,
  assertAndRenewCheckoutFinalizationLease,
  startCheckoutFinalizationHeartbeat,
  markCheckoutFinalizedWithClaim,
  markCheckoutRecoveryWithClaim,
  computeOrderPricingAndValidateStock,
  finalizeVerifiedOrder,
  restoreOrderStock,
  restoreCouponUsage,
  restoreOrderStockForCancellation,
  reconcileRollbackFailure,
  assertReconciliationLease,
  recordRollbackFailure,
  buildRecoveryKey
};
