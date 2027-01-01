const crypto = require("node:crypto");
const mongoose = require("mongoose");
const Order = require("../models/Order");
const Product = require("../models/Product");
const StoreConfig = require("../models/StoreConfig");
const { DEFAULT_STORE_SETTINGS } = require("./seedDefaults");
const {
  getShiprocketConfig,
  isValidIndianPincode,
  trackByAwb,
  reconcileShiprocketState
} = require("../config/shiprocket");

// Worst-case GET with cold auth + 401 re-auth + transient retry = 5 * 15s = 75s (POST has no retry = 60s).
// Set 90s base lease + 25s heartbeat renewal + pre/post-call owner verification.
const SHIPROCKET_LOCK_LEASE_MS = 90 * 1000;
const SHIPROCKET_HEARTBEAT_INTERVAL_MS = 25 * 1000;
const AMBIGUOUS_STATES = ["in_progress", "ambiguous_timeout", "local_save_failed"];

function isLeaseExpired(lock) {
  if (!lock || !lock.bookingLockKey) return true;
  if (!lock.lockExpiresAt) return true; // Historical null-expiry locks are treated as expired/recoverable
  return new Date(lock.lockExpiresAt).getTime() <= Date.now();
}

function buildLockAvailableOrExpiredFilter(now) {
  return [
    { "shiprocket.bookingLockKey": "" },
    { "shiprocket.bookingLockKey": { $exists: false } },
    { "shiprocket.lockExpiresAt": { $lte: now } },
    { "shiprocket.lockExpiresAt": null },
    { "shiprocket.lockExpiresAt": { $exists: false } }
  ];
}

/**
 * Acquire a durable, time-bounded Shiprocket operation lease on an Order.
 * Atomically persists operation metadata and operationState="in_progress" on fresh locks,
 * recovers expired or historical null-expiry locks, and never overwrites an existing
 * pending/ambiguous operation before reconciliation runs.
 */
async function acquireShiprocketLock(orderId, operation, { leaseMs = SHIPROCKET_LOCK_LEASE_MS } = {}) {
  const now = new Date();
  const expiresAt = new Date(now.getTime() + leaseMs);
  const lockKey = `${operation}-${now.getTime()}-${crypto.randomBytes(4).toString("hex")}`;
  const freeOrExpired = buildLockAvailableOrExpiredFilter(now);

  // Check if recovering a historical null-expiry lock so reconciliation runs before mutation
  let priorDoc = null;
  const canReadOne =
    mongoose.connection?.readyState === 1 ||
    (typeof Order.findOne === "function" && Order.findOne !== mongoose.Model.findOne);
  if (canReadOne) {
    try {
      const q = Order.findOne({ id: orderId });
      priorDoc = typeof q?.lean === "function" ? await q.lean() : await q;
    } catch {
      priorDoc = null;
    }
  }
  const priorSr = priorDoc?.shiprocket || {};
  const isCancelOp = ["cancel", "order_cancel"].includes(operation);
  if (
    !isCancelOp &&
    (priorDoc?.status === "Cancelled" ||
      priorDoc?.status === "Delivered" ||
      priorDoc?.shipmentStatus === "Cancelled" ||
      priorDoc?.shipmentStatus === "Delivered")
  ) {
    return null;
  }
  const recoveredHistoricalNullLock = Boolean(priorSr.bookingLockKey && !priorSr.lockExpiresAt);

  const nonCancelFilter = isCancelOp
    ? {}
    : {
        status: { $nin: ["Cancelled", "Delivered"] },
        shipmentStatus: { $nin: ["Cancelled", "Delivered"] }
      };

  // Case 1: Fresh acquisition (no pre-existing pending/ambiguous operation)
  const freshLocked = await Order.findOneAndUpdate(
    {
      id: orderId,
      ...nonCancelFilter,
      $and: [
        { $or: freeOrExpired },
        {
          $or: [
            { "shiprocket.pendingOperation": "" },
            { "shiprocket.pendingOperation": { $exists: false } }
          ]
        },
        {
          $or: [
            { "shiprocket.operationState": { $nin: AMBIGUOUS_STATES } },
            { "shiprocket.operationState": { $exists: false } }
          ]
        }
      ]
    },
    {
      $set: {
        "shiprocket.bookingLockKey": lockKey,
        "shiprocket.lockOperation": operation,
        "shiprocket.lockAcquiredAt": now,
        "shiprocket.lockExpiresAt": expiresAt,
        "shiprocket.operationState": "in_progress",
        "shiprocket.pendingOperation": priorSr.pendingOperation || (recoveredHistoricalNullLock ? (priorSr.lockOperation || operation) : operation)
      }
    },
    { new: true }
  );

  if (freshLocked) {
    return {
      locked: freshLocked,
      lockKey,
      hasPriorPending: recoveredHistoricalNullLock
    };
  }

  // Case 2: Reclaiming an expired/free lock that already has a pending/ambiguous operation.
  // Preserves existing pendingOperation & operationState so reconciliation checks provider first.
  const recoveryLocked = await Order.findOneAndUpdate(
    {
      id: orderId,
      ...nonCancelFilter,
      $or: freeOrExpired
    },
    {
      $set: {
        "shiprocket.bookingLockKey": lockKey,
        "shiprocket.lockOperation": operation,
        "shiprocket.lockAcquiredAt": now,
        "shiprocket.lockExpiresAt": expiresAt
      }
    },
    { new: true }
  );

  if (!recoveryLocked) return null;

  return {
    locked: recoveryLocked,
    lockKey,
    hasPriorPending: true
  };
}

/**
 * Verify this worker still owns the exact lockKey and renew lease expiry atomically
 * before issuing an external Shiprocket mutation.
 */
async function assertAndRenewShiprocketLease(
  orderId,
  lockKey,
  pendingOperation = "",
  { leaseMs = SHIPROCKET_LOCK_LEASE_MS, extraSet = {} } = {}
) {
  if (!orderId || !lockKey) {
    const err = new Error("Missing Shiprocket lock ownership key.");
    err.statusCode = 409;
    err.isLeaseLost = true;
    throw err;
  }

  const now = new Date();
  const expiresAt = new Date(now.getTime() + leaseMs);
  const updateSet = {
    ...extraSet,
    "shiprocket.lockExpiresAt": expiresAt
  };
  if (pendingOperation) {
    updateSet["shiprocket.operationState"] = "in_progress";
    updateSet["shiprocket.pendingOperation"] = pendingOperation;
  }

  const renewed = await Order.findOneAndUpdate(
    { id: orderId, "shiprocket.bookingLockKey": lockKey },
    { $set: updateSet },
    { new: true }
  );

  if (!renewed) {
    const err = new Error(
      "Shiprocket operation lock was lost or superseded by a newer worker. Aborting to prevent duplicate mutation."
    );
    err.statusCode = 409;
    err.isLeaseLost = true;
    throw err;
  }

  return renewed;
}

function extractReconciledProviderMetadata(reconcileResult) {
  const fields = reconcileResult?.updateFields;
  if (!fields || typeof fields !== "object") return {};
  const excluded = new Set([
    "shiprocket.operationState",
    "shiprocket.pendingOperation",
    "shiprocket.bookingLockKey",
    "shiprocket.lockOperation",
    "shiprocket.lockAcquiredAt",
    "shiprocket.lockExpiresAt"
  ]);
  const out = {};
  for (const [k, v] of Object.entries(fields)) {
    if (!excluded.has(k) && v !== undefined) {
      out[k] = v;
    }
  }
  return out;
}

/**
 * Atomically persist order/shipment changes only if this worker still holds lockKey.
 * Prevents slow expired workers from overwriting or releasing a newer worker's state.
 */
async function commitShiprocketResultWithLock(orderId, lockKey, updateSet = {}) {
  if (!orderId || !lockKey) {
    const err = new Error("Missing lockKey for conditional Shiprocket commit.");
    err.statusCode = 409;
    err.isLeaseLost = true;
    throw err;
  }

  const committed = await Order.findOneAndUpdate(
    { id: orderId, "shiprocket.bookingLockKey": lockKey },
    { $set: updateSet },
    { new: true }
  );

  if (!committed) {
    console.error(
      JSON.stringify({
        level: "warn",
        event: "SHIPROCKET_LEASE_LOST_BEFORE_COMMIT",
        orderId,
        lockKey,
        timestamp: new Date().toISOString()
      })
    );
    const err = new Error(
      "Shiprocket operation lease expired before saving result. Newer worker holds ownership; refresh order state."
    );
    err.statusCode = 409;
    err.isLeaseLost = true;
    throw err;
  }

  return committed;
}

/**
 * Periodic lease heartbeat timer during long provider HTTP calls.
 */
function startShiprocketLeaseHeartbeat(orderId, lockKey, leaseMs = SHIPROCKET_LOCK_LEASE_MS) {
  let lost = false;
  let stopped = false;

  const timer = setInterval(async () => {
    if (stopped || lost) return;
    try {
      const canRenew =
        mongoose.connection?.readyState === 1 ||
        (typeof Order.findOneAndUpdate === "function" &&
          Order.findOneAndUpdate !== mongoose.Model.findOneAndUpdate);
      if (!canRenew) return;
      const doc = await Order.findOneAndUpdate(
        { id: orderId, "shiprocket.bookingLockKey": lockKey },
        { $set: { "shiprocket.lockExpiresAt": new Date(Date.now() + leaseMs) } },
        { new: true }
      );
      if (!doc) lost = true;
    } catch {
      // Transient DB error does not immediately kill in-flight handler; pre/post commit check catches true loss
    }
  }, Math.min(SHIPROCKET_HEARTBEAT_INTERVAL_MS, Math.max(5000, Math.floor(leaseMs / 3))));

  if (typeof timer.unref === "function") timer.unref();

  return {
    stop() {
      stopped = true;
      clearInterval(timer);
    },
    isLost() {
      return lost;
    }
  };
}

/**
 * Release a Shiprocket lock ONLY when both orderId and exact owner lockKey match.
 * Never clears an unowned or superseded lock.
 */
async function releaseShiprocketLock(orderId, lockKey, extraSet = {}) {
  if (!orderId || !lockKey) return { released: false };

  const canUpdateOne =
    mongoose.connection?.readyState === 1 ||
    (typeof Order.updateOne === "function" && Order.updateOne !== mongoose.Model.updateOne);
  const canFindOneAndUpdate =
    mongoose.connection?.readyState === 1 ||
    (typeof Order.findOneAndUpdate === "function" &&
      Order.findOneAndUpdate !== mongoose.Model.findOneAndUpdate);

  const releaseSet = {
    "shiprocket.bookingLockKey": "",
    "shiprocket.lockOperation": "",
    "shiprocket.lockAcquiredAt": null,
    "shiprocket.lockExpiresAt": null,
    ...extraSet
  };

  try {
    if (canUpdateOne) {
      const res = await Order.updateOne(
        { id: orderId, "shiprocket.bookingLockKey": lockKey },
        { $set: releaseSet }
      );
      return { released: Boolean(res?.modifiedCount > 0 || res?.matchedCount > 0) };
    }
    if (canFindOneAndUpdate) {
      const doc = await Order.findOneAndUpdate(
        { id: orderId, "shiprocket.bookingLockKey": lockKey },
        { $set: releaseSet },
        { new: true }
      );
      return { released: Boolean(doc) };
    }
  } catch (err) {
    console.error(
      JSON.stringify({
        level: "error",
        event: "SHIPROCKET_LOCK_RELEASE_FAILED",
        orderId,
        lockKey,
        error: err?.message || "Failed to release Shiprocket lease lock",
        timestamp: new Date().toISOString()
      })
    );
  }
  return { released: false };
}

/**
 * Reconcile ambiguous Shiprocket states (e.g., prior timeout, crash during in_progress,
 * legacy null-expiry lock, or local save failure) via read-only Shiprocket GET endpoints
 * before attempting another external mutation.
 */
async function reconcilePendingShiprocketOperation(orderDoc, requestedOperation, { hasPriorPending = false } = {}) {
  if (!hasPriorPending) {
    return { reconciled: false, completed: false, srState: null };
  }

  const sr = orderDoc?.shiprocket || {};
  const needsReconcile =
    AMBIGUOUS_STATES.includes(sr.operationState) ||
    Boolean(sr.pendingOperation);

  if (!needsReconcile) {
    return { reconciled: false, completed: false, srState: null };
  }

  let srState;
  try {
    srState = await reconcileShiprocketState({
      channelOrderId: orderDoc.id,
      shiprocketOrderId: sr.orderId
    });
  } catch (reconcileErr) {
    const err = new Error(
      `Previous Shiprocket ${sr.pendingOperation || requestedOperation} state is ambiguous and reconciliation failed: ${reconcileErr?.message || "provider unreachable"}`
    );
    err.statusCode = reconcileErr?.statusCode || 504;
    err.isAmbiguous = true;
    throw err;
  }

  const updateFields = {
    "shiprocket.operationState": "idle",
    "shiprocket.pendingOperation": "",
    "shiprocket.lastError": "",
    "shiprocket.lastSyncedAt": new Date()
  };

  if (srState?.orderId && !sr.orderId) {
    updateFields["shiprocket.orderId"] = srState.orderId;
  }
  if (srState?.shipmentId && !sr.shipmentId) {
    updateFields["shiprocket.shipmentId"] = srState.shipmentId;
  }
  if (srState?.awb) {
    updateFields.awb = srState.awb;
    updateFields["shiprocket.awb"] = srState.awb;
  }
  if (srState?.courierName && !sr.courierName) {
    updateFields["shiprocket.courierName"] = srState.courierName;
  }
  if (srState?.pickupTokenNumber && !sr.pickupTokenNumber) {
    updateFields["shiprocket.pickupTokenNumber"] = srState.pickupTokenNumber;
  }
  if (srState?.pickupScheduledDate && !sr.pickupScheduledDate) {
    updateFields["shiprocket.pickupScheduledDate"] = srState.pickupScheduledDate;
  }

  let completed = false;
  if (requestedOperation === "create" && srState?.orderId && srState?.shipmentId) {
    updateFields.shipmentStatus = srState.awb ? "AWB Assigned" : "Created";
    completed = true;
  } else if (requestedOperation === "assign_awb" && srState?.awb) {
    updateFields.shipmentStatus = "AWB Assigned";
    completed = true;
  } else if (
    requestedOperation === "pickup" &&
    (srState?.mappedStatus === "Pickup Scheduled" || srState?.pickupTokenNumber || srState?.pickupScheduledDate)
  ) {
    if (!sr.pickupTokenNumber && !updateFields["shiprocket.pickupTokenNumber"]) {
      updateFields["shiprocket.pickupTokenNumber"] = "RECONCILED_SCHEDULED";
    }
    updateFields.shipmentStatus = "Pickup Scheduled";
    completed = true;
  } else if (requestedOperation === "cancel" && srState?.mappedStatus === "Cancelled") {
    updateFields.shipmentStatus = "Cancelled";
    completed = true;
  } else if (requestedOperation === "label" && sr?.labelUrl) {
    updateFields["shiprocket.labelUrl"] = sr.labelUrl;
    completed = true;
  } else if (requestedOperation === "manifest" && sr?.manifestUrl) {
    updateFields["shiprocket.manifestUrl"] = sr.manifestUrl;
    completed = true;
  } else if (srState) {
    // Preserve recovered intermediate provider state even during cross-operation reconciliation
    if (srState.mappedStatus === "Pickup Scheduled" || srState.pickupTokenNumber || srState.pickupScheduledDate) {
      if (!sr.pickupTokenNumber && !updateFields["shiprocket.pickupTokenNumber"]) {
        updateFields["shiprocket.pickupTokenNumber"] = "RECONCILED_SCHEDULED";
      }
      if (!["Delivered", "Cancelled"].includes(orderDoc.shipmentStatus)) {
        updateFields.shipmentStatus = "Pickup Scheduled";
      }
    } else if (srState.awb && ["Not Created", "Created"].includes(orderDoc.shipmentStatus || "Not Created")) {
      updateFields.shipmentStatus = "AWB Assigned";
    } else if (srState.orderId && srState.shipmentId && (orderDoc.shipmentStatus || "Not Created") === "Not Created") {
      updateFields.shipmentStatus = "Created";
    }
  }

  return { reconciled: true, completed, srState, updateFields };
}

async function resolveStoreShippingSettings() {
  const envCfg = getShiprocketConfig();
  let dbSettings = {};

  try {
    const doc = await StoreConfig.findOne({ key: "store_settings" }).lean();
    if (doc?.data && typeof doc.data === "object") {
      dbSettings = doc.data;
    }
  } catch {
    // Fallback cleanly if config collection unavailable
  }

  const merged = { ...DEFAULT_STORE_SETTINGS, ...dbSettings };
  return {
    ...merged,
    pickupLocation: (merged.pickupLocation || envCfg.pickupLocation || "").trim(),
    pickupPincode: String(merged.pickupPincode || envCfg.pickupPincode || "").trim(),
    defaultParcelWeightKg:
      merged.defaultParcelWeightKg !== null &&
      merged.defaultParcelWeightKg !== undefined &&
      Number(merged.defaultParcelWeightKg) > 0
        ? Number(merged.defaultParcelWeightKg)
        : null,
    defaultLengthCm:
      merged.defaultLengthCm !== null &&
      merged.defaultLengthCm !== undefined &&
      Number(merged.defaultLengthCm) > 0
        ? Number(merged.defaultLengthCm)
        : null,
    defaultBreadthCm:
      merged.defaultBreadthCm !== null &&
      merged.defaultBreadthCm !== undefined &&
      Number(merged.defaultBreadthCm) > 0
        ? Number(merged.defaultBreadthCm)
        : null,
    defaultHeightCm:
      merged.defaultHeightCm !== null &&
      merged.defaultHeightCm !== undefined &&
      Number(merged.defaultHeightCm) > 0
        ? Number(merged.defaultHeightCm)
        : null
  };
}

/**
 * Resolve shipment weight and box dimensions strictly from real Product metadata,
 * explicit admin overrides, or explicitly configured StoreConfig parcel defaults.
 * Never invents missing product weights or dimensions.
 */
async function computeOrderShipmentMetrics(items = [], storeSettings = null, overrides = {}) {
  const settings = storeSettings || (await resolveStoreShippingSettings());

  let summedProductWeight = 0;
  let allItemsHaveWeight = Array.isArray(items) && items.length > 0;
  let maxLength = 0;
  let maxBreadth = 0;
  let summedHeight = 0;
  let allItemsHaveDimensions = Array.isArray(items) && items.length > 0;

  if (Array.isArray(items) && items.length > 0) {
    const productIds = items.map((it) => it.productId).filter(Boolean);
    const dbProducts = productIds.length > 0
      ? await Product.find({ id: { $in: productIds } })
          .select("id shippingWeightKg packageLengthCm packageBreadthCm packageHeightCm")
          .lean()
      : [];
    const prodMap = new Map(dbProducts.map((p) => [p.id, p]));

    for (const item of items) {
      const qty = Math.max(1, parseInt(item.qty || item.quantity || 1, 10));
      const prod = prodMap.get(item.productId);

      if (prod && Number(prod.shippingWeightKg) > 0) {
        summedProductWeight += Number(prod.shippingWeightKg) * qty;
      } else {
        allItemsHaveWeight = false;
      }

      if (
        prod &&
        Number(prod.packageLengthCm) > 0 &&
        Number(prod.packageBreadthCm) > 0 &&
        Number(prod.packageHeightCm) > 0
      ) {
        maxLength = Math.max(maxLength, Number(prod.packageLengthCm));
        maxBreadth = Math.max(maxBreadth, Number(prod.packageBreadthCm));
        summedHeight += Number(prod.packageHeightCm) * qty;
      } else {
        allItemsHaveDimensions = false;
      }
    }
  }

  const totalQty = Array.isArray(items)
    ? items.reduce((acc, it) => acc + Math.max(1, parseInt(it.qty || it.quantity || 1, 10)), 0)
    : 1;

  const weightKg =
    Number(overrides.weightKg) > 0
      ? Number(overrides.weightKg)
      : allItemsHaveWeight
      ? Number(summedProductWeight.toFixed(3))
      : settings.defaultParcelWeightKg
      ? Number((settings.defaultParcelWeightKg * Math.max(1, totalQty)).toFixed(3))
      : null;

  const lengthCm =
    Number(overrides.lengthCm) > 0
      ? Number(overrides.lengthCm)
      : allItemsHaveDimensions
      ? maxLength
      : settings.defaultLengthCm || null;

  const breadthCm =
    Number(overrides.breadthCm) > 0
      ? Number(overrides.breadthCm)
      : allItemsHaveDimensions
      ? maxBreadth
      : settings.defaultBreadthCm || null;

  const heightCm =
    Number(overrides.heightCm) > 0
      ? Number(overrides.heightCm)
      : allItemsHaveDimensions
      ? summedHeight
      : settings.defaultHeightCm
      ? Number((settings.defaultHeightCm * Math.max(1, totalQty)).toFixed(1))
      : null;

  const missingFields = [];
  if (!weightKg || weightKg <= 0) missingFields.push("weightKg");
  if (!lengthCm || lengthCm <= 0) missingFields.push("lengthCm");
  if (!breadthCm || breadthCm <= 0) missingFields.push("breadthCm");
  if (!heightCm || heightCm <= 0) missingFields.push("heightCm");

  return {
    weightKg,
    lengthCm,
    breadthCm,
    heightCm,
    missingFields,
    hasWeight: Boolean(weightKg && weightKg > 0),
    hasDimensions: Boolean(lengthCm > 0 && breadthCm > 0 && heightCm > 0)
  };
}

function buildShiprocketAdhocPayload(order, metrics, pickupLocation) {
  const nameParts = String(order.customer || "Customer").trim().split(/\s+/);
  const firstName = nameParts[0] || "Customer";
  const lastName = nameParts.slice(1).join(" ") || ".";

  const rawCity = String(order.city || "").split(",")[0].trim() || "Jaipur";
  const cleanPincode = String(order.pincode || "").trim();
  if (!isValidIndianPincode(cleanPincode)) {
    const err = new Error("Order shipping PIN code must be a valid 6-digit Indian PIN code.");
    err.statusCode = 400;
    throw err;
  }

  const orderDateSource = order.createdAt ? new Date(order.createdAt) : new Date();
  const orderDate = orderDateSource.toISOString().slice(0, 16).replace("T", " ");

  const isCod = String(order.paymentMethod || "").toLowerCase() === "cod";

  return {
    order_id: order.id,
    order_date: orderDate,
    pickup_location: pickupLocation,
    channel_id: "",
    billing_customer_name: firstName,
    billing_last_name: lastName,
    billing_address: order.address || rawCity,
    billing_address_2: order.apartment || "",
    billing_city: rawCity,
    billing_pincode: cleanPincode,
    billing_state: order.state || "Rajasthan",
    billing_country: "India",
    billing_email: order.email,
    billing_phone: String(order.phone || "9999999999").replace(/\D/g, "").slice(-10) || "9999999999",
    shipping_is_billing: true,
    order_items: (order.items || []).map((item, idx) => ({
      name: item.name,
      sku: item.productId ? `${item.productId}-${item.size || "L"}` : `VM-${idx + 1}`,
      units: item.qty || 1,
      selling_price: item.price || 0,
      discount: 0,
      tax: ""
    })),
    payment_method: isCod ? "COD" : "Prepaid",
    shipping_charges: order.shipping || 0,
    total_discount: order.discountAmount || 0,
    sub_total: order.subtotal || order.total || 0,
    length: metrics.lengthCm,
    breadth: metrics.breadthCm,
    height: metrics.heightCm,
    weight: metrics.weightKg
  };
}

const SHIPMENT_STATUS_RANK = {
  "Not Created": 0,
  "Created": 1,
  "AWB Assigned": 2,
  "Pickup Scheduled": 3,
  "In Transit": 4,
  "Out for Delivery": 5,
  "Delivered": 6
};

function shouldApplyShipmentStatusUpdate(currentStatus, nextStatus) {
  const cur = String(currentStatus || "").trim();
  const next = String(nextStatus || "").trim();
  if (!next) return false;
  if (cur === "Cancelled" || cur === "Delivered") return false;
  if (next === "Cancelled") return true;
  if (next === "Delivery Exception") return true;
  if (cur === "Delivery Exception") {
    const nextRank = SHIPMENT_STATUS_RANK[next];
    return typeof nextRank === "number" && nextRank >= 3;
  }
  const curRank = SHIPMENT_STATUS_RANK[cur];
  const nextRank = SHIPMENT_STATUS_RANK[next];
  if (typeof curRank === "number" && typeof nextRank === "number") {
    return nextRank >= curRank;
  }
  return true;
}

function getRegressionBlockingStatuses(nextStatus) {
  const blocked = ["Cancelled"];
  const next = String(nextStatus || "").trim();
  if (next !== "Delivered") {
    blocked.push("Delivered");
  }
  const nextRank = SHIPMENT_STATUS_RANK[next];
  if (typeof nextRank === "number") {
    for (const [statusName, rank] of Object.entries(SHIPMENT_STATUS_RANK)) {
      if (rank > nextRank && !blocked.includes(statusName)) {
        blocked.push(statusName);
      }
    }
  }
  return blocked;
}

function applyTrackingUpdateToOrder(orderDoc, trackingResult) {
  if (!orderDoc || !trackingResult) return;
  if (
    orderDoc.status === "Cancelled" ||
    orderDoc.status === "Delivered" ||
    orderDoc.shipmentStatus === "Cancelled" ||
    orderDoc.shiprocket?.pendingOperation === "cancel" ||
    ["cancel", "order_cancel"].includes(String(orderDoc.shiprocket?.lockOperation || ""))
  ) {
    return;
  }
  if (
    trackingResult.shipmentStatus &&
    !shouldApplyShipmentStatusUpdate(orderDoc.shipmentStatus, trackingResult.shipmentStatus)
  ) {
    return;
  }
  orderDoc.shiprocket = orderDoc.shiprocket || {};
  if (trackingResult.courierName) {
    orderDoc.shiprocket.courierName = trackingResult.courierName;
  }
  if (trackingResult.etd) {
    orderDoc.shiprocket.etd = trackingResult.etd;
    orderDoc.estimatedDelivery = trackingResult.etd;
  }
  if (Array.isArray(trackingResult.events) && trackingResult.events.length > 0) {
    orderDoc.shiprocket.trackingEvents = trackingResult.events;
  }
  if (trackingResult.shipmentStatus) {
    orderDoc.shipmentStatus = trackingResult.shipmentStatus;
    if (
      (trackingResult.shipmentStatus === "In Transit" ||
        trackingResult.shipmentStatus === "Out for Delivery") &&
      orderDoc.status === "Processing"
    ) {
      orderDoc.status = "Shipped";
    } else if (trackingResult.shipmentStatus === "Delivered") {
      orderDoc.status = "Delivered";
    }
  }
  orderDoc.shiprocket.lastSyncedAt = new Date();
  orderDoc.shiprocket.lastError = "";
}

const DEFAULT_TRACKING_SYNC_COOLDOWN_MS = 2 * 60 * 1000;
// Match worst-case trackByAwb HTTP timeout (5 * 15s = 75s with no heartbeat) + 30s margin
const TRACKING_SYNC_LOCK_MS = 105 * 1000;

async function syncOrderTrackingFromShiprocket(
  orderDoc,
  { force = false, cooldownMs = DEFAULT_TRACKING_SYNC_COOLDOWN_MS } = {}
) {
  const orderId = String(orderDoc?.id || "").trim().toUpperCase();
  const awb = orderDoc?.shiprocket?.awb || orderDoc?.awb;
  if (!orderId || !awb) {
    const err = new Error("No AWB assigned to this shipment yet.");
    err.statusCode = 400;
    throw err;
  }

  const curStatus = String(orderDoc.shipmentStatus || "");
  if (String(orderDoc.status || "") === "Cancelled" || String(orderDoc.status || "") === "Delivered") {
    return { skipped: true, reason: "terminal_status" };
  }
  if (
    orderDoc?.shiprocket?.pendingOperation === "cancel" ||
    ["cancel", "order_cancel"].includes(String(orderDoc?.shiprocket?.lockOperation || ""))
  ) {
    return { skipped: true, reason: "cancellation_in_progress" };
  }
  if (!force) {
    if (curStatus === "Delivered" || curStatus === "Cancelled") {
      return { skipped: true, reason: "terminal_status" };
    }
    const lastTrackingSync = orderDoc?.shiprocket?.lastTrackingSyncAt;
    if (lastTrackingSync && Date.now() - new Date(lastTrackingSync).getTime() < cooldownMs) {
      return { skipped: true, reason: "cooldown" };
    }
  }

  const now = new Date();
  const syncLockKey = `trksync-${now.getTime()}-${crypto.randomBytes(6).toString("hex")}`;
  const lockExpiry = new Date(now.getTime() + TRACKING_SYNC_LOCK_MS);
  const cooldownCutoff = new Date(now.getTime() - cooldownMs);

  const canAtomicUpdate =
    mongoose.connection?.readyState === 1 ||
    (typeof Order.findOneAndUpdate === "function" &&
      Order.findOneAndUpdate !== mongoose.Model.findOneAndUpdate);

  if (canAtomicUpdate) {
    const claimFilter = {
      id: orderId,
      $and: [
        { status: { $nin: ["Cancelled", "Delivered"] } },
        { shipmentStatus: { $ne: "Cancelled" } },
        {
          $or: [
            { "shiprocket.pendingOperation": { $ne: "cancel" } },
            { "shiprocket.pendingOperation": { $exists: false } }
          ]
        },
        {
          $or: [
            { "shiprocket.lockOperation": { $nin: ["cancel", "order_cancel"] } },
            { "shiprocket.lockOperation": { $exists: false } }
          ]
        },
        ...(!force
          ? [
              { shipmentStatus: { $nin: ["Delivered", "Cancelled"] } },
              {
                $or: [
                  { "shiprocket.lastTrackingSyncAt": null },
                  { "shiprocket.lastTrackingSyncAt": { $exists: false } },
                  { "shiprocket.lastTrackingSyncAt": { $lte: cooldownCutoff } }
                ]
              }
            ]
          : []),
        {
          $or: [
            { "shiprocket.trackingSyncLockKey": "" },
            { "shiprocket.trackingSyncLockKey": { $exists: false } },
            { "shiprocket.trackingSyncExpiresAt": { $lte: now } },
            { "shiprocket.trackingSyncExpiresAt": null },
            { "shiprocket.trackingSyncExpiresAt": { $exists: false } }
          ]
        }
      ]
    };

    const claimed = await Order.findOneAndUpdate(
      claimFilter,
      {
        $set: {
          "shiprocket.trackingSyncLockKey": syncLockKey,
          "shiprocket.trackingSyncExpiresAt": lockExpiry
        }
      },
      { new: true }
    );

    if (!claimed) {
      return { skipped: true, reason: "cooldown_or_in_flight" };
    }
  }

  try {
    const result = await trackByAwb(awb);
    if (
      result.shipmentStatus &&
      !shouldApplyShipmentStatusUpdate(orderDoc.shipmentStatus, result.shipmentStatus)
    ) {
      if (canAtomicUpdate) {
        await Order.updateOne(
          { id: orderId, "shiprocket.trackingSyncLockKey": syncLockKey },
          {
            $set: {
              "shiprocket.trackingSyncLockKey": "",
              "shiprocket.trackingSyncExpiresAt": null
            }
          }
        ).catch(() => {});
      }
      return { skipped: true, reason: "stale_status_regression" };
    }

    const finishedAt = new Date();
    const commitSet = {
      "shiprocket.lastTrackingSyncAt": finishedAt,
      "shiprocket.lastSyncedAt": finishedAt,
      "shiprocket.lastError": "",
      "shiprocket.trackingSyncLockKey": "",
      "shiprocket.trackingSyncExpiresAt": null
    };
    if (result.courierName) {
      commitSet["shiprocket.courierName"] = result.courierName;
    }
    if (result.etd) {
      commitSet["shiprocket.etd"] = result.etd;
      commitSet.estimatedDelivery = result.etd;
    }
    if (Array.isArray(result.events) && result.events.length > 0) {
      commitSet["shiprocket.trackingEvents"] = result.events;
    }
    const blockingStatuses = result.shipmentStatus
      ? getRegressionBlockingStatuses(result.shipmentStatus)
      : ["Cancelled", "Delivered"];
    if (result.shipmentStatus) {
      commitSet.shipmentStatus = result.shipmentStatus;
      if (
        (result.shipmentStatus === "In Transit" ||
          result.shipmentStatus === "Out for Delivery") &&
        String(orderDoc.status || "") === "Processing"
      ) {
        commitSet.status = "Shipped";
      } else if (result.shipmentStatus === "Delivered") {
        commitSet.status = "Delivered";
      }
    }

    if (canAtomicUpdate) {
      const committed = await Order.findOneAndUpdate(
        {
          id: orderId,
          "shiprocket.trackingSyncLockKey": syncLockKey,
          status: { $nin: ["Cancelled", "Delivered"] },
          shipmentStatus: { $nin: blockingStatuses },
          $and: [
            {
              $or: [
                { "shiprocket.pendingOperation": { $ne: "cancel" } },
                { "shiprocket.pendingOperation": { $exists: false } }
              ]
            },
            {
              $or: [
                { "shiprocket.lockOperation": { $nin: ["cancel", "order_cancel"] } },
                { "shiprocket.lockOperation": { $exists: false } }
              ]
            }
          ]
        },
        { $set: commitSet },
        { new: true }
      );
      if (!committed) {
        await Order.updateOne(
          { id: orderId, "shiprocket.trackingSyncLockKey": syncLockKey },
          {
            $set: {
              "shiprocket.trackingSyncLockKey": "",
              "shiprocket.trackingSyncExpiresAt": null
            }
          }
        ).catch(() => {});
        return { skipped: true, reason: "concurrent_terminal_or_lease_lost" };
      }
    }

    // Reflect narrowed updates cleanly in the caller's in-memory order object without full-doc save()
    applyTrackingUpdateToOrder(orderDoc, result);
    orderDoc.shiprocket = orderDoc.shiprocket || {};
    orderDoc.shiprocket.lastTrackingSyncAt = finishedAt;
    orderDoc.shiprocket.trackingSyncLockKey = "";
    orderDoc.shiprocket.trackingSyncExpiresAt = null;
    return result;
  } catch (err) {
    if (canAtomicUpdate) {
      const canReleaseUpdateOne =
        mongoose.connection?.readyState === 1 ||
        (typeof Order.updateOne === "function" && Order.updateOne !== mongoose.Model.updateOne);
      const releaseSet = {
        "shiprocket.trackingSyncLockKey": "",
        "shiprocket.trackingSyncExpiresAt": null
      };
      if (canReleaseUpdateOne) {
        await Order.updateOne(
          { id: orderId, "shiprocket.trackingSyncLockKey": syncLockKey },
          { $set: releaseSet }
        ).catch(() => {});
      } else {
        await Order.findOneAndUpdate(
          { id: orderId, "shiprocket.trackingSyncLockKey": syncLockKey },
          { $set: releaseSet },
          { new: true }
        ).catch(() => {});
      }
    }
    throw err;
  }
}

module.exports = {
  SHIPROCKET_LOCK_LEASE_MS,
  SHIPROCKET_HEARTBEAT_INTERVAL_MS,
  TRACKING_SYNC_LOCK_MS,
  shouldApplyShipmentStatusUpdate,
  getRegressionBlockingStatuses,
  isLeaseExpired,
  acquireShiprocketLock,
  assertAndRenewShiprocketLease,
  extractReconciledProviderMetadata,
  commitShiprocketResultWithLock,
  startShiprocketLeaseHeartbeat,
  releaseShiprocketLock,
  reconcilePendingShiprocketOperation,
  resolveStoreShippingSettings,
  computeOrderShipmentMetrics,
  buildShiprocketAdhocPayload,
  applyTrackingUpdateToOrder,
  syncOrderTrackingFromShiprocket
};
