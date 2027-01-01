const crypto = require("node:crypto");
const express = require("express");
const mongoose = require("mongoose");
const Order = require("../models/Order");
const { protect, requireAdmin } = require("../middleware/auth");
const { idempotencyGuard } = require("../middleware/idempotency");
const {
  getShiprocketConfig,
  getPublicShiprocketStatus,
  isValidIndianPincode,
  checkServiceability,
  createAdhocOrder,
  assignAwb,
  generatePickup,
  generateLabel,
  generateManifest,
  cancelShiprocketOrders,
  mapShiprocketStatus,
  verifyShiprocketWebhookToken,
  reconcileShiprocketState
} = require("../config/shiprocket");
const {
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
  syncOrderTrackingFromShiprocket,
  shouldApplyShipmentStatusUpdate,
  getRegressionBlockingStatuses
} = require("../utils/shippingHelper");

function isAmbiguousProviderError(err) {
  return Boolean(err?.isTimeout || !err?.statusCode || err.statusCode >= 500);
}

const RELEASE_LOCK_FIELDS = {
  "shiprocket.bookingLockKey": "",
  "shiprocket.lockOperation": "",
  "shiprocket.lockAcquiredAt": null,
  "shiprocket.lockExpiresAt": null,
  "shiprocket.operationState": "idle",
  "shiprocket.pendingOperation": ""
};

const router = express.Router();

// GET /api/shipping/status (Admin) - Safe Shiprocket configuration status
router.get("/status", protect, requireAdmin, async (_req, res) => {
  try {
    const publicStatus = getPublicShiprocketStatus();
    const storeSettings = await resolveStoreShippingSettings();

    return res.json({
      success: true,
      ...publicStatus,
      pickupLocation: storeSettings.pickupLocation || publicStatus.pickupLocation || null,
      pickupPincode: storeSettings.pickupPincode || publicStatus.pickupPincode || null,
      defaultParcelWeightKg: storeSettings.defaultParcelWeightKg,
      defaultLengthCm: storeSettings.defaultLengthCm,
      defaultBreadthCm: storeSettings.defaultBreadthCm,
      defaultHeightCm: storeSettings.defaultHeightCm
    });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Failed to read Shiprocket configuration." });
  }
});

// Shared serviceability handler for checkout and rate lookup
async function handleServiceabilityLookup(req, res) {
  try {
    const input = req.method === "GET" ? req.query : req.body || {};
    const deliveryPincode = String(input.deliveryPincode || input.pincode || "").trim();
    const cod = Number(input.cod || 0) === 1 ? 1 : 0;
    const items = Array.isArray(input.items) ? input.items : [];
    const weightOverride = input.weightKg !== undefined ? Number(input.weightKg) : null;

    if (!isValidIndianPincode(deliveryPincode)) {
      return res.status(400).json({
        success: false,
        message: "Please enter a valid 6-digit Indian delivery PIN code."
      });
    }

    const cfg = getShiprocketConfig();
    if (!cfg.active) {
      return res.json({
        success: true,
        enabled: cfg.enabled,
        configured: cfg.configured,
        active: false,
        serviceable: null,
        deliveryPincode,
        message: !cfg.enabled
          ? "Live Shiprocket rate check is currently disabled."
          : "Shiprocket credentials are not configured yet."
      });
    }

    const storeSettings = await resolveStoreShippingSettings();
    const pickupPostcode = storeSettings.pickupPincode;
    if (!isValidIndianPincode(pickupPostcode)) {
      return res.status(400).json({
        success: false,
        message: "Warehouse pickup PIN code is not configured. Set it in Admin Settings or SHIPROCKET_PICKUP_PINCODE."
      });
    }

    const metrics = await computeOrderShipmentMetrics(items, storeSettings, {
      weightKg: weightOverride
    });
    if (!metrics.hasWeight) {
      return res.status(400).json({
        success: false,
        message: "Product weights or default parcel weight must be configured in Admin before checking live courier rates."
      });
    }

    const result = await checkServiceability({
      pickupPostcode,
      deliveryPostcode: deliveryPincode,
      weightKg: metrics.weightKg,
      cod
    });

    return res.json({
      success: true,
      enabled: true,
      configured: true,
      active: true,
      ...result
    });
  } catch (error) {
    return res.status(error.statusCode || 502).json({
      success: false,
      message: error.message || "Failed to check Shiprocket serviceability."
    });
  }
}

router.get("/serviceability", handleServiceabilityLookup);
router.post("/serviceability", handleServiceabilityLookup);

// POST /api/shipping/orders/:orderId/create (Admin) - Controlled Shiprocket order booking
router.post("/orders/:orderId/create", protect, requireAdmin, idempotencyGuard({ scope: "sr_create" }), async (req, res) => {
  const orderId = req.params.orderId.trim().toUpperCase();
  let activeLockKey = "";

  try {
    const existing = await Order.findOne({ id: orderId });
    if (!existing) {
      return res.status(404).json({ success: false, message: "Order not found." });
    }

    if (existing.status === "Delivered" || existing.shipmentStatus === "Delivered") {
      return res.status(400).json({
        success: false,
        message: "Cannot create a Shiprocket shipment for a delivered order."
      });
    }
    if (existing.status === "Cancelled" || existing.shipmentStatus === "Cancelled") {
      return res.status(400).json({
        success: false,
        message: "Cannot create a Shiprocket shipment for a cancelled order."
      });
    }

    const isCod = String(existing.paymentMethod || "").toLowerCase() === "cod";
    if (!isCod && existing.paymentStatus !== "Paid") {
      return res.status(400).json({
        success: false,
        message: "Prepaid orders cannot be booked for shipping until payment verification succeeds."
      });
    }

    // Idempotency: return cleanly without duplicating if already created
    if (existing.shiprocket?.orderId && existing.shiprocket?.shipmentId) {
      return res.json({
        success: true,
        idempotent: true,
        order: existing.toObject()
      });
    }

    const cfg = getShiprocketConfig();
    if (!cfg.active) {
      return res.status(503).json({
        success: false,
        message: "Shiprocket is not enabled and configured on the server."
      });
    }

    // Acquire durable time-bounded lease lock (recovers crashed stale & null-expiry locks safely)
    const lease = await acquireShiprocketLock(orderId, "create");
    if (!lease) {
      return res.status(409).json({
        success: false,
        message: "Shipment booking is already in progress for this order."
      });
    }
    const { locked, lockKey, hasPriorPending } = lease;
    activeLockKey = lockKey;
    const heartbeat = startShiprocketLeaseHeartbeat(orderId, lockKey);

    try {
      const priorReconcile = await reconcilePendingShiprocketOperation(locked, "create", {
        hasPriorPending
      });
      if (priorReconcile.completed) {
        const reconciledOrder = await commitShiprocketResultWithLock(orderId, lockKey, {
          ...priorReconcile.updateFields,
          ...RELEASE_LOCK_FIELDS
        });
        activeLockKey = "";
        return res.status(200).json({
          success: true,
          reconciled: true,
          order: reconciledOrder.toObject ? reconciledOrder.toObject() : reconciledOrder
        });
      }

      const storeSettings = await resolveStoreShippingSettings();
      const pickupLocation = (req.body?.pickupLocation || storeSettings.pickupLocation || "").trim();
      if (!pickupLocation) {
        await releaseShiprocketLock(orderId, lockKey, {
          "shiprocket.operationState": "idle",
          "shiprocket.pendingOperation": ""
        });
        activeLockKey = "";
        return res.status(400).json({
          success: false,
          message: "Pickup location nickname is missing. Configure SHIPROCKET_PICKUP_LOCATION or Admin Settings."
        });
      }

      const overrides = {
        weightKg: req.body?.weightKg,
        lengthCm: req.body?.lengthCm,
        breadthCm: req.body?.breadthCm,
        heightCm: req.body?.heightCm
      };
      const metrics = await computeOrderShipmentMetrics(locked.items, storeSettings, overrides);
      if (metrics.missingFields.length > 0) {
        await releaseShiprocketLock(orderId, lockKey, {
          "shiprocket.operationState": "idle",
          "shiprocket.pendingOperation": ""
        });
        activeLockKey = "";
        return res.status(400).json({
          success: false,
          message: `Missing required shipment dimensions/weight: ${metrics.missingFields.join(", ")}. Enter them before booking.`,
          missingFields: metrics.missingFields
        });
      }

      const reconciledExtraSet = extractReconciledProviderMetadata(priorReconcile);
      const payload = buildShiprocketAdhocPayload(locked, metrics, pickupLocation);
      await assertAndRenewShiprocketLease(orderId, lockKey, "create", {
        extraSet: reconciledExtraSet
      });

      const created = await createAdhocOrder(payload);

      const commitSet = {
        "shiprocket.orderId": created.orderId,
        "shiprocket.shipmentId": created.shipmentId,
        "shiprocket.channelOrderId": locked.id,
        "shiprocket.weightKg": metrics.weightKg,
        "shiprocket.lengthCm": metrics.lengthCm,
        "shiprocket.breadthCm": metrics.breadthCm,
        "shiprocket.heightCm": metrics.heightCm,
        shipmentStatus: created.awb ? "AWB Assigned" : "Created",
        "shiprocket.lastError": "",
        "shiprocket.lastSyncedAt": new Date(),
        ...RELEASE_LOCK_FIELDS
      };
      if (created.awb) {
        commitSet.awb = created.awb;
        commitSet["shiprocket.awb"] = created.awb;
      }
      if (created.courierName) {
        commitSet["shiprocket.courierName"] = created.courierName;
      }

      let committedOrder;
      try {
        committedOrder = await commitShiprocketResultWithLock(orderId, lockKey, commitSet);
        activeLockKey = "";
      } catch (saveErr) {
        if (saveErr?.isLeaseLost) {
          activeLockKey = "";
          return res.status(409).json({ success: false, message: saveErr.message });
        }
        console.error(
          JSON.stringify({
            level: "error",
            event: "SHIPROCKET_LOCAL_SAVE_FAILED",
            operation: "create",
            orderId,
            shiprocketOrderId: created.orderId,
            shipmentId: created.shipmentId,
            error: saveErr?.message || "Failed to persist Shiprocket creation",
            timestamp: new Date().toISOString()
          })
        );
        await releaseShiprocketLock(orderId, lockKey, {
          "shiprocket.operationState": "local_save_failed",
          "shiprocket.pendingOperation": "create",
          "shiprocket.lastError": saveErr?.message || "Local DB save failed after Shiprocket create"
        });
        activeLockKey = "";
        return res.status(500).json({
          success: false,
          recoverable: true,
          message: "Shiprocket order was created externally, but local save failed. Retry will reconcile safely without duplicating."
        });
      }

      return res.status(201).json({
        success: true,
        reconciled: Boolean(created.reconciled),
        order: committedOrder.toObject ? committedOrder.toObject() : committedOrder
      });
    } catch (innerErr) {
      if (innerErr?.isLeaseLost) {
        activeLockKey = "";
        return res.status(409).json({ success: false, message: innerErr.message });
      }
      const ambiguous = isAmbiguousProviderError(innerErr) || Boolean(innerErr?.isAmbiguous);
      await releaseShiprocketLock(orderId, lockKey, {
        "shiprocket.lastError": innerErr.message || "Shiprocket order creation failed.",
        "shiprocket.operationState": ambiguous ? "ambiguous_timeout" : "idle",
        "shiprocket.pendingOperation": ambiguous ? "create" : ""
      });
      activeLockKey = "";

      return res.status(innerErr.statusCode || (ambiguous ? 504 : 502)).json({
        success: false,
        recoverable: ambiguous,
        message: innerErr.message || "Failed to create Shiprocket shipment.",
        order: locked.toObject ? locked.toObject() : locked
      });
    } finally {
      heartbeat.stop();
    }
  } catch (error) {
    if (activeLockKey) {
      await releaseShiprocketLock(orderId, activeLockKey);
    }
    return res.status(500).json({ success: false, message: "Failed to process shipment creation." });
  }
});

// POST /api/shipping/orders/:orderId/assign-awb (Admin)
router.post("/orders/:orderId/assign-awb", protect, requireAdmin, idempotencyGuard({ scope: "sr_assign_awb" }), async (req, res) => {
  const orderId = req.params.orderId.trim().toUpperCase();
  let activeLockKey = "";
  let heartbeat = null;

  try {
    const order = await Order.findOne({ id: orderId });
    if (!order) {
      return res.status(404).json({ success: false, message: "Order not found." });
    }
    if (order.status === "Delivered" || order.shipmentStatus === "Delivered") {
      return res.status(400).json({ success: false, message: "Cannot assign an AWB to a delivered order." });
    }
    if (order.status === "Cancelled" || order.shipmentStatus === "Cancelled") {
      return res.status(400).json({ success: false, message: "Cannot assign an AWB to a cancelled order." });
    }
    if (!order.shiprocket?.shipmentId) {
      return res.status(400).json({ success: false, message: "Create the Shiprocket order before assigning an AWB." });
    }
    if (order.shiprocket?.awb) {
      return res.status(409).json({
        success: false,
        message: `AWB ${order.shiprocket.awb} is already assigned to this shipment.`
      });
    }

    const lease = await acquireShiprocketLock(orderId, "assign_awb");
    if (!lease) {
      return res.status(409).json({
        success: false,
        message: "AWB assignment is already in progress for this order."
      });
    }
    const { locked, lockKey, hasPriorPending } = lease;
    activeLockKey = lockKey;
    heartbeat = startShiprocketLeaseHeartbeat(orderId, lockKey);

    const priorReconcile = await reconcilePendingShiprocketOperation(locked, "assign_awb", {
      hasPriorPending
    });
    if (priorReconcile.completed) {
      const committed = await commitShiprocketResultWithLock(orderId, lockKey, {
        ...priorReconcile.updateFields,
        ...RELEASE_LOCK_FIELDS
      });
      activeLockKey = "";
      return res.json({
        success: true,
        reconciled: true,
        order: committed.toObject ? committed.toObject() : committed
      });
    }

    const reconciledExtraSet = extractReconciledProviderMetadata(priorReconcile);
    const activeDoc = await assertAndRenewShiprocketLease(orderId, lockKey, "assign_awb", {
      extraSet: reconciledExtraSet
    });

    let assigned;
    try {
      assigned = await assignAwb({
        shipmentId: activeDoc.shiprocket?.shipmentId || locked.shiprocket.shipmentId,
        courierId: req.body?.courierId || null
      });
    } catch (providerErr) {
      if (isAmbiguousProviderError(providerErr)) {
        try {
          const reconciledState = await reconcileShiprocketState({
            channelOrderId: locked.id,
            shiprocketOrderId: locked.shiprocket.orderId
          });
          if (reconciledState?.awb) {
            const committed = await commitShiprocketResultWithLock(orderId, lockKey, {
              awb: reconciledState.awb,
              "shiprocket.awb": reconciledState.awb,
              ...(reconciledState.courierName ? { "shiprocket.courierName": reconciledState.courierName } : {}),
              shipmentStatus: "AWB Assigned",
              "shiprocket.lastError": "",
              "shiprocket.lastSyncedAt": new Date(),
              ...RELEASE_LOCK_FIELDS
            });
            activeLockKey = "";
            return res.json({
              success: true,
              reconciled: true,
              order: committed.toObject ? committed.toObject() : committed
            });
          }
        } catch (reconcileCheckErr) {
          if (reconcileCheckErr?.isLeaseLost) {
            activeLockKey = "";
            return res.status(409).json({ success: false, message: reconcileCheckErr.message });
          }
        }

        await releaseShiprocketLock(orderId, lockKey, {
          "shiprocket.operationState": "ambiguous_timeout",
          "shiprocket.pendingOperation": "assign_awb",
          "shiprocket.lastError": providerErr.message || "AWB request timed out; reconciliation pending."
        });
        activeLockKey = "";

        return res.status(providerErr.statusCode || 504).json({
          success: false,
          recoverable: true,
          message: "AWB assignment timed out and outcome is unconfirmed. Retry will reconcile before re-issuing.",
          order: locked.toObject ? locked.toObject() : locked
        });
      }

      await releaseShiprocketLock(orderId, lockKey, {
        "shiprocket.operationState": "idle",
        "shiprocket.pendingOperation": "",
        "shiprocket.lastError": providerErr.message || "Failed to assign AWB."
      });
      activeLockKey = "";

      return res.status(providerErr.statusCode || 502).json({
        success: false,
        message: providerErr.message || "Failed to assign AWB."
      });
    }

    const commitSet = {
      awb: assigned.awb,
      "shiprocket.awb": assigned.awb,
      shipmentStatus: "AWB Assigned",
      "shiprocket.lastError": "",
      "shiprocket.lastSyncedAt": new Date(),
      ...RELEASE_LOCK_FIELDS
    };
    if (assigned.courierId) commitSet["shiprocket.courierId"] = assigned.courierId;
    if (assigned.courierName) commitSet["shiprocket.courierName"] = assigned.courierName;
    if (req.body?.actualCourierCharge !== undefined && req.body?.actualCourierCharge !== null) {
      const charge = Number(req.body.actualCourierCharge);
      if (Number.isFinite(charge) && charge >= 0) {
        commitSet["shiprocket.actualCourierCharge"] = charge;
      }
    }

    let committedOrder;
    try {
      committedOrder = await commitShiprocketResultWithLock(orderId, lockKey, commitSet);
      activeLockKey = "";
    } catch (saveErr) {
      if (saveErr?.isLeaseLost) {
        activeLockKey = "";
        return res.status(409).json({ success: false, message: saveErr.message });
      }
      console.error(
        JSON.stringify({
          level: "error",
          event: "SHIPROCKET_LOCAL_SAVE_FAILED",
          operation: "assign_awb",
          orderId,
          awb: assigned.awb,
          error: saveErr?.message || "Failed to persist assigned AWB",
          timestamp: new Date().toISOString()
        })
      );
      await releaseShiprocketLock(orderId, lockKey, {
        "shiprocket.operationState": "local_save_failed",
        "shiprocket.pendingOperation": "assign_awb",
        "shiprocket.lastError": saveErr?.message || "Local DB save failed after AWB assignment"
      });
      activeLockKey = "";
      return res.status(500).json({
        success: false,
        recoverable: true,
        message: "AWB assigned at Shiprocket, but local database save failed. Retry will reconcile safely."
      });
    }

    return res.json({
      success: true,
      order: committedOrder.toObject ? committedOrder.toObject() : committedOrder
    });
  } catch (error) {
    if (error?.isLeaseLost) {
      activeLockKey = "";
      return res.status(409).json({ success: false, message: error.message });
    }
    if (activeLockKey) {
      await releaseShiprocketLock(orderId, activeLockKey, {
        "shiprocket.operationState": error?.isAmbiguous ? "ambiguous_timeout" : "local_save_failed"
      });
    }
    return res.status(error.statusCode || 502).json({
      success: false,
      recoverable: Boolean(error?.isAmbiguous || error?.isDbError),
      message: error.message || "Failed to assign AWB."
    });
  } finally {
    if (heartbeat) heartbeat.stop();
  }
});

// POST /api/shipping/orders/:orderId/pickup (Admin)
router.post("/orders/:orderId/pickup", protect, requireAdmin, idempotencyGuard({ scope: "sr_pickup" }), async (req, res) => {
  const orderId = req.params.orderId.trim().toUpperCase();
  let activeLockKey = "";
  let heartbeat = null;

  try {
    const order = await Order.findOne({ id: orderId });
    if (!order) {
      return res.status(404).json({ success: false, message: "Order not found." });
    }
    if (order.status === "Delivered" || order.shipmentStatus === "Delivered") {
      return res.status(400).json({ success: false, message: "Cannot schedule pickup for a delivered order." });
    }
    if (order.status === "Cancelled" || order.shipmentStatus === "Cancelled") {
      return res.status(400).json({ success: false, message: "Cannot schedule pickup for a cancelled order." });
    }
    if (!order.shiprocket?.shipmentId || !order.shiprocket?.awb) {
      return res.status(400).json({ success: false, message: "Assign an AWB before scheduling pickup." });
    }
    if (order.shipmentStatus === "Pickup Scheduled" && order.shiprocket?.pickupTokenNumber) {
      return res.json({ success: true, idempotent: true, order: order.toObject() });
    }

    const lease = await acquireShiprocketLock(orderId, "pickup");
    if (!lease) {
      return res.status(409).json({
        success: false,
        message: "Another Shiprocket operation is already in progress for this order."
      });
    }
    const { locked, lockKey, hasPriorPending } = lease;
    activeLockKey = lockKey;
    heartbeat = startShiprocketLeaseHeartbeat(orderId, lockKey);

    const priorReconcile = await reconcilePendingShiprocketOperation(locked, "pickup", {
      hasPriorPending
    });
    if (priorReconcile.completed) {
      const committed = await commitShiprocketResultWithLock(orderId, lockKey, {
        ...priorReconcile.updateFields,
        ...RELEASE_LOCK_FIELDS
      });
      activeLockKey = "";
      return res.json({
        success: true,
        reconciled: true,
        order: committed.toObject ? committed.toObject() : committed
      });
    }

    const reconciledExtraSet = extractReconciledProviderMetadata(priorReconcile);
    const activeDoc = await assertAndRenewShiprocketLease(orderId, lockKey, "pickup", {
      extraSet: reconciledExtraSet
    });

    let pickup;
    try {
      pickup = await generatePickup({
        shipmentId: activeDoc.shiprocket?.shipmentId || locked.shiprocket.shipmentId
      });
    } catch (providerErr) {
      if (isAmbiguousProviderError(providerErr)) {
        try {
          const reconciledState = await reconcileShiprocketState({
            channelOrderId: locked.id,
            shiprocketOrderId: locked.shiprocket.orderId
          });
          if (
            reconciledState?.mappedStatus === "Pickup Scheduled" ||
            reconciledState?.pickupTokenNumber ||
            reconciledState?.pickupScheduledDate
          ) {
            const committed = await commitShiprocketResultWithLock(orderId, lockKey, {
              "shiprocket.pickupTokenNumber": reconciledState.pickupTokenNumber || "RECONCILED_SCHEDULED",
              "shiprocket.pickupScheduledDate": reconciledState.pickupScheduledDate || "",
              shipmentStatus: "Pickup Scheduled",
              "shiprocket.lastError": "",
              "shiprocket.lastSyncedAt": new Date(),
              ...RELEASE_LOCK_FIELDS
            });
            activeLockKey = "";
            return res.json({
              success: true,
              reconciled: true,
              order: committed.toObject ? committed.toObject() : committed
            });
          }
        } catch (reconcileCheckErr) {
          if (reconcileCheckErr?.isLeaseLost) {
            activeLockKey = "";
            return res.status(409).json({ success: false, message: reconcileCheckErr.message });
          }
        }

        await releaseShiprocketLock(orderId, lockKey, {
          "shiprocket.operationState": "ambiguous_timeout",
          "shiprocket.pendingOperation": "pickup",
          "shiprocket.lastError": providerErr.message || "Pickup scheduling timed out; reconciliation pending."
        });
        activeLockKey = "";

        return res.status(providerErr.statusCode || 504).json({
          success: false,
          recoverable: true,
          message: "Pickup request timed out and outcome is unconfirmed. Retry will reconcile before rescheduling.",
          order: locked.toObject ? locked.toObject() : locked
        });
      }

      await releaseShiprocketLock(orderId, lockKey, {
        "shiprocket.operationState": "idle",
        "shiprocket.pendingOperation": "",
        "shiprocket.lastError": providerErr.message || "Failed to schedule pickup."
      });
      activeLockKey = "";

      return res.status(providerErr.statusCode || 502).json({
        success: false,
        message: providerErr.message || "Failed to schedule Shiprocket pickup."
      });
    }

    let committedOrder;
    try {
      committedOrder = await commitShiprocketResultWithLock(orderId, lockKey, {
        "shiprocket.pickupTokenNumber": pickup.pickupTokenNumber || "SCHEDULED",
        "shiprocket.pickupScheduledDate": pickup.pickupScheduledDate || "",
        shipmentStatus: "Pickup Scheduled",
        "shiprocket.lastError": "",
        "shiprocket.lastSyncedAt": new Date(),
        ...RELEASE_LOCK_FIELDS
      });
      activeLockKey = "";
    } catch (saveErr) {
      if (saveErr?.isLeaseLost) {
        activeLockKey = "";
        return res.status(409).json({ success: false, message: saveErr.message });
      }
      await releaseShiprocketLock(orderId, lockKey, {
        "shiprocket.operationState": "local_save_failed",
        "shiprocket.pendingOperation": "pickup",
        "shiprocket.lastError": saveErr?.message || "Local DB save failed after pickup scheduling"
      });
      activeLockKey = "";
      return res.status(500).json({
        success: false,
        recoverable: true,
        message: "Pickup scheduled at Shiprocket, but local save failed. Retry will reconcile safely."
      });
    }

    return res.json({
      success: true,
      pickup,
      order: committedOrder.toObject ? committedOrder.toObject() : committedOrder
    });
  } catch (error) {
    if (error?.isLeaseLost) {
      activeLockKey = "";
      return res.status(409).json({ success: false, message: error.message });
    }
    if (activeLockKey) {
      await releaseShiprocketLock(orderId, activeLockKey, {
        "shiprocket.operationState": error?.isAmbiguous ? "ambiguous_timeout" : "local_save_failed"
      });
    }
    return res.status(error.statusCode || 502).json({
      success: false,
      recoverable: Boolean(error?.isAmbiguous || error?.isDbError),
      message: error.message || "Failed to schedule Shiprocket pickup."
    });
  } finally {
    if (heartbeat) heartbeat.stop();
  }
});

// POST /api/shipping/orders/:orderId/label (Admin)
router.post("/orders/:orderId/label", protect, requireAdmin, idempotencyGuard({ scope: "sr_label" }), async (req, res) => {
  const orderId = req.params.orderId.trim().toUpperCase();
  let activeLockKey = "";
  let heartbeat = null;

  try {
    const order = await Order.findOne({ id: orderId });
    if (!order) {
      return res.status(404).json({ success: false, message: "Order not found." });
    }
    if (order.status === "Delivered" || order.shipmentStatus === "Delivered") {
      return res.status(400).json({ success: false, message: "Cannot generate a shipping label for a delivered order." });
    }
    if (order.status === "Cancelled" || order.shipmentStatus === "Cancelled") {
      return res.status(400).json({ success: false, message: "Cannot generate a shipping label for a cancelled order." });
    }
    if (!order.shiprocket?.shipmentId) {
      return res.status(400).json({ success: false, message: "Create the Shiprocket shipment before generating a label." });
    }

    const lease = await acquireShiprocketLock(orderId, "label");
    if (!lease) {
      return res.status(409).json({
        success: false,
        message: "Another Shiprocket operation is already in progress for this order."
      });
    }
    const { locked, lockKey, hasPriorPending } = lease;
    activeLockKey = lockKey;
    heartbeat = startShiprocketLeaseHeartbeat(orderId, lockKey);

    const priorSr = locked?.shiprocket || {};
    const hasPendingSameOp =
      hasPriorPending &&
      priorSr.pendingOperation === "label" &&
      ["in_progress", "ambiguous_timeout", "local_save_failed"].includes(priorSr.operationState);

    if (hasPendingSameOp && !priorSr.labelUrl && req.body?.forceRegenerate !== true) {
      await releaseShiprocketLock(orderId, lockKey, {
        "shiprocket.operationState": "ambiguous_timeout",
        "shiprocket.pendingOperation": "label"
      });
      activeLockKey = "";
      return res.status(409).json({
        success: false,
        recoverable: true,
        ambiguousPendingOperation: "label",
        message:
          "Previous label generation timed out or did not confirm persistence. Refusing blind duplicate POST; confirm in Shiprocket or retry with forceRegenerate=true."
      });
    }

    const priorReconcile =
      hasPriorPending && priorSr.pendingOperation !== "label"
        ? await reconcilePendingShiprocketOperation(locked, "label", {
            hasPriorPending
          })
        : {
            reconciled: false,
            completed: Boolean(priorSr.labelUrl && !req.body?.forceRegenerate),
            updateFields: priorSr.labelUrl ? { "shiprocket.labelUrl": priorSr.labelUrl } : {}
          };
    if (priorReconcile.completed && priorReconcile.updateFields?.["shiprocket.labelUrl"]) {
      const committed = await commitShiprocketResultWithLock(orderId, lockKey, {
        ...priorReconcile.updateFields,
        ...RELEASE_LOCK_FIELDS
      });
      activeLockKey = "";
      return res.json({
        success: true,
        reconciled: true,
        labelUrl: committed.shiprocket?.labelUrl || locked.shiprocket?.labelUrl,
        order: committed.toObject ? committed.toObject() : committed
      });
    }

    const reconciledExtraSet = extractReconciledProviderMetadata(priorReconcile);
    const activeDoc = await assertAndRenewShiprocketLease(orderId, lockKey, "label", {
      extraSet: reconciledExtraSet
    });

    let label;
    try {
      label = await generateLabel({ shipmentId: activeDoc.shiprocket?.shipmentId || locked.shiprocket.shipmentId });
    } catch (providerErr) {
      const ambiguous = isAmbiguousProviderError(providerErr);
      await releaseShiprocketLock(orderId, lockKey, {
        "shiprocket.operationState": ambiguous ? "ambiguous_timeout" : "idle",
        "shiprocket.pendingOperation": ambiguous ? "label" : "",
        "shiprocket.lastError": providerErr.message || "Failed to generate shipping label."
      });
      activeLockKey = "";
      return res.status(providerErr.statusCode || (ambiguous ? 504 : 502)).json({
        success: false,
        recoverable: ambiguous,
        message: ambiguous
          ? "Shipping label request timed out with an unknown provider outcome. Retries will not blindly repeat POST."
          : providerErr.message || "Failed to generate shipping label."
      });
    }

    let updatedOrder;
    try {
      updatedOrder = await commitShiprocketResultWithLock(orderId, lockKey, {
        "shiprocket.labelUrl": label.labelUrl,
        "shiprocket.lastError": "",
        "shiprocket.lastSyncedAt": new Date(),
        ...RELEASE_LOCK_FIELDS
      });
      activeLockKey = "";
    } catch (saveErr) {
      if (saveErr?.isLeaseLost) {
        activeLockKey = "";
        return res.status(409).json({ success: false, message: saveErr.message });
      }
      await releaseShiprocketLock(orderId, lockKey, {
        "shiprocket.operationState": "local_save_failed",
        "shiprocket.pendingOperation": "label",
        "shiprocket.lastError": saveErr?.message || "Local DB save failed after label generation"
      });
      activeLockKey = "";
      return res.status(500).json({
        success: false,
        recoverable: true,
        message: "Label was generated, but local database save failed."
      });
    }

    return res.json({
      success: true,
      labelUrl: label.labelUrl,
      order: updatedOrder.toObject ? updatedOrder.toObject() : updatedOrder
    });
  } catch (error) {
    if (error?.isLeaseLost) {
      activeLockKey = "";
      return res.status(409).json({ success: false, message: error.message });
    }
    if (activeLockKey) {
      await releaseShiprocketLock(orderId, activeLockKey, {
        "shiprocket.operationState": error?.isAmbiguous ? "ambiguous_timeout" : "local_save_failed"
      });
    }
    return res.status(error.statusCode || 502).json({
      success: false,
      recoverable: Boolean(error?.isAmbiguous),
      message: error.message || "Failed to generate shipping label."
    });
  } finally {
    if (heartbeat) heartbeat.stop();
  }
});

// POST /api/shipping/orders/:orderId/manifest (Admin)
router.post("/orders/:orderId/manifest", protect, requireAdmin, idempotencyGuard({ scope: "sr_manifest" }), async (req, res) => {
  const orderId = req.params.orderId.trim().toUpperCase();
  let activeLockKey = "";
  let heartbeat = null;

  try {
    const order = await Order.findOne({ id: orderId });
    if (!order) {
      return res.status(404).json({ success: false, message: "Order not found." });
    }
    if (order.status === "Delivered" || order.shipmentStatus === "Delivered") {
      return res.status(400).json({ success: false, message: "Cannot generate a pickup manifest for a delivered order." });
    }
    if (order.status === "Cancelled" || order.shipmentStatus === "Cancelled") {
      return res.status(400).json({ success: false, message: "Cannot generate a pickup manifest for a cancelled order." });
    }
    if (!order.shiprocket?.shipmentId) {
      return res.status(400).json({ success: false, message: "Create the Shiprocket shipment before generating a manifest." });
    }

    const lease = await acquireShiprocketLock(orderId, "manifest");
    if (!lease) {
      return res.status(409).json({
        success: false,
        message: "Another Shiprocket operation is already in progress for this order."
      });
    }
    const { locked, lockKey, hasPriorPending } = lease;
    activeLockKey = lockKey;
    heartbeat = startShiprocketLeaseHeartbeat(orderId, lockKey);

    const priorSr = locked?.shiprocket || {};
    const hasPendingSameOp =
      hasPriorPending &&
      priorSr.pendingOperation === "manifest" &&
      ["in_progress", "ambiguous_timeout", "local_save_failed"].includes(priorSr.operationState);

    if (hasPendingSameOp && !priorSr.manifestUrl && req.body?.forceRegenerate !== true) {
      await releaseShiprocketLock(orderId, lockKey, {
        "shiprocket.operationState": "ambiguous_timeout",
        "shiprocket.pendingOperation": "manifest"
      });
      activeLockKey = "";
      return res.status(409).json({
        success: false,
        recoverable: true,
        ambiguousPendingOperation: "manifest",
        message:
          "Previous manifest generation timed out or did not confirm persistence. Refusing blind duplicate POST; confirm in Shiprocket or retry with forceRegenerate=true."
      });
    }

    const priorReconcile =
      hasPriorPending && priorSr.pendingOperation !== "manifest"
        ? await reconcilePendingShiprocketOperation(locked, "manifest", {
            hasPriorPending
          })
        : {
            reconciled: false,
            completed: Boolean(priorSr.manifestUrl && !req.body?.forceRegenerate),
            updateFields: priorSr.manifestUrl ? { "shiprocket.manifestUrl": priorSr.manifestUrl } : {}
          };
    if (priorReconcile.completed && priorReconcile.updateFields?.["shiprocket.manifestUrl"]) {
      const committed = await commitShiprocketResultWithLock(orderId, lockKey, {
        ...priorReconcile.updateFields,
        ...RELEASE_LOCK_FIELDS
      });
      activeLockKey = "";
      return res.json({
        success: true,
        reconciled: true,
        manifestUrl: committed.shiprocket?.manifestUrl || locked.shiprocket?.manifestUrl,
        order: committed.toObject ? committed.toObject() : committed
      });
    }

    const reconciledExtraSet = extractReconciledProviderMetadata(priorReconcile);
    const activeDoc = await assertAndRenewShiprocketLease(orderId, lockKey, "manifest", {
      extraSet: reconciledExtraSet
    });

    let manifest;
    try {
      manifest = await generateManifest({ shipmentId: activeDoc.shiprocket?.shipmentId || locked.shiprocket.shipmentId });
    } catch (providerErr) {
      const ambiguous = isAmbiguousProviderError(providerErr);
      await releaseShiprocketLock(orderId, lockKey, {
        "shiprocket.operationState": ambiguous ? "ambiguous_timeout" : "idle",
        "shiprocket.pendingOperation": ambiguous ? "manifest" : "",
        "shiprocket.lastError": providerErr.message || "Failed to generate pickup manifest."
      });
      activeLockKey = "";
      return res.status(providerErr.statusCode || (ambiguous ? 504 : 502)).json({
        success: false,
        recoverable: ambiguous,
        message: ambiguous
          ? "Pickup manifest request timed out with an unknown provider outcome. Retries will not blindly repeat POST."
          : providerErr.message || "Failed to generate pickup manifest."
      });
    }

    let updatedOrder;
    try {
      updatedOrder = await commitShiprocketResultWithLock(orderId, lockKey, {
        "shiprocket.manifestUrl": manifest.manifestUrl,
        "shiprocket.lastError": "",
        "shiprocket.lastSyncedAt": new Date(),
        ...RELEASE_LOCK_FIELDS
      });
      activeLockKey = "";
    } catch (saveErr) {
      if (saveErr?.isLeaseLost) {
        activeLockKey = "";
        return res.status(409).json({ success: false, message: saveErr.message });
      }
      await releaseShiprocketLock(orderId, lockKey, {
        "shiprocket.operationState": "local_save_failed",
        "shiprocket.pendingOperation": "manifest",
        "shiprocket.lastError": saveErr?.message || "Local DB save failed after manifest generation"
      });
      activeLockKey = "";
      return res.status(500).json({
        success: false,
        recoverable: true,
        message: "Manifest was generated, but local database save failed."
      });
    }

    return res.json({
      success: true,
      manifestUrl: manifest.manifestUrl,
      order: updatedOrder.toObject ? updatedOrder.toObject() : updatedOrder
    });
  } catch (error) {
    if (error?.isLeaseLost) {
      activeLockKey = "";
      return res.status(409).json({ success: false, message: error.message });
    }
    if (activeLockKey) {
      await releaseShiprocketLock(orderId, activeLockKey, {
        "shiprocket.operationState": error?.isAmbiguous ? "ambiguous_timeout" : "local_save_failed"
      });
    }
    return res.status(error.statusCode || 502).json({
      success: false,
      recoverable: Boolean(error?.isAmbiguous),
      message: error.message || "Failed to generate pickup manifest."
    });
  } finally {
    if (heartbeat) heartbeat.stop();
  }
});

// POST /api/shipping/orders/:orderId/track (Admin)
router.post("/orders/:orderId/track", protect, requireAdmin, idempotencyGuard({ scope: "sr_track" }), async (req, res) => {
  try {
    const orderId = req.params.orderId.trim().toUpperCase();
    const order = await Order.findOne({ id: orderId });
    if (!order) {
      return res.status(404).json({ success: false, message: "Order not found." });
    }

    const tracking = await syncOrderTrackingFromShiprocket(order, { force: true });
    const latestOrder = tracking?.skipped ? (await Order.findOne({ id: orderId })) || order : order;
    return res.json({
      success: true,
      tracking,
      order: latestOrder.toObject ? latestOrder.toObject() : latestOrder
    });
  } catch (error) {
    return res.status(error.statusCode || 502).json({
      success: false,
      message: error.message || "Failed to sync tracking from Shiprocket."
    });
  }
});

// POST /api/shipping/orders/:orderId/cancel (Admin)
router.post("/orders/:orderId/cancel", protect, requireAdmin, idempotencyGuard({ scope: "sr_cancel" }), async (req, res) => {
  const orderId = req.params.orderId.trim().toUpperCase();
  let activeLockKey = "";
  let heartbeat = null;

  try {
    const order = await Order.findOne({ id: orderId });
    if (!order) {
      return res.status(404).json({ success: false, message: "Order not found." });
    }
    if (order.shipmentStatus === "Delivered") {
      return res.status(400).json({ success: false, message: "Delivered shipments cannot be cancelled." });
    }
    if (order.shipmentStatus === "Cancelled") {
      return res.json({ success: true, idempotent: true, order: order.toObject() });
    }

    const lease = await acquireShiprocketLock(orderId, "cancel");
    if (!lease) {
      return res.status(409).json({
        success: false,
        message: "Another Shiprocket operation is already in progress for this order."
      });
    }
    const { locked, lockKey, hasPriorPending } = lease;
    activeLockKey = lockKey;
    heartbeat = startShiprocketLeaseHeartbeat(orderId, lockKey);

    const priorReconcile = await reconcilePendingShiprocketOperation(locked, "cancel", {
      hasPriorPending
    });
    if (priorReconcile.completed) {
      const committed = await commitShiprocketResultWithLock(orderId, lockKey, {
        ...priorReconcile.updateFields,
        ...RELEASE_LOCK_FIELDS
      });
      activeLockKey = "";
      return res.json({
        success: true,
        reconciled: true,
        order: committed.toObject ? committed.toObject() : committed
      });
    }

    const reconciledExtraSet = extractReconciledProviderMetadata(priorReconcile);
    const activeOrderIdToCancel =
      reconciledExtraSet["shiprocket.orderId"] || locked.shiprocket?.orderId || null;

    if (activeOrderIdToCancel) {
      let renewedOrder;
      try {
        renewedOrder = await assertAndRenewShiprocketLease(orderId, lockKey, "cancel", {
          extraSet: reconciledExtraSet
        });
      } catch (persistErr) {
        if (persistErr?.isLeaseLost) {
          activeLockKey = "";
          return res.status(409).json({ success: false, message: persistErr.message });
        }
        await releaseShiprocketLock(orderId, lockKey, {
          "shiprocket.lastError": persistErr?.message || "Failed to persist reconciled provider metadata before cancellation."
        });
        activeLockKey = "";
        return res.status(500).json({
          success: false,
          recoverable: true,
          message: "Failed to persist recovered shipment metadata; aborting cancellation safely."
        });
      }

      const srOrderIdForCancel = renewedOrder?.shiprocket?.orderId || activeOrderIdToCancel;
      try {
        await cancelShiprocketOrders([srOrderIdForCancel]);
      } catch (providerErr) {
        if (isAmbiguousProviderError(providerErr)) {
          try {
            const reconciledState = await reconcileShiprocketState({
              channelOrderId: locked.id,
              shiprocketOrderId: srOrderIdForCancel
            });
            if (reconciledState?.mappedStatus === "Cancelled") {
              const committed = await commitShiprocketResultWithLock(orderId, lockKey, {
                ...reconciledExtraSet,
                shipmentStatus: "Cancelled",
                "shiprocket.lastError": "",
                "shiprocket.lastSyncedAt": new Date(),
                ...RELEASE_LOCK_FIELDS
              });
              activeLockKey = "";
              return res.json({
                success: true,
                reconciled: true,
                order: committed.toObject ? committed.toObject() : committed
              });
            }
          } catch (reconcileCheckErr) {
            if (reconcileCheckErr?.isLeaseLost) {
              activeLockKey = "";
              return res.status(409).json({ success: false, message: reconcileCheckErr.message });
            }
          }

          await releaseShiprocketLock(orderId, lockKey, {
            ...reconciledExtraSet,
            "shiprocket.operationState": "ambiguous_timeout",
            "shiprocket.pendingOperation": "cancel",
            "shiprocket.lastError": providerErr.message || "Cancel request timed out; reconciliation pending."
          });
          activeLockKey = "";

          return res.status(providerErr.statusCode || 504).json({
            success: false,
            recoverable: true,
            message: "Shiprocket cancellation timed out and state is unconfirmed. Retry will reconcile before cancelling again.",
            order: locked.toObject ? locked.toObject() : locked
          });
        }

        await releaseShiprocketLock(orderId, lockKey, {
          ...reconciledExtraSet,
          "shiprocket.operationState": "idle",
          "shiprocket.pendingOperation": "",
          "shiprocket.lastError": providerErr.message || "Failed to cancel Shiprocket shipment."
        });
        activeLockKey = "";
        return res.status(providerErr.statusCode || 502).json({
          success: false,
          message: providerErr.message || "Failed to cancel Shiprocket shipment."
        });
      }
    }

    const committedOrder = await commitShiprocketResultWithLock(orderId, lockKey, {
      ...reconciledExtraSet,
      shipmentStatus: "Cancelled",
      "shiprocket.lastError": "",
      "shiprocket.lastSyncedAt": new Date(),
      ...RELEASE_LOCK_FIELDS
    });
    activeLockKey = "";

    return res.json({
      success: true,
      order: committedOrder.toObject ? committedOrder.toObject() : committedOrder
    });
  } catch (error) {
    if (error?.isLeaseLost) {
      activeLockKey = "";
      return res.status(409).json({ success: false, message: error.message });
    }
    if (activeLockKey) {
      await releaseShiprocketLock(orderId, activeLockKey, {
        "shiprocket.operationState": error?.isAmbiguous ? "ambiguous_timeout" : "idle"
      });
    }
    return res.status(error.statusCode || 502).json({
      success: false,
      recoverable: Boolean(error?.isAmbiguous),
      message: error.message || "Failed to cancel Shiprocket shipment."
    });
  } finally {
    if (heartbeat) heartbeat.stop();
  }
});

// POST /api/shipping/webhook - Verified Shiprocket tracking webhook (never mutates paymentStatus)
router.post("/webhook", async (req, res) => {
  try {
    const auth = verifyShiprocketWebhookToken(req);
    if (!auth.ok) {
      return res.status(auth.statusCode).json({
        success: false,
        message:
          auth.reason === "webhook_not_configured"
            ? "Shiprocket webhook verification token is not configured."
            : "Unauthorized webhook request."
      });
    }

    const payload = req.body || {};
    const awb = String(payload.awb || "").trim();
    const rawSrOrderId = payload.sr_order_id !== undefined && payload.sr_order_id !== null && payload.sr_order_id !== "" ? Number(payload.sr_order_id) : null;
    const srOrderId = rawSrOrderId !== null && Number.isFinite(rawSrOrderId) && rawSrOrderId > 0 ? rawSrOrderId : null;
    const channelOrderId = String(payload.order_id || "").trim().toUpperCase();

    if (!awb && !srOrderId && !channelOrderId) {
      return res.status(400).json({
        success: false,
        message: "Webhook payload missing shipment identifiers."
      });
    }

    const lookups = [];
    if (awb) {
      lookups.push({ kind: "awb", value: awb, query: { $or: [{ "shiprocket.awb": awb }, { awb }] } });
    }
    if (srOrderId) {
      lookups.push({ kind: "sr_order_id", value: srOrderId, query: { "shiprocket.orderId": srOrderId } });
    }
    if (channelOrderId) {
      lookups.push({
        kind: "order_id",
        value: channelOrderId,
        query: { $or: [{ id: channelOrderId }, { "shiprocket.channelOrderId": channelOrderId }] }
      });
    }

    const resolvedDocs = await Promise.all(lookups.map((l) => Order.findOne(l.query)));
    const matchedNonNull = resolvedDocs.filter(Boolean);
    if (matchedNonNull.length === 0) {
      return res.status(200).json({ success: true, ignored: true, reason: "order_not_found" });
    }

    const distinctIds = new Set(
      matchedNonNull.map((d) => String(d.id || d._id || "").trim().toUpperCase()).filter(Boolean)
    );
    if (distinctIds.size > 1) {
      return res.status(200).json({
        success: true,
        ignored: true,
        reason: "conflicting_order_identifiers"
      });
    }

    const order = matchedNonNull[0];
    const matchedAwb = String(order.shiprocket?.awb || order.awb || "").trim();
    const matchedSrOrderId = order.shiprocket?.orderId ? Number(order.shiprocket.orderId) : null;
    const matchedOrderId = String(order.id || "").trim().toUpperCase();

    if (
      (awb && matchedAwb && matchedAwb !== awb) ||
      (srOrderId && matchedSrOrderId && matchedSrOrderId !== srOrderId) ||
      (channelOrderId && matchedOrderId && matchedOrderId !== channelOrderId)
    ) {
      return res.status(200).json({
        success: true,
        ignored: true,
        reason: "conflicting_order_identifiers"
      });
    }

    if (order.status === "Cancelled" || order.shipmentStatus === "Cancelled") {
      return res.status(200).json({ success: true, ignored: true, reason: "terminal_cancelled" });
    }
    if (
      order.shiprocket?.pendingOperation === "cancel" ||
      ["cancel", "order_cancel"].includes(String(order.shiprocket?.lockOperation || ""))
    ) {
      return res.status(200).json({ success: true, ignored: true, reason: "cancellation_in_progress" });
    }

    const statusText = payload.current_status || payload.shipment_status || "";
    const statusId = payload.current_status_id ?? payload.shipment_status_id ?? null;
    const eventTs = String(payload.current_timestamp || "");

    const eventKey = crypto
      .createHash("sha256")
      .update(`${awb}|${srOrderId || ""}|${channelOrderId}|${statusText}|${statusId || ""}|${eventTs}`)
      .digest("hex");

    order.shiprocket = order.shiprocket || {};
    const processed = Array.isArray(order.shiprocket.processedWebhookKeys)
      ? order.shiprocket.processedWebhookKeys
      : [];

    if (processed.includes(eventKey)) {
      return res.json({ success: true, duplicate: true });
    }

    if (order.status === "Delivered" || order.shipmentStatus === "Delivered") {
      return res.status(200).json({ success: true, ignored: true, reason: "terminal_delivered" });
    }

    const mappedStatus = mapShiprocketStatus(statusText, statusId);
    if (!shouldApplyShipmentStatusUpdate(order.shipmentStatus, mappedStatus)) {
      return res.status(200).json({ success: true, ignored: true, reason: "stale_status_regression" });
    }
    const blockingStatuses = getRegressionBlockingStatuses(mappedStatus);
    const scans = Array.isArray(payload.scans)
      ? payload.scans
      : Array.isArray(payload.tracking_data)
      ? payload.tracking_data
      : [];

    const trackingUpdate = {
      courierName: payload.courier_name || order.shiprocket.courierName || "",
      etd: payload.etd || order.shiprocket.etd || "",
      shipmentStatus: mappedStatus,
      events: scans.map((s) => ({
        date: s.date || "",
        status: s.status || s["sr-status-label"] || "",
        activity: s.activity || "",
        location: s.location || "",
        srStatus: String(s["sr-status"] || "")
      }))
    };

    const webhookSet = {
      "shiprocket.lastSyncedAt": new Date(),
      "shiprocket.lastError": ""
    };
    if (trackingUpdate.courierName) {
      webhookSet["shiprocket.courierName"] = trackingUpdate.courierName;
    }
    if (trackingUpdate.etd) {
      webhookSet["shiprocket.etd"] = trackingUpdate.etd;
      webhookSet.estimatedDelivery = trackingUpdate.etd;
    }
    if (trackingUpdate.events.length > 0) {
      webhookSet["shiprocket.trackingEvents"] = trackingUpdate.events;
    }
    if (trackingUpdate.shipmentStatus) {
      webhookSet.shipmentStatus = trackingUpdate.shipmentStatus;
      if (
        (trackingUpdate.shipmentStatus === "In Transit" ||
          trackingUpdate.shipmentStatus === "Out for Delivery") &&
        order.status === "Processing"
      ) {
        webhookSet.status = "Shipped";
      } else if (trackingUpdate.shipmentStatus === "Delivered") {
        webhookSet.status = "Delivered";
      }
    }
    if (awb && !order.shiprocket.awb) {
      webhookSet["shiprocket.awb"] = awb;
      webhookSet.awb = awb;
    }

    const canAtomicWebhook =
      mongoose.connection?.readyState === 1 ||
      (typeof Order.findOneAndUpdate === "function" &&
        Order.findOneAndUpdate !== mongoose.Model.findOneAndUpdate);

    let persistedOrder = order;
    if (canAtomicWebhook) {
      const updated = await Order.findOneAndUpdate(
        {
          id: order.id,
          status: { $nin: ["Cancelled", "Delivered"] },
          shipmentStatus: { $nin: blockingStatuses },
          "shiprocket.processedWebhookKeys": { $ne: eventKey },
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
        {
          $set: webhookSet,
          $push: {
            "shiprocket.processedWebhookKeys": {
              $each: [eventKey],
              $slice: -50
            }
          }
        },
        { new: true }
      );
      if (!updated) {
        const latest = await Order.findOne({ id: order.id });
        const latestKeys = latest?.shiprocket?.processedWebhookKeys;
        if (Array.isArray(latestKeys) && latestKeys.includes(eventKey)) {
          return res.json({ success: true, duplicate: true });
        }
        return res.status(200).json({ success: true, ignored: true, reason: "concurrent_terminal_or_cancellation" });
      }
      persistedOrder = updated;
    } else {
      applyTrackingUpdateToOrder(order, trackingUpdate);
      if (awb && !order.shiprocket.awb) {
        order.shiprocket.awb = awb;
        order.awb = awb;
      }
      order.shiprocket.processedWebhookKeys = [...processed, eventKey].slice(-50);
      await order.save();
    }

    return res.json({ success: true, shipmentStatus: persistedOrder.shipmentStatus });
  } catch (error) {
    console.error("Shiprocket webhook error:", error);
    return res.status(500).json({ success: false, message: "Failed to process Shiprocket webhook." });
  }
});

module.exports = router;
