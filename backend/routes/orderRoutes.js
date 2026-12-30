const express = require("express");
const mongoose = require("mongoose");
const Order = require("../models/Order");
const RollbackFailure = require("../models/RollbackFailure");
const { protect, requireAdmin, optionalAuth } = require("../middleware/auth");
const { idempotencyGuard } = require("../middleware/idempotency");
const { createRateLimiter } = require("../middleware/security");
const {
  finalizeVerifiedOrder,
  restoreOrderStockForCancellation,
  reconcileRollbackFailure,
  sendSafeRouteError,
  signOrderTrackingToken,
  verifyOrderTrackingToken
} = require("../utils/orderHelper");
const {
  getShiprocketConfig,
  cancelShiprocketOrders,
  reconcileShiprocketState
} = require("../config/shiprocket");
const {
  acquireShiprocketLock,
  assertAndRenewShiprocketLease,
  extractReconciledProviderMetadata,
  reconcilePendingShiprocketOperation,
  startShiprocketLeaseHeartbeat,
  releaseShiprocketLock,
  syncOrderTrackingFromShiprocket
} = require("../utils/shippingHelper");

const router = express.Router();

const ALLOWED_ADMIN_STATUS_TRANSITIONS = {
  Processing: ["Shipped", "Delivered", "Cancelled"],
  Shipped: ["Delivered", "Cancelled"],
  Delivered: [],
  Cancelled: []
};

const trackOrderLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 30,
  message: "Too many tracking requests. Please wait a few minutes before trying again."
});

// POST /api/orders - Admin-only manual/backoffice order creation; customer checkouts must verify payment via /api/payments/razorpay/verify
router.post("/", protect, idempotencyGuard({ scope: "order_create" }), async (req, res) => {
  try {
    if (req.user?.role !== "admin") {
      return res.status(403).json({
        success: false,
        message: "Direct Paid order creation is restricted. Complete payment verification via /api/payments/razorpay/verify."
      });
    }
    const idempotencyKey = String(
      req.headers["x-idempotency-key"] || req.body?.idempotencyKey || ""
    ).trim();
    const {
      email,
      customer,
      firstName,
      lastName,
      address,
      apartment,
      city,
      state,
      pincode,
      phone,
      paymentMethod = "razorpay",
      paymentId = "",
      shippingMethod = "standard",
      discountCode = "",
      items = []
    } = req.body;

    const fullName = (customer || `${firstName || ""} ${lastName || ""}`).trim();
    if (!fullName || !email || !address || !city) {
      return res.status(400).json({
        success: false,
        message: "Customer name, email, shipping address, and city are required."
      });
    }

    if (String(paymentMethod).toLowerCase() === "cod") {
      return res.status(400).json({
        success: false,
        message: "Cash on Delivery is disabled. Please complete payment via Razorpay (UPI, Card, or NetBanking)."
      });
    }

    const normalizedMethod = ["razorpay", "online", "upi", "card", "netbanking"].includes(paymentMethod)
      ? paymentMethod
      : "razorpay";
    const paymentLabelMap = {
      razorpay: "Razorpay Online",
      online: "Prepaid UPI",
      upi: "Prepaid UPI / QR",
      card: "Prepaid Credit / Debit Card",
      netbanking: "Prepaid NetBanking"
    };

    const order = await finalizeVerifiedOrder({
      user: req.user || null,
      customer: fullName,
      email,
      phone,
      address,
      apartment,
      city,
      state,
      pincode,
      shippingMethod,
      discountCode,
      items,
      paymentLabel: paymentLabelMap[normalizedMethod] || "Razorpay Online",
      paymentMethod: normalizedMethod,
      paymentStatus: "Paid",
      paymentId,
      idempotencyKey
    });

    return res.status(201).json({
      success: true,
      order
    });
  } catch (error) {
    return sendSafeRouteError(res, error, "Failed to place order.", "Create order");
  }
});

// GET /api/orders/track/:trackingId - Public shipment tracking for /contact (stricter rate limit, redacted unless authorized)
router.get("/track/:trackingId", trackOrderLimiter, optionalAuth, async (req, res) => {
  try {
    const rawId = req.params.trackingId.trim().toUpperCase();
    const order = await Order.findOne({
      $or: [{ id: rawId }, { awb: rawId }, { "shiprocket.awb": rawId }]
    });

    if (!order) {
      return res.status(404).json({
        success: false,
        message: "Order ID or AWB number not found."
      });
    }

    const srCfg = getShiprocketConfig();
    const activeAwb = order.shiprocket?.awb || order.awb || "";

    const providedTrackingToken = String(
      req.headers["x-tracking-token"] || (typeof req.query?.token === "string" ? req.query.token : "")
    ).trim();
    const isAuthorizedForTrackingDetails = Boolean(
      (req.user &&
        (req.user.role === "admin" ||
          (order.user && String(order.user) === String(req.user._id)))) ||
        verifyOrderTrackingToken(order, providedTrackingToken)
    );

    if (isAuthorizedForTrackingDetails && srCfg.active && activeAwb) {
      try {
        await syncOrderTrackingFromShiprocket(order);
      } catch {
        // Return stored tracking state gracefully if Shiprocket API is temporarily unreachable
      }
    }

    const shipmentStatus = order.shipmentStatus || "Not Created";
    const courierName = order.shiprocket?.courierName || "";
    const rawEvents = Array.isArray(order.shiprocket?.trackingEvents)
      ? order.shiprocket.trackingEvents
      : [];
    const trackingEvents = isAuthorizedForTrackingDetails
      ? rawEvents.map((ev) => ({
          date: ev.date || "",
          status: ev.status || "",
          activity: ev.activity || "",
          location: ev.location || "",
          srStatus: ev.srStatus || ""
        }))
      : rawEvents.map((ev) => ({
          date: ev.date || "",
          status: ev.status || "",
          activity: ev.status || "Shipment status updated"
        }));
    const etd = order.shiprocket?.etd || order.estimatedDelivery || "";

    const fallbackStatusLabelMap = {
      Processing: "Order Confirmed & Preparing at Studio",
      Shipped: courierName ? `In Transit with ${courierName}` : "Shipped",
      Delivered: "Delivered Successfully",
      Cancelled: "Order Cancelled"
    };

    let displayStatus;
    if (order.status === "Cancelled") {
      displayStatus = "Order Cancelled";
    } else if (order.status === "Delivered") {
      displayStatus =
        shipmentStatus === "Delivered"
          ? courierName
            ? `Delivered (${courierName})`
            : "Delivered"
          : "Delivered (Completed by Store)";
    } else if (shipmentStatus !== "Not Created") {
      displayStatus = courierName ? `${shipmentStatus} (${courierName})` : shipmentStatus;
    } else {
      displayStatus = fallbackStatusLabelMap[order.status] || order.status;
    }

    const trackingPayload = {
      id: order.id,
      awb: activeAwb,
      courierName,
      status: displayStatus,
      shipmentStatus,
      rawStatus: order.status,
      estimatedDelivery: order.status === "Delivered" || shipmentStatus === "Delivered" ? "Delivered" : etd,
      date: order.date,
      trackingEvents
    };

    if (isAuthorizedForTrackingDetails) {
      trackingPayload.origin = order.origin || "V-MIND Warehouse, Jaipur, Rajasthan";
      trackingPayload.destination = order.city;
    } else {
      trackingPayload.detailsRestricted = true;
    }

    return res.json({
      success: true,
      tracking: trackingPayload
    });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Tracking lookup failed." });
  }
});

// GET /api/orders/my - Orders owned exclusively by currently authenticated user
router.get("/my", protect, async (req, res) => {
  try {
    const orders = await Order.find({ user: req.user._id })
      .sort({ createdAt: -1 })
      .lean();

    const decoratedOrders = orders.map((ord) => ({
      ...ord,
      trackingToken: signOrderTrackingToken(ord)
    }));

    return res.json({ success: true, count: decoratedOrders.length, orders: decoratedOrders });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Failed to fetch your orders." });
  }
});

// GET /api/orders - Admin all orders list
router.get("/", protect, requireAdmin, async (req, res) => {
  try {
    const { status, search } = req.query;
    const query = {};

    if (status && status !== "all") {
      query.status = new RegExp(`^${status}$`, "i");
    }

    if (search && search.trim()) {
      const regex = new RegExp(search.trim(), "i");
      query.$or = [{ id: regex }, { customer: regex }, { city: regex }, { email: regex }];
    }

    const orders = await Order.find(query).sort({ createdAt: -1 }).lean();
    return res.json({ success: true, count: orders.length, orders });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Failed to fetch orders." });
  }
});

async function executeOrderCancellation({ order, expectedStatus, reason, refundIfPaid = true }) {
  const orderId = order.id;
  const shipmentStatus = order.shipmentStatus || "Not Created";
  const srMeta = order.shiprocket || {};
  const hasActiveShipment = Boolean(
    srMeta.orderId &&
      shipmentStatus !== "Not Created" &&
      shipmentStatus !== "Cancelled"
  );
  const hasPendingShiprocketWork = Boolean(
    srMeta.pendingOperation ||
      ["in_progress", "ambiguous_timeout", "local_save_failed"].includes(srMeta.operationState) ||
      srMeta.bookingLockKey
  );
  const needsShiprocketCoordination = hasActiveShipment || hasPendingShiprocketWork;

  let lockKey = "";
  let heartbeat = null;
  let effectiveSrOrderId = srMeta.orderId || null;
  let reconciledExtraSet = {};
  let providerConfirmedCancelled = false;

  if (needsShiprocketCoordination) {
    const cfg = getShiprocketConfig();
    if (!cfg.active) {
      // Never clear another worker's lock or touch lock fields when this path never acquired the lock
      const canUpdateOne =
        mongoose.connection?.readyState === 1 ||
        (typeof Order.updateOne === "function" && Order.updateOne !== mongoose.Model.updateOne);
      if (canUpdateOne) {
        await Order.updateOne(
          { id: orderId },
          {
            $set: {
              cancellationState: "cancel_pending_provider",
              "shiprocket.lastError": "Shiprocket API is disabled; cannot confirm shipment cancellation."
            }
          }
        ).catch(() => {});
      }
      return {
        statusCode: 503,
        body: {
          success: false,
          recoverable: true,
          message:
            "This order has an active Shiprocket shipment or pending operation, but Shiprocket integration is currently disabled. Cancel the shipment in Shiprocket or enable the integration before cancelling the order."
        }
      };
    }

    const lease = await acquireShiprocketLock(orderId, "order_cancel");
    if (!lease) {
      return {
        statusCode: 409,
        body: {
          success: false,
          message: "A Shiprocket operation is currently in progress for this order. Please wait and try again."
        }
      };
    }
    const { locked, hasPriorPending } = lease;
    lockKey = lease.lockKey;
    heartbeat = startShiprocketLeaseHeartbeat(orderId, lockKey);

    try {
      // Reconcile any prior crashed/ambiguous Shiprocket state BEFORE issuing a new cancellation POST
      if (hasPriorPending) {
        const priorReconcile = await reconcilePendingShiprocketOperation(locked, "cancel", {
          hasPriorPending: true
        });
        reconciledExtraSet = extractReconciledProviderMetadata(priorReconcile);
        effectiveSrOrderId =
          reconciledExtraSet["shiprocket.orderId"] ||
          locked.shiprocket?.orderId ||
          effectiveSrOrderId;

        if (priorReconcile.completed) {
          // Provider already confirms shipment is Cancelled; persist reconciled state without repeating POST /orders/cancel
          await assertAndRenewShiprocketLease(orderId, lockKey, "", {
            extraSet: reconciledExtraSet
          });
          providerConfirmedCancelled = true;
        }
      }

      if (!providerConfirmedCancelled && effectiveSrOrderId) {
        // Atomically persist reconciled metadata + pendingOperation="cancel" while verifying exact lock ownership
        await assertAndRenewShiprocketLease(orderId, lockKey, "cancel", {
          extraSet: reconciledExtraSet
        });
        await cancelShiprocketOrders([effectiveSrOrderId]);
        providerConfirmedCancelled = true;
      } else if (!providerConfirmedCancelled && !effectiveSrOrderId && hasPriorPending) {
        // Prior crashed create left no shipment at Shiprocket; verify lease & persist clean reconciled metadata
        await assertAndRenewShiprocketLease(orderId, lockKey, "", {
          extraSet: reconciledExtraSet
        });
      }
    } catch (srErr) {
      heartbeat.stop();
      if (srErr?.isLeaseLost) {
        return {
          statusCode: 409,
          body: {
            success: false,
            message: srErr.message
          }
        };
      }

      if (srErr?.isAmbiguous) {
        // Reconcile GET failed or timed out; retain ambiguous state and NEVER clear existing pendingOperation
        await releaseShiprocketLock(orderId, lockKey, {
          cancellationState: "cancel_pending_provider",
          "shiprocket.operationState": "ambiguous_timeout",
          "shiprocket.lastError": srErr.message || "Shiprocket state reconciliation timed out."
        });
        return {
          statusCode: srErr.statusCode || 504,
          body: {
            success: false,
            recoverable: true,
            message:
              "Previous Shiprocket operation state could not be confirmed before cancelling. Order remains active until provider state is resolved cleanly.",
            order
          }
        };
      }

      // Check for DB persistence failure during assertAndRenewShiprocketLease
      const isProviderHttpErr = Boolean(srErr?.shiprocketData || srErr?.isTimeout || (srErr?.statusCode && srErr.statusCode >= 400));
      if (!isProviderHttpErr && srErr) {
        await releaseShiprocketLock(orderId, lockKey, {
          cancellationState: "cancel_pending_provider",
          "shiprocket.lastError": srErr?.message || "Failed to persist Shiprocket reconciliation state before cancellation."
        });
        return {
          statusCode: 500,
          body: {
            success: false,
            recoverable: true,
            message: "Failed to persist reconciled shipment metadata before cancellation. Aborting safely for retry."
          }
        };
      }

      const ambiguous = Boolean(srErr?.isTimeout || !srErr?.statusCode || srErr.statusCode >= 500);
      let confirmedCancelled = false;

      if (ambiguous && effectiveSrOrderId) {
        try {
          const reconciled = await reconcileShiprocketState({
            channelOrderId: orderId,
            shiprocketOrderId: effectiveSrOrderId
          });
          if (reconciled?.mappedStatus === "Cancelled") {
            confirmedCancelled = true;
            providerConfirmedCancelled = true;
          }
        } catch {
          // Reconciliation failed too; keep order in recoverable pending state
        }
      }

      if (!confirmedCancelled) {
        await releaseShiprocketLock(orderId, lockKey, {
          ...reconciledExtraSet,
          cancellationState: ambiguous ? "cancel_pending_provider" : "cancel_failed",
          "shiprocket.operationState": ambiguous ? "ambiguous_timeout" : "idle",
          "shiprocket.pendingOperation": ambiguous ? "cancel" : "",
          "shiprocket.lastError": srErr?.message || "Shiprocket shipment cancellation failed."
        });
        return {
          statusCode: srErr?.statusCode || (ambiguous ? 504 : 502),
          body: {
            success: false,
            recoverable: ambiguous,
            message: ambiguous
              ? "Shiprocket shipment cancellation timed out and could not be confirmed. The order was NOT cancelled yet so dispatch and inventory remain consistent. Please retry."
              : `Could not cancel active Shiprocket shipment (${srErr?.message || "provider error"}). Order cancellation aborted.`,
            order
          }
        };
      }
    } finally {
      if (heartbeat) heartbeat.stop();
    }
  }

  const updateFields = {
    ...reconciledExtraSet,
    status: "Cancelled",
    cancellationReason: reason,
    cancelledAt: new Date(),
    cancellationState: "completed"
  };

  if (needsShiprocketCoordination) {
    if (providerConfirmedCancelled || hasActiveShipment || effectiveSrOrderId) {
      updateFields.shipmentStatus = "Cancelled";
    }
    updateFields["shiprocket.lastError"] = "";
    updateFields["shiprocket.lastSyncedAt"] = new Date();
    updateFields["shiprocket.bookingLockKey"] = "";
    updateFields["shiprocket.lockOperation"] = "";
    updateFields["shiprocket.lockAcquiredAt"] = null;
    updateFields["shiprocket.lockExpiresAt"] = null;
    updateFields["shiprocket.operationState"] = "idle";
    updateFields["shiprocket.pendingOperation"] = "";
  }

  if (refundIfPaid && order.paymentStatus === "Paid") {
    updateFields.paymentStatus = "Refunded";
  }

  // Atomic conditional transition: if we acquired a Shiprocket lease lock, verify we still own it too
  const cancelFilter = {
    id: orderId,
    status: expectedStatus,
    shipmentStatus: { $ne: "Delivered" },
    inventoryRestored: { $ne: true },
    ...(lockKey ? { "shiprocket.bookingLockKey": lockKey } : {})
  };

  const cancelledOrder = await Order.findOneAndUpdate(
    cancelFilter,
    { $set: updateFields },
    { new: true }
  ).lean();

  if (!cancelledOrder) {
    if (lockKey) {
      await releaseShiprocketLock(orderId, lockKey);
    }
    return {
      statusCode: 409,
      body: {
        success: false,
        message: lockKey
          ? "Order cancellation could not be finalized because status or shipment lock ownership changed concurrently."
          : "Order was already cancelled or updated concurrently. Please refresh and try again."
      }
    };
  }

  const restockResult = await restoreOrderStockForCancellation(cancelledOrder, {
    primaryError: reason
  });

  if (!restockResult.ok) {
    return {
      statusCode: 500,
      body: {
        success: false,
        rollbackFailed: true,
        failures: restockResult.failures,
        message:
          "Order cancellation recorded, but inventory restoration failed and has been persisted for recovery.",
        order: cancelledOrder
      }
    };
  }

  return {
    statusCode: 200,
    body: {
      success: true,
      order: {
        ...cancelledOrder,
        inventoryRestored: true,
        rollbackStatus: "succeeded"
      }
    }
  };
}

// PATCH /api/orders/:id/status - Admin update fulfillment status with validated state transitions
router.patch("/:id/status", protect, requireAdmin, idempotencyGuard({ scope: "admin_order_status" }), async (req, res) => {
  try {
    const orderId = req.params.id.trim().toUpperCase();
    const { status } = req.body;
    const allowed = ["Processing", "Shipped", "Delivered", "Cancelled"];
    if (!allowed.includes(status)) {
      return res.status(400).json({ success: false, message: "Invalid order status." });
    }

    const existing = await Order.findOne({ id: orderId }).lean();
    if (!existing) {
      return res.status(404).json({ success: false, message: "Order not found." });
    }

    if (existing.status === status) {
      return res.json({ success: true, idempotent: true, order: existing });
    }

    const allowedNext = ALLOWED_ADMIN_STATUS_TRANSITIONS[existing.status] || [];
    if (!allowedNext.includes(status)) {
      return res.status(400).json({
        success: false,
        message: `Cannot transition order from '${existing.status}' to '${status}'.`
      });
    }

    if (status === "Cancelled") {
      if (existing.shipmentStatus === "Delivered") {
        return res.status(400).json({
          success: false,
          message: "Delivered shipments cannot be cancelled."
        });
      }

      const result = await executeOrderCancellation({
        order: existing,
        expectedStatus: existing.status,
        reason: "Cancelled by Store Admin",
        refundIfPaid: true
      });
      return res.status(result.statusCode).json(result.body);
    }

    const hasCancellationInProgress = Boolean(
      existing.shiprocket?.pendingOperation === "cancel" ||
        ["cancel", "order_cancel"].includes(String(existing.shiprocket?.lockOperation || "")) ||
        existing.cancellationState === "cancel_pending_provider"
    );
    if (hasCancellationInProgress) {
      return res.status(409).json({
        success: false,
        message: `Cannot manually mark order as '${status}' while cancellation is in progress or pending reconciliation.`
      });
    }

    const srMeta = existing.shiprocket || {};
    const hasActiveBookingLease = Boolean(
      srMeta.bookingLockKey &&
        srMeta.lockExpiresAt &&
        new Date(srMeta.lockExpiresAt).getTime() > Date.now()
    );
    if (hasActiveBookingLease) {
      return res.status(409).json({
        success: false,
        message: `Cannot manually mark order as '${status}' while a Shiprocket ${srMeta.lockOperation || "shipping"} operation is currently in progress. Please retry once finished.`
      });
    }

    const now = new Date();
    const updateSet = { status };
    if (status === "Delivered") {
      // Clear any active tracking lease so in-flight sync workers cannot overwrite terminal state
      updateSet["shiprocket.trackingSyncLockKey"] = "";
      updateSet["shiprocket.trackingSyncExpiresAt"] = null;
    }

    const updated = await Order.findOneAndUpdate(
      {
        id: orderId,
        status: existing.status,
        shipmentStatus: { $ne: "Cancelled" },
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
          },
          {
            $or: [
              { cancellationState: { $ne: "cancel_pending_provider" } },
              { cancellationState: { $exists: false } }
            ]
          },
          {
            $or: [
              { "shiprocket.bookingLockKey": "" },
              { "shiprocket.bookingLockKey": { $exists: false } },
              { "shiprocket.lockExpiresAt": { $lte: now } },
              { "shiprocket.lockExpiresAt": null },
              { "shiprocket.lockExpiresAt": { $exists: false } }
            ]
          }
        ]
      },
      { $set: updateSet },
      { new: true }
    ).lean();

    if (!updated) {
      return res.status(409).json({
        success: false,
        message: "Order status changed concurrently. Please refresh and try again."
      });
    }

    return res.json({ success: true, order: updated });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Failed to update order status." });
  }
});

// GET /api/orders/rollback-failures - Admin view of unresolved/resolved inventory rollback records
router.get("/rollback-failures", protect, requireAdmin, async (req, res) => {
  try {
    const rawStatus = req.query.status ? String(req.query.status).trim() : "";
    if (rawStatus && !["pending_recovery", "resolved"].includes(rawStatus)) {
      return res.status(400).json({
        success: false,
        message: "Invalid status filter. Expected pending_recovery or resolved."
      });
    }
    const statusFilter = rawStatus ? { status: rawStatus } : {};
    const records = await RollbackFailure.find(statusFilter).sort({ createdAt: -1 }).limit(100).lean();
    return res.json({ success: true, count: records.length, records });
  } catch {
    return res.status(500).json({ success: false, message: "Failed to fetch rollback failure records." });
  }
});

// POST /api/orders/rollback-failures/:key/reconcile - Admin safe idempotent rollback reconciliation
router.post(
  "/rollback-failures/:key/reconcile",
  protect,
  requireAdmin,
  idempotencyGuard({ scope: "rollback_reconcile" }),
  async (req, res) => {
    try {
      const result = await reconcileRollbackFailure(req.params.key);
      return res.status(result.ok ? 200 : 502).json({
        success: result.ok,
        alreadyResolved: Boolean(result.alreadyResolved),
        resolved: Boolean(result.resolved || result.alreadyResolved),
        record: result.record,
        failures: result.failures || [],
        couponError: result.couponError || ""
      });
    } catch (error) {
      return sendSafeRouteError(
        res,
        error,
        "Failed to reconcile rollback failure record.",
        "Reconcile rollback failure"
      );
    }
  }
);

// PATCH /api/orders/:id/cancel - Customer self-service order cancellation (coordinated with Shiprocket + atomic restock)
router.patch("/:id/cancel", protect, idempotencyGuard({ scope: "order_cancel" }), async (req, res) => {
  try {
    const orderId = req.params.id.trim().toUpperCase();
    const order = await Order.findOne({ id: orderId }).lean();

    if (!order) {
      return res.status(404).json({ success: false, message: "Order not found." });
    }

    const isOwner =
      req.user?.role === "admin" ||
      Boolean(order.user && req.user?._id && order.user.toString() === req.user._id.toString());

    if (!isOwner) {
      return res.status(403).json({ success: false, message: "Not authorized to cancel this order." });
    }

    if (order.status !== "Processing") {
      return res.status(400).json({
        success: false,
        message: `Orders in '${order.status}' stage cannot be cancelled online.`
      });
    }

    if (["In Transit", "Out for Delivery", "Delivered"].includes(order.shipmentStatus)) {
      return res.status(400).json({
        success: false,
        message: `Order shipment is already '${order.shipmentStatus}' and cannot be cancelled online.`
      });
    }

    const reason = (req.body?.reason || "Cancelled by customer").trim();
    const result = await executeOrderCancellation({
      order,
      expectedStatus: "Processing",
      reason,
      refundIfPaid: true
    });

    return res.status(result.statusCode).json(result.body);
  } catch (error) {
    console.error("Cancel order error:", error);
    return res.status(500).json({ success: false, message: "Failed to cancel order." });
  }
});

module.exports = router;
