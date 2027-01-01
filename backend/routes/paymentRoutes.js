const crypto = require("node:crypto");
const express = require("express");
const Razorpay = require("razorpay");
const Order = require("../models/Order");
const CheckoutIntent = require("../models/CheckoutIntent");
const { isProductionRuntime } = require("../config/db");
const { optionalAuth } = require("../middleware/auth");
const { idempotencyGuard } = require("../middleware/idempotency");
const {
  buildRazorpayPaymentIdFilter,
  acquireCheckoutFinalizationLease,
  startCheckoutFinalizationHeartbeat,
  markCheckoutFinalizedWithClaim,
  markCheckoutRecoveryWithClaim,
  isCheckoutFinalizationLeaseExpired,
  sendSafeRouteError,
  signOrderTrackingToken,
  computeOrderPricingAndValidateStock,
  finalizeVerifiedOrder
} = require("../utils/orderHelper");

const router = express.Router();

const RECONCILE_TOKEN_TTL_MS = 2 * 60 * 60 * 1000; // 2 hours
const INTENT_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours

let razorpayClientFactory = (keyId, keySecret) =>
  new Razorpay({ key_id: keyId, key_secret: keySecret });

function _setRazorpayFactory(fn) {
  razorpayClientFactory = fn;
}

function _resetRazorpayFactory() {
  razorpayClientFactory = (keyId, keySecret) =>
    new Razorpay({ key_id: keyId, key_secret: keySecret });
}

function sha256Hex(value) {
  return crypto.createHash("sha256").update(String(value || "")).digest("hex");
}

function timingSafeHexEqual(a, b) {
  if (!a || !b) return false;
  const bufA = Buffer.from(String(a).trim(), "utf8");
  const bufB = Buffer.from(String(b).trim(), "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function getRazorpayCredentials() {
  const keyId = (process.env.RAZORPAY_KEY_ID || "").trim();
  const keySecret = (process.env.RAZORPAY_KEY_SECRET || "").trim();
  const webhookSecret = (process.env.RAZORPAY_WEBHOOK_SECRET || "").trim();
  return {
    keyId,
    keySecret,
    webhookSecret,
    configured: Boolean(keyId && keySecret && !keyId.includes("your_key"))
  };
}

function isProductionEnv() {
  return isProductionRuntime(process.env);
}

function isSandboxDemoAllowed() {
  return !isProductionEnv() && process.env.ALLOW_RAZORPAY_DEMO !== "false";
}

function verifyRazorpaySignature(orderId, paymentId, signature, keySecret) {
  if (!orderId || !paymentId || !signature || !keySecret) return false;
  const expected = crypto
    .createHmac("sha256", keySecret)
    .update(`${orderId}|${paymentId}`)
    .digest("hex");

  return timingSafeHexEqual(expected, signature);
}

function verifyRazorpayWebhookSignature(rawBody, signature, webhookSecret) {
  if (!rawBody || !signature || !webhookSecret) return false;
  const expected = crypto
    .createHmac("sha256", webhookSecret)
    .update(rawBody)
    .digest("hex");

  return timingSafeHexEqual(expected, signature);
}

function verifyIntentReconcileToken(intent, rawToken) {
  if (!intent || !intent.reconcileTokenHash || !rawToken) return false;
  if (intent.reconcileTokenExpiresAt && new Date(intent.reconcileTokenExpiresAt) <= new Date()) {
    return false;
  }
  const candidateHash = sha256Hex(rawToken);
  return timingSafeHexEqual(candidateHash, intent.reconcileTokenHash);
}

function isCallerAuthorizedForOrderPii(req, intent, order, hasValidReconcileToken) {
  if (req.user?.role === "admin") return true;
  if (hasValidReconcileToken) return true;
  const reqUserId = req.user?._id ? String(req.user._id) : "";
  if (!reqUserId) return false;
  if (intent?.user && String(intent.user) === reqUserId) return true;
  if (order?.user && String(order.user) === reqUserId) return true;
  return false;
}

function sanitizeVerifiedOrderForResponse(order, canViewPii) {
  if (!order) return null;
  if (canViewPii) {
    return {
      ...order,
      trackingToken: order.trackingToken || signOrderTrackingToken(order)
    };
  }
  return {
    id: order.id,
    user: order.user ?? null,
    status: order.status || "Processing",
    paymentStatus: order.paymentStatus || "Paid",
    shipmentStatus: order.shipmentStatus || "Not Created",
    subtotal: order.subtotal,
    discountCode: order.discountCode || "",
    discountAmount: order.discountAmount || 0,
    shipping: order.shipping || 0,
    shippingMethod: order.shippingMethod || "standard",
    total: order.total,
    date: order.date || "",
    piiRedacted: true
  };
}

function extractCustomerSnapshot(body = {}) {
  const fullName = String(
    body.customer || `${body.firstName || ""} ${body.lastName || ""}`
  ).trim();
  return {
    customer: fullName,
    email: String(body.email || "").trim().toLowerCase(),
    phone: String(body.phone || "").trim(),
    address: String(body.address || "").trim(),
    apartment: String(body.apartment || "").trim(),
    city: String(body.city || "").trim(),
    state: String(body.state || "Rajasthan").trim() || "Rajasthan",
    pincode: String(body.pincode || "").trim(),
    paymentLabel: String(body.paymentLabel || "Razorpay Online").trim() || "Razorpay Online"
  };
}

// GET /api/payments/config - Public Razorpay checkout key discovery
router.get("/config", (_req, res) => {
  const { keyId, configured } = getRazorpayCredentials();
  return res.json({
    success: true,
    provider: "razorpay",
    configured,
    keyId: configured ? keyId : null
  });
});

// POST /api/payments/razorpay/order - Create server-verified Razorpay Order and persist CheckoutIntent
router.post("/razorpay/order", optionalAuth, idempotencyGuard({ scope: "razorpay_order" }), async (req, res) => {
  try {
    const { items = [], discountCode = "", shippingMethod = "standard", pincode = "" } = req.body;
    const idempotencyKey = String(
      req.headers["x-idempotency-key"] || req.body?.idempotencyKey || ""
    ).trim();

    const { resolvedItems, pricing, courierQuote } = await computeOrderPricingAndValidateStock({
      items,
      discountCode,
      shippingMethod,
      deliveryPincode: pincode,
      paymentMethod: "razorpay"
    });

    if (pricing.amountPaise <= 0) {
      return res.status(400).json({
        success: false,
        message: "Order total must be greater than ₹0 for Razorpay checkout."
      });
    }

    const { keyId, keySecret, configured } = getRazorpayCredentials();

    let mode = "live";
    let razorpayOrder = null;

    if (!configured) {
      if (!isSandboxDemoAllowed()) {
        return res.status(503).json({
          success: false,
          message: "Razorpay payment gateway is not configured for this environment."
        });
      }
      mode = "test_unconfigured";
      razorpayOrder = {
        id: `order_demo_${Date.now().toString(36)}_${crypto.randomBytes(3).toString("hex")}`,
        amount: pricing.amountPaise,
        currency: "INR",
        receipt: `vm_${Date.now()}`
      };
    } else {
      const razorpay = razorpayClientFactory(keyId, keySecret);
      razorpayOrder = await razorpay.orders.create({
        amount: pricing.amountPaise,
        currency: "INR",
        receipt: `vm_${Date.now()}`,
        notes: {
          brand: "V-MIND FASHION",
          shippingMethod: pricing.shippingMethod,
          discountCode: pricing.discountCode || "none"
        }
      });
    }

    const reconcileToken = crypto.randomBytes(32).toString("hex");
    const reconcileTokenHash = sha256Hex(reconcileToken);
    const now = Date.now();
    const snapshot = extractCustomerSnapshot(req.body);

    await CheckoutIntent.create({
      razorpayOrderId: razorpayOrder.id,
      mode,
      user: req.user?._id || null,
      items: resolvedItems,
      pricing,
      courierQuote,
      expectedAmountPaise: pricing.amountPaise,
      currency: "INR",
      pincode: String(pincode || "").trim(),
      idempotencyKey,
      reconcileTokenHash,
      reconcileTokenExpiresAt: new Date(now + RECONCILE_TOKEN_TTL_MS),
      customerSnapshot: snapshot,
      status: "created",
      finalizationClaimId: "",
      finalizationClaimedAt: null,
      finalizationClaimExpiresAt: null,
      expiresAt: new Date(now + INTENT_TTL_MS)
    });

    return res.json({
      success: true,
      mode,
      keyId: configured ? keyId : null,
      razorpayOrder,
      pricing,
      courierQuote,
      reconcileToken
    });
  } catch (error) {
    return sendSafeRouteError(
      res,
      error,
      "Failed to initialize Razorpay payment order.",
      "Create Razorpay order"
    );
  }
});

// POST /api/payments/razorpay/verify - Cryptographically & provider-verify Razorpay payment against persisted CheckoutIntent
router.post("/razorpay/verify", optionalAuth, idempotencyGuard({ scope: "razorpay_verify" }), async (req, res) => {
  try {
    const rawOrderId = req.body?.razorpay_order_id;
    const rawPaymentId = req.body?.razorpay_payment_id;
    const {
      razorpay_signature,
      reconcileToken: bodyReconcileToken,
      orderData = {}
    } = req.body;
    const razorpay_order_id = typeof rawOrderId === "string" ? rawOrderId.trim() : "";
    const razorpay_payment_id = typeof rawPaymentId === "string" ? rawPaymentId.trim() : "";
    const idempotencyKey = String(
      req.headers["x-idempotency-key"] || req.body?.idempotencyKey || ""
    ).trim();
    const reconcileToken = String(
      req.headers["x-reconcile-token"] || bodyReconcileToken || ""
    ).trim();

    const { keyId, keySecret, configured } = getRazorpayCredentials();
    if (!configured && !isSandboxDemoAllowed()) {
      return res.status(503).json({
        success: false,
        message: "Payment verification unavailable: Razorpay keys are not configured."
      });
    }

    if (!razorpay_order_id || !razorpay_payment_id) {
      return res.status(400).json({
        success: false,
        message: "Missing Razorpay order or payment identifier."
      });
    }

    const intent = await CheckoutIntent.findOne({ razorpayOrderId: razorpay_order_id });
    if (!intent) {
      return res.status(400).json({
        success: false,
        message: "Invalid or unknown checkout payment intent. Please initiate checkout again."
      });
    }

    if (intent.expiresAt && new Date(intent.expiresAt) <= new Date() && intent.status === "created") {
      await CheckoutIntent.updateOne({ _id: intent._id }, { $set: { status: "expired" } });
      return res.status(400).json({
        success: false,
        message: "Checkout session expired. Please initiate a new payment."
      });
    }

    const hasValidReconcileToken = verifyIntentReconcileToken(intent, reconcileToken);
    if (intent.user) {
      const userMatches =
        req.user &&
        (req.user.role === "admin" || String(req.user._id) === String(intent.user));
      if (!userMatches && !hasValidReconcileToken) {
        return res.status(403).json({
          success: false,
          message: "Not authorized to verify this checkout session."
        });
      }
    }

    // Helper: verify an intent that claims "finalized" actually has a valid persisted Order
    const verifyFinalizedOrderExists = async (finalizedIntent) => {
      const orderIdToCheck = finalizedIntent?.orderId;
      const payFilter = buildRazorpayPaymentIdFilter(razorpay_payment_id);
      const byIntentOrder = orderIdToCheck
        ? await Order.findOne({ id: orderIdToCheck }).lean()
        : await Order.findOne({
            $or: [
              ...(payFilter ? [payFilter] : []),
              { razorpayOrderId: String(razorpay_order_id).trim() }
            ]
          }).lean();

      if (byIntentOrder) {
        return { valid: true, order: byIntentOrder };
      }

      // Incomplete finalization: do NOT falsely return 200 success; revert to recovery_required
      await CheckoutIntent.updateOne(
        { _id: finalizedIntent._id, status: "finalized" },
        {
          $set: {
            status: "recovery_required",
            lastError: "Intent was marked finalized but associated order record is missing."
          }
        }
      ).catch(() => {});
      return { valid: false, order: null };
    };

    if (intent.status === "finalized") {
      if (intent.razorpayPaymentId && intent.razorpayPaymentId !== String(razorpay_payment_id).trim()) {
        return res.status(409).json({
          success: false,
          message: "This Razorpay order has already been finalized with a different payment."
        });
      }
      const checked = await verifyFinalizedOrderExists(intent);
      if (checked.valid) {
        const canViewPii = isCallerAuthorizedForOrderPii(req, intent, checked.order, hasValidReconcileToken);
        return res.json({
          success: true,
          order: sanitizeVerifiedOrderForResponse(checked.order, canViewPii),
          idempotent: true
        });
      }
      return res.status(409).json({
        success: false,
        recoverable: true,
        message: "Checkout intent was marked finalized without a valid order record and has been flagged for recovery."
      });
    }

    const snap = intent.customerSnapshot || {};
    const snapCustomer = String(snap.customer || "").trim();
    const snapEmail = String(snap.email || "").trim().toLowerCase();
    const snapAddress = String(snap.address || "").trim();
    const snapCity = String(snap.city || "").trim();
    const snapHasDeliveryIdentity = Boolean(snapCustomer && snapEmail && snapAddress && snapCity);

    const orderDataCustomerName = String(
      orderData.customer || `${orderData.firstName || ""} ${orderData.lastName || ""}`
    ).trim();

    if (!snapHasDeliveryIdentity && !isCallerAuthorizedForOrderPii(req, intent, null, hasValidReconcileToken)) {
      return res.status(403).json({
        success: false,
        message: "Checkout reconciliation token or authenticated ownership is required to initialize missing delivery details."
      });
    }

    // Persisted CheckoutIntent customerSnapshot is authoritative; untrusted orderData
    // can never overwrite persisted delivery identity fields (customer, email, phone, address, apartment, city, pincode).
    const mergedSnapshot = snapHasDeliveryIdentity
      ? {
          customer: snapCustomer,
          email: snapEmail,
          phone: String(snap.phone || "").trim(),
          address: snapAddress,
          apartment: String(snap.apartment || "").trim(),
          city: snapCity,
          state: String(snap.state || "Rajasthan").trim() || "Rajasthan",
          pincode: String(intent.pincode || snap.pincode || "").trim(),
          paymentLabel: String(snap.paymentLabel || "Razorpay Online").trim() || "Razorpay Online"
        }
      : {
          customer: snapCustomer || orderDataCustomerName,
          email: snapEmail || String(orderData.email || "").trim().toLowerCase(),
          phone: String(snap.phone || "").trim() || String(orderData.phone || "").trim(),
          address: snapAddress || String(orderData.address || "").trim(),
          apartment:
            String(snap.apartment || "").trim() ||
            (snapAddress ? "" : String(orderData.apartment || "").trim()),
          city: snapCity || String(orderData.city || "").trim(),
          state: String(snap.state || "").trim() || String(orderData.state || "").trim() || "Rajasthan",
          pincode: String(intent.pincode || snap.pincode || "").trim() || String(orderData.pincode || "").trim(),
          paymentLabel: String(snap.paymentLabel || orderData.paymentLabel || "Razorpay Online").trim() || "Razorpay Online"
        };

    if (!mergedSnapshot.customer || !mergedSnapshot.email || !mergedSnapshot.address || !mergedSnapshot.city) {
      return res.status(400).json({
        success: false,
        message: "Customer name, email, shipping address, and city are required."
      });
    }

    if (
      intent.pincode &&
      orderData.pincode &&
      String(orderData.pincode).trim() !== String(intent.pincode).trim()
    ) {
      return res.status(400).json({
        success: false,
        message: "Shipping PIN code does not match the initialized payment quote."
      });
    }

    if (configured) {
      if (!razorpay_signature) {
        return res.status(400).json({
          success: false,
          message: "Missing Razorpay payment verification signature."
        });
      }

      const isValidSig = verifyRazorpaySignature(
        razorpay_order_id,
        razorpay_payment_id,
        razorpay_signature,
        keySecret
      );
      if (!isValidSig) {
        return res.status(400).json({
          success: false,
          message: "Invalid Razorpay payment signature."
        });
      }

      if (intent.mode !== "live") {
        return res.status(400).json({
          success: false,
          message: "Checkout intent mode does not match live payment verification."
        });
      }

      let providerPayment;
      try {
        const razorpay = razorpayClientFactory(keyId, keySecret);
        providerPayment = await razorpay.payments.fetch(razorpay_payment_id);
      } catch (fetchErr) {
        const status = fetchErr?.statusCode && fetchErr.statusCode < 500 ? 400 : 502;
        return res.status(status).json({
          success: false,
          message: "Unable to verify payment status with Razorpay gateway. Safe to retry verification."
        });
      }

      if (!providerPayment || providerPayment.id !== razorpay_payment_id) {
        return res.status(400).json({
          success: false,
          message: "Razorpay payment record could not be confirmed."
        });
      }

      if (String(providerPayment.order_id || "") !== String(razorpay_order_id)) {
        return res.status(400).json({
          success: false,
          message: "Payment does not belong to the expected Razorpay order."
        });
      }

      if (Number(providerPayment.amount) !== Number(intent.expectedAmountPaise)) {
        return res.status(400).json({
          success: false,
          message: "Paid amount does not match the expected checkout order total."
        });
      }

      const expectedCurrency = String(intent.currency || "INR").toUpperCase();
      if (String(providerPayment.currency || "").toUpperCase() !== expectedCurrency) {
        return res.status(400).json({
          success: false,
          message: "Payment currency does not match expected INR checkout total."
        });
      }

      if (providerPayment.status !== "captured") {
        return res.status(400).json({
          success: false,
          message: `Payment is not captured (current status: ${providerPayment.status || "unknown"}). Order cannot be marked Paid.`
        });
      }
    } else if (!isSandboxDemoAllowed()) {
      return res.status(503).json({
        success: false,
        message: "Payment verification unavailable: Razorpay keys are not configured."
      });
    } else if (
      intent.mode !== "test_unconfigured" ||
      !String(razorpay_order_id || "").startsWith("order_demo_")
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid test order reference. Demo verification is restricted to test sandbox orders."
      });
    } else if (!isCallerAuthorizedForOrderPii(req, intent, null, hasValidReconcileToken)) {
      return res.status(403).json({
        success: false,
        message: "Valid checkout reconciliation token or owner session is required for demo verification."
      });
    }

    // Idempotency guard so double callbacks don't create duplicate orders
    const verifyPayFilter = buildRazorpayPaymentIdFilter(razorpay_payment_id);
    const existing = verifyPayFilter ? await Order.findOne(verifyPayFilter).lean() : null;
    if (existing) {
      await CheckoutIntent.updateOne(
        { _id: intent._id, status: { $ne: "finalized" } },
        {
          $set: {
            status: "finalized",
            orderId: existing.id,
            razorpayPaymentId: razorpay_payment_id,
            finalizationClaimId: "",
            finalizationClaimExpiresAt: null,
            lastError: ""
          }
        }
      );
      const canViewPii = isCallerAuthorizedForOrderPii(req, intent, existing, hasValidReconcileToken);
      return res.json({
        success: true,
        order: sanitizeVerifiedOrderForResponse(existing, canViewPii),
        idempotent: true
      });
    }

    // Atomically acquire an exclusive, time-bounded finalization lease on CheckoutIntent
    const lease = await acquireCheckoutFinalizationLease({
      intentId: intent._id,
      razorpayOrderId: String(razorpay_order_id).trim(),
      razorpayPaymentId: String(razorpay_payment_id).trim(),
      customerSnapshot: snapHasDeliveryIdentity ? null : mergedSnapshot
    });

    if (!lease.acquired) {
      const latestAfterClaim = await CheckoutIntent.findOne({
        razorpayOrderId: String(razorpay_order_id).trim()
      }).lean();

      if (!latestAfterClaim) {
        return res.status(404).json({
          success: false,
          message: "Checkout intent could not be found during finalization."
        });
      }

      if (latestAfterClaim.status === "finalized") {
        if (
          latestAfterClaim.razorpayPaymentId &&
          latestAfterClaim.razorpayPaymentId !== String(razorpay_payment_id).trim()
        ) {
          return res.status(409).json({
            success: false,
            code: "PAYMENT_ID_MISMATCH",
            message: "This Razorpay order has already been finalized with a different payment."
          });
        }
        const checked = await verifyFinalizedOrderExists(latestAfterClaim);
        if (checked.valid) {
          const canViewPii = isCallerAuthorizedForOrderPii(req, latestAfterClaim, checked.order, hasValidReconcileToken);
          return res.json({
            success: true,
            order: sanitizeVerifiedOrderForResponse(checked.order, canViewPii),
            idempotent: true
          });
        }
        return res.status(409).json({
          success: false,
          recoverable: true,
          message: "Finalization incomplete: intent is marked finalized but its order record is missing. Recovery state preserved."
        });
      }

      if (latestAfterClaim.status === "paid_pending_finalization") {
        if (
          latestAfterClaim.razorpayPaymentId &&
          latestAfterClaim.razorpayPaymentId !== String(razorpay_payment_id).trim()
        ) {
          return res.status(409).json({
            success: false,
            code: "PAYMENT_ID_MISMATCH",
            message: "Another payment is currently finalizing this checkout order."
          });
        }
        return res.status(409).json({
          success: false,
          retryable: true,
          status: "finalization_in_progress",
          code: "FINALIZATION_IN_PROGRESS",
          message:
            "Order finalization is already in progress for this payment. Please check order status or retry shortly."
        });
      }

      return res.status(409).json({
        success: false,
        recoverable: latestAfterClaim.status === "recovery_required",
        message: `Checkout intent in status '${latestAfterClaim.status}' cannot be claimed for finalization.`
      });
    }

    const myClaimId = lease.claimId;
    const heartbeat = startCheckoutFinalizationHeartbeat(intent._id, myClaimId);

    try {
      // Order ownership always derives strictly from the persisted CheckoutIntent owner (matching webhook parity)
      const orderOwnerUser = intent.user || null;
      const order = await finalizeVerifiedOrder({
        user: orderOwnerUser,
        customer: mergedSnapshot.customer,
        email: mergedSnapshot.email,
        phone: mergedSnapshot.phone,
        address: mergedSnapshot.address,
        apartment: mergedSnapshot.apartment,
        city: mergedSnapshot.city,
        state: mergedSnapshot.state,
        pincode: mergedSnapshot.pincode || "302012",
        shippingMethod: intent.pricing.shippingMethod,
        discountCode: intent.pricing.discountCode,
        items: intent.items,
        trustedIntent: lease.intent,
        finalizationClaimId: myClaimId,
        finalizationHeartbeat: heartbeat,
        paymentLabel: configured ? mergedSnapshot.paymentLabel : `${mergedSnapshot.paymentLabel} (Test)`,
        paymentMethod: "razorpay",
        paymentStatus: "Paid",
        paymentId: razorpay_payment_id,
        razorpayOrderId: razorpay_order_id,
        razorpayPaymentId: razorpay_payment_id,
        razorpaySignature: razorpay_signature || "",
        idempotencyKey: idempotencyKey || intent.idempotencyKey || ""
      });

      if (order?._finalizationMeta?.idempotent) {
        await markCheckoutFinalizedWithClaim(intent._id, myClaimId, {
          orderId: order.id,
          razorpayPaymentId: razorpay_payment_id
        }).catch(() => {});
        const canViewPii = isCallerAuthorizedForOrderPii(req, intent, order, hasValidReconcileToken);
        return res.json({
          success: true,
          order: sanitizeVerifiedOrderForResponse(order, canViewPii),
          idempotent: true
        });
      }

      if (order?._finalizationMeta?.finalizedInTransaction) {
        const canViewPii = isCallerAuthorizedForOrderPii(req, intent, order, hasValidReconcileToken);
        return res.status(201).json({
          success: true,
          order: sanitizeVerifiedOrderForResponse(order, canViewPii)
        });
      }

      const finalizedUpdateRes = await markCheckoutFinalizedWithClaim(intent._id, myClaimId, {
        orderId: order.id,
        razorpayPaymentId: razorpay_payment_id
      });

      if (finalizedUpdateRes && typeof finalizedUpdateRes.matchedCount === "number" && finalizedUpdateRes.matchedCount === 0) {
        const postFinalizeIntent = await CheckoutIntent.findOne({ razorpayOrderId: String(razorpay_order_id).trim() }).lean();
        if (postFinalizeIntent?.status === "finalized" && postFinalizeIntent.orderId) {
          const verifiedExisting = await Order.findOne({ id: postFinalizeIntent.orderId }).lean();
          if (verifiedExisting && order?._finalizationMeta?.created !== true) {
            const canViewPii = isCallerAuthorizedForOrderPii(req, postFinalizeIntent, verifiedExisting, hasValidReconcileToken);
            return res.json({
              success: true,
              order: sanitizeVerifiedOrderForResponse(verifiedExisting, canViewPii),
              idempotent: true
            });
          }
        }
      }

      const canViewPii = isCallerAuthorizedForOrderPii(req, intent, order, hasValidReconcileToken);
      return res.status(201).json({
        success: true,
        order: sanitizeVerifiedOrderForResponse(order, canViewPii)
      });
    } catch (finalizeErr) {
      if (finalizeErr?.isClaimLost) {
        const winnerIntent = await CheckoutIntent.findOne({ razorpayOrderId: String(razorpay_order_id).trim() }).lean();
        if (winnerIntent?.status === "finalized") {
          const checked = await verifyFinalizedOrderExists(winnerIntent);
          if (checked.valid) {
            const canViewPii = isCallerAuthorizedForOrderPii(req, winnerIntent, checked.order, hasValidReconcileToken);
            return res.json({
              success: true,
              order: sanitizeVerifiedOrderForResponse(checked.order, canViewPii),
              idempotent: true
            });
          }
        }
        const lostClaimPayFilter = buildRazorpayPaymentIdFilter(razorpay_payment_id);
        const winnerOrderByPay = lostClaimPayFilter ? await Order.findOne(lostClaimPayFilter).lean() : null;
        if (winnerOrderByPay) {
          const canViewPii = isCallerAuthorizedForOrderPii(req, winnerIntent || intent, winnerOrderByPay, hasValidReconcileToken);
          return res.json({
            success: true,
            order: sanitizeVerifiedOrderForResponse(winnerOrderByPay, canViewPii),
            idempotent: true
          });
        }
        // Never overwrite another active worker's claim when our lease was lost
        return res.status(409).json({
          success: false,
          retryable: true,
          status: "finalization_in_progress",
          code: "FINALIZATION_IN_PROGRESS",
          message: "Order finalization is already in progress under another worker. Check order status shortly."
        });
      }

      // If a concurrent request finalized the order while we raced, verify before returning idempotent success
      const winnerIntent = await CheckoutIntent.findOne({ razorpayOrderId: String(razorpay_order_id).trim() }).lean();
      if (winnerIntent?.status === "finalized") {
        const checked = await verifyFinalizedOrderExists(winnerIntent);
        if (checked.valid) {
          const canViewPii = isCallerAuthorizedForOrderPii(req, winnerIntent, checked.order, hasValidReconcileToken);
          return res.json({
            success: true,
            order: sanitizeVerifiedOrderForResponse(checked.order, canViewPii),
            idempotent: true
          });
        }
      }

      const concurrentPayFilter = buildRazorpayPaymentIdFilter(razorpay_payment_id);
      const winnerOrderByPay = await Order.findOne({
        $or: [
          ...(concurrentPayFilter ? [concurrentPayFilter] : []),
          { razorpayOrderId: String(razorpay_order_id).trim() }
        ]
      }).lean();
      if (winnerOrderByPay) {
        await markCheckoutFinalizedWithClaim(intent._id, myClaimId, {
          orderId: winnerOrderByPay.id,
          razorpayPaymentId: winnerOrderByPay.razorpayPaymentId || razorpay_payment_id
        }).catch(() => {});
        const canViewPii = isCallerAuthorizedForOrderPii(req, winnerIntent || intent, winnerOrderByPay, hasValidReconcileToken);
        return res.json({
          success: true,
          order: sanitizeVerifiedOrderForResponse(winnerOrderByPay, canViewPii),
          idempotent: true
        });
      }

      // Strictly owner-checked transition to recovery_required (never overwrites a newer claim or finalized state)
      await markCheckoutRecoveryWithClaim(intent._id, myClaimId, {
        status: "recovery_required",
        razorpayPaymentId: razorpay_payment_id,
        lastError: finalizeErr?.message || "Order finalization failed after payment verification."
      }).catch(() => {});
      throw finalizeErr;
    } finally {
      heartbeat.stop();
    }
  } catch (error) {
    return sendSafeRouteError(
      res,
      error,
      "Failed to verify Razorpay payment.",
      "Verify Razorpay payment"
    );
  }
});

// GET /api/payments/razorpay/reconcile - Authenticated owner OR scoped server-issued reconcileToken only (never email-only)
router.get("/razorpay/reconcile", optionalAuth, async (req, res) => {
  try {
    const paymentId = typeof req.query.paymentId === "string" ? req.query.paymentId.trim() : "";
    const razorpayOrderId = typeof req.query.razorpayOrderId === "string" ? req.query.razorpayOrderId.trim() : "";
    const idempotencyKey = typeof req.query.idempotencyKey === "string" ? req.query.idempotencyKey.trim() : "";
    const reconcileToken = String(
      req.headers["x-reconcile-token"] || (typeof req.query.reconcileToken === "string" ? req.query.reconcileToken : "")
    ).trim();

    if (!req.user && !reconcileToken) {
      return res.status(401).json({
        success: false,
        message: "Authentication or a valid checkout reconciliation token is required."
      });
    }

    if (!paymentId && !razorpayOrderId && !idempotencyKey && !reconcileToken) {
      return res.status(400).json({
        success: false,
        message: "Checkout reference is required to reconcile order status."
      });
    }

    const tokenHash = reconcileToken ? sha256Hex(reconcileToken) : "";
    const intentFilters = [];
    if (tokenHash) intentFilters.push({ reconcileTokenHash: tokenHash });
    if (razorpayOrderId) intentFilters.push({ razorpayOrderId });
    if (paymentId) intentFilters.push({ razorpayPaymentId: paymentId });
    if (idempotencyKey) intentFilters.push({ idempotencyKey });

    const intent = intentFilters.length > 0
      ? await CheckoutIntent.findOne({ $or: intentFilters }).lean()
      : null;

    const orderFilters = [];
    if (intent?.orderId) orderFilters.push({ id: intent.orderId });
    const reconcilePayFilter = buildRazorpayPaymentIdFilter(paymentId);
    if (reconcilePayFilter) orderFilters.push(reconcilePayFilter);
    if (razorpayOrderId) orderFilters.push({ razorpayOrderId });
    if (idempotencyKey) orderFilters.push({ idempotencyKey });

    const order = orderFilters.length > 0
      ? await Order.findOne({ $or: orderFilters }).lean()
      : null;

    const tokenMatchesIntent = Boolean(intent && verifyIntentReconcileToken(intent, reconcileToken));
    const userOwnsResource = Boolean(
      req.user &&
        (req.user.role === "admin" ||
          (intent?.user && String(intent.user) === String(req.user._id)) ||
          (order?.user && String(order.user) === String(req.user._id)))
    );

    if (!tokenMatchesIntent && !userOwnsResource) {
      if (!req.user) {
        return res.status(401).json({
          success: false,
          message: "Invalid or expired checkout reconciliation token."
        });
      }
      return res.status(403).json({
        success: false,
        message: "Not authorized to access this checkout or order."
      });
    }

    if (!order) {
      return res.json({
        success: true,
        found: false,
        order: null,
        intentStatus: intent?.status || null,
        recoveryRequired: intent?.status === "recovery_required"
      });
    }

    return res.json({
      success: true,
      found: true,
      order: {
        ...order,
        trackingToken: signOrderTrackingToken(order)
      },
      intentStatus: intent?.status || "finalized",
      idempotent: true
    });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Failed to reconcile payment status." });
  }
});

// POST /api/payments/razorpay/webhook - Server-to-server Razorpay webhook verification and order recovery
router.post("/razorpay/webhook", async (req, res) => {
  try {
    const { webhookSecret } = getRazorpayCredentials();
    if (!webhookSecret) {
      return res.status(503).json({ success: false, message: "Razorpay webhook secret not configured." });
    }

    const signature = req.headers["x-razorpay-signature"];
    const rawBody = req.rawBody || JSON.stringify(req.body);
    if (!verifyRazorpayWebhookSignature(rawBody, signature, webhookSecret)) {
      return res.status(400).json({ success: false, message: "Invalid webhook signature." });
    }

    const event = req.body?.event;
    const paymentEntity = req.body?.payload?.payment?.entity;
    const razorpayOrderId = typeof paymentEntity?.order_id === "string" ? paymentEntity.order_id.trim() : "";
    const razorpayPaymentId = typeof paymentEntity?.id === "string" ? paymentEntity.id.trim() : "";

    if (!razorpayOrderId) {
      return res.json({ success: true, received: true, ignored: true });
    }

    const webhookPayFilter = buildRazorpayPaymentIdFilter(razorpayPaymentId);
    const intent = await CheckoutIntent.findOne({ razorpayOrderId }).lean();
    const existingOrder = await Order.findOne({
      $or: [
        { razorpayOrderId },
        ...(webhookPayFilter ? [webhookPayFilter] : [])
      ]
    }).lean();

    if (event === "payment.captured") {
      if (!razorpayPaymentId) {
        return res.status(400).json({
          success: false,
          code: "MISSING_PAYMENT_ID",
          message: "Webhook payment.captured payload is missing a valid Razorpay payment ID."
        });
      }

      if (paymentEntity?.status && paymentEntity.status !== "captured") {
        return res.status(400).json({
          success: false,
          message: "Webhook payment status is not captured."
        });
      }

      const paidAmount = Number(paymentEntity?.amount);
      const paidCurrency = String(paymentEntity?.currency || "").toUpperCase();

      if (intent) {
        if (
          paidAmount !== Number(intent.expectedAmountPaise) ||
          paidCurrency !== String(intent.currency || "INR").toUpperCase()
        ) {
          await CheckoutIntent.updateOne(
            {
              _id: intent._id,
              $or: [
                { status: { $in: ["created", "recovery_required"] } },
                { status: "paid_pending_finalization", razorpayPaymentId }
              ]
            },
            {
              $set: {
                status: "recovery_required",
                razorpayPaymentId,
                finalizationClaimId: "",
                finalizationClaimExpiresAt: null,
                lastError: `Webhook payment mismatch: expected ${intent.expectedAmountPaise} ${intent.currency}, received ${paidAmount} ${paidCurrency}`
              }
            }
          );
          return res.status(400).json({
            success: false,
            message: "Webhook payment amount or currency does not match checkout intent."
          });
        }

        if (intent.status === "finalized") {
          const confirmedOrder =
            existingOrder ||
            (intent.orderId ? await Order.findOne({ id: intent.orderId }).lean() : null);
          if (confirmedOrder) {
            return res.json({
              success: true,
              received: true,
              idempotent: true,
              orderId: confirmedOrder.id
            });
          }
          await CheckoutIntent.updateOne(
            { _id: intent._id, status: "finalized" },
            {
              $set: {
                status: "recovery_required",
                razorpayPaymentId: razorpayPaymentId || intent.razorpayPaymentId || "",
                lastError: "Webhook saw finalized intent without an associated order record."
              }
            }
          ).catch(() => {});
          return res.json({
            success: true,
            received: true,
            recoveryRequired: true,
            message: "Checkout intent missing associated order; marked for recovery."
          });
        }
      }

      if (existingOrder) {
        const expectedOrderPaise = Math.round(Number(existingOrder.total || 0) * 100);
        if (
          (!intent && Number.isFinite(paidAmount) && paidAmount !== expectedOrderPaise) ||
          (paidCurrency && paidCurrency !== "INR")
        ) {
          return res.status(400).json({
            success: false,
            message: "Webhook payment amount or currency does not match existing order."
          });
        }

        const nextPayStatus = existingOrder.paymentStatus === "Refunded" ? "Refunded" : "Paid";
        await Order.updateOne(
          { id: existingOrder.id },
          {
            $set: {
              paymentStatus: nextPayStatus,
              ...(razorpayPaymentId && !existingOrder.razorpayPaymentId
                ? { razorpayPaymentId, paymentId: existingOrder.paymentId || razorpayPaymentId }
                : {})
            }
          }
        );

        if (intent && intent.status !== "finalized") {
          await CheckoutIntent.updateOne(
            { _id: intent._id, status: { $ne: "finalized" } },
            {
              $set: {
                status: "finalized",
                orderId: existingOrder.id,
                razorpayPaymentId: razorpayPaymentId || intent.razorpayPaymentId || "",
                lastError: ""
              }
            }
          );
        }

        return res.json({ success: true, received: true, idempotent: true, orderId: existingOrder.id });
      }

      // Browser closed or /verify timed out before reaching server: recover from CheckoutIntent
      if (!intent) {
        return res.status(200).json({
          success: true,
          received: true,
          recoveryRequired: true,
          reason: "checkout_intent_missing"
        });
      }

      const snap = intent.customerSnapshot || {};
      const hasAddress = Boolean(snap.customer && snap.email && snap.address && snap.city);
      if (!hasAddress) {
        await CheckoutIntent.updateOne(
          { _id: intent._id, status: "created" },
          {
            $set: {
              status: "paid_pending_finalization",
              razorpayPaymentId,
              lastError: "Payment captured via webhook; waiting for customer delivery details to finalize."
            }
          }
        );
        return res.json({ success: true, received: true, pendingCustomerDetails: true });
      }

      if (
        intent.status === "paid_pending_finalization" &&
        intent.razorpayPaymentId &&
        intent.razorpayPaymentId !== razorpayPaymentId &&
        !isCheckoutFinalizationLeaseExpired(intent)
      ) {
        return res.status(409).json({
          success: false,
          code: "PAYMENT_ID_MISMATCH",
          message: "Webhook payment ID conflicts with an active finalization claim on this checkout intent."
        });
      }

      const webhookLease = await acquireCheckoutFinalizationLease({
        intentId: intent._id,
        razorpayOrderId,
        razorpayPaymentId
      });

      if (!webhookLease.acquired) {
        const currentWebhookIntent = await CheckoutIntent.findOne({ razorpayOrderId }).lean();
        if (currentWebhookIntent?.status === "finalized") {
          const validOrder = currentWebhookIntent.orderId
            ? await Order.findOne({ id: currentWebhookIntent.orderId }).lean()
            : await Order.findOne({
                $or: [
                  { razorpayOrderId },
                  ...(webhookPayFilter ? [webhookPayFilter] : [])
                ]
              }).lean();
          if (validOrder) {
            return res.json({ success: true, received: true, idempotent: true, orderId: validOrder.id });
          }
          await CheckoutIntent.updateOne(
            { _id: intent._id, status: "finalized" },
            {
              $set: {
                status: "recovery_required",
                razorpayPaymentId,
                finalizationClaimId: "",
                finalizationClaimExpiresAt: null,
                lastError: "Webhook noticed finalized intent without an associated order record."
              }
            }
          ).catch(() => {});
          return res.json({
            success: true,
            received: true,
            recoveryRequired: true,
            message: "Checkout intent missing associated order; marked for recovery."
          });
        }

        if (currentWebhookIntent?.status === "paid_pending_finalization") {
          if (
            currentWebhookIntent.razorpayPaymentId &&
            currentWebhookIntent.razorpayPaymentId !== razorpayPaymentId
          ) {
            return res.status(409).json({
              success: false,
              code: "PAYMENT_ID_MISMATCH",
              message: "Another payment currently holds the finalization claim for this checkout intent."
            });
          }
          return res.json({
            success: true,
            received: true,
            inProgress: true,
            status: "finalization_in_progress",
            code: "FINALIZATION_IN_PROGRESS",
            message: "Order finalization is already in progress for this payment."
          });
        }

        return res.json({
          success: true,
          received: true,
          recoveryRequired: true,
          message: "Checkout intent could not be claimed for webhook order creation."
        });
      }

      const webhookClaimId = webhookLease.claimId;
      const webhookHeartbeat = startCheckoutFinalizationHeartbeat(intent._id, webhookClaimId);

      try {
        const createdOrder = await finalizeVerifiedOrder({
          user: intent.user || null,
          customer: snap.customer,
          email: snap.email,
          phone: snap.phone || "",
          address: snap.address,
          apartment: snap.apartment || "",
          city: snap.city,
          state: snap.state || "Rajasthan",
          pincode: intent.pincode || snap.pincode || "302012",
          shippingMethod: intent.pricing?.shippingMethod || "standard",
          discountCode: intent.pricing?.discountCode || "",
          items: intent.items,
          trustedIntent: webhookLease.intent,
          finalizationClaimId: webhookClaimId,
          finalizationHeartbeat: webhookHeartbeat,
          paymentLabel: snap.paymentLabel || "Razorpay Online",
          paymentMethod: "razorpay",
          paymentStatus: "Paid",
          paymentId: razorpayPaymentId,
          razorpayOrderId,
          razorpayPaymentId,
          idempotencyKey: intent.idempotencyKey || ""
        });

        if (createdOrder?._finalizationMeta?.idempotent) {
          await markCheckoutFinalizedWithClaim(intent._id, webhookClaimId, {
            orderId: createdOrder.id,
            razorpayPaymentId
          }).catch(() => {});
          return res.json({ success: true, received: true, idempotent: true, orderId: createdOrder.id });
        }

        if (!createdOrder?._finalizationMeta?.finalizedInTransaction) {
          await markCheckoutFinalizedWithClaim(intent._id, webhookClaimId, {
            orderId: createdOrder.id,
            razorpayPaymentId
          });
        }

        return res.json({ success: true, received: true, recovered: true, orderId: createdOrder.id });
      } catch (recoveryErr) {
        if (recoveryErr?.isClaimLost) {
          const currentIntent = await CheckoutIntent.findOne({ razorpayOrderId }).lean();
          if (currentIntent?.status === "finalized" && currentIntent.orderId) {
            return res.json({ success: true, received: true, idempotent: true, orderId: currentIntent.orderId });
          }
          const concurrentOrder = webhookPayFilter ? await Order.findOne(webhookPayFilter).lean() : null;
          if (concurrentOrder) {
            return res.json({ success: true, received: true, idempotent: true, orderId: concurrentOrder.id });
          }
          return res.json({
            success: true,
            received: true,
            inProgress: true,
            status: "finalization_in_progress",
            code: "FINALIZATION_IN_PROGRESS",
            message: "Webhook lost claim lease to another active worker."
          });
        }

        // Re-check if /verify finalized the intent concurrently before marking recovery_required
        const currentIntent = await CheckoutIntent.findOne({ razorpayOrderId }).lean();
        if (currentIntent?.status === "finalized" && currentIntent.orderId) {
          return res.json({ success: true, received: true, idempotent: true, orderId: currentIntent.orderId });
        }

        const concurrentOrder = await Order.findOne({
          $or: [
            { razorpayOrderId },
            ...(webhookPayFilter ? [webhookPayFilter] : [])
          ]
        }).lean();
        if (concurrentOrder) {
          await markCheckoutFinalizedWithClaim(intent._id, webhookClaimId, {
            orderId: concurrentOrder.id,
            razorpayPaymentId: concurrentOrder.razorpayPaymentId || razorpayPaymentId
          }).catch(() => {});
          return res.json({ success: true, received: true, idempotent: true, orderId: concurrentOrder.id });
        }

        await markCheckoutRecoveryWithClaim(intent._id, webhookClaimId, {
          status: "recovery_required",
          razorpayPaymentId,
          lastError: recoveryErr?.message || "Webhook order recovery failed."
        });
        return res.json({
          success: true,
          received: true,
          recoveryRequired: true,
          message: "Payment captured but requires manual or retry order recovery."
        });
      } finally {
        webhookHeartbeat.stop();
      }
    } else if (event === "payment.failed") {
      if (existingOrder && existingOrder.paymentStatus !== "Paid" && existingOrder.paymentStatus !== "Refunded") {
        await Order.updateOne({ id: existingOrder.id }, { $set: { paymentStatus: "Failed" } });
      }
      if (intent && intent.status !== "finalized") {
        await CheckoutIntent.updateOne(
          { _id: intent._id, status: { $nin: ["finalized", "refunded", "paid_pending_finalization"] } },
          { $set: { status: "failed", razorpayPaymentId, lastError: paymentEntity?.error_description || "Payment failed." } }
        );
      }
    } else if (event === "refund.processed") {
      if (existingOrder) {
        await Order.updateOne({ id: existingOrder.id }, { $set: { paymentStatus: "Refunded" } });
      }
      if (intent) {
        await CheckoutIntent.updateOne({ _id: intent._id }, { $set: { status: "refunded", razorpayPaymentId } });
      }
    }

    return res.json({ success: true, received: true });
  } catch (error) {
    console.error("Razorpay webhook error:", error);
    return res.status(500).json({ success: false, message: "Webhook handling failed." });
  }
});

module.exports = router;
module.exports.verifyRazorpaySignature = verifyRazorpaySignature;
module.exports.verifyRazorpayWebhookSignature = verifyRazorpayWebhookSignature;
module.exports._setRazorpayFactory = _setRazorpayFactory;
module.exports._resetRazorpayFactory = _resetRazorpayFactory;
