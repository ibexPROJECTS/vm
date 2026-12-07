const crypto = require("node:crypto");
const express = require("express");
const Razorpay = require("razorpay");
const Order = require("../models/Order");
const { optionalAuth } = require("../middleware/auth");
const {
  computeOrderPricingAndValidateStock,
  finalizeVerifiedOrder
} = require("../utils/orderHelper");

const router = express.Router();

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

function verifyRazorpaySignature(orderId, paymentId, signature, keySecret) {
  if (!orderId || !paymentId || !signature || !keySecret) return false;
  const expected = crypto
    .createHmac("sha256", keySecret)
    .update(`${orderId}|${paymentId}`)
    .digest("hex");

  const expectedBuf = Buffer.from(expected, "utf8");
  const actualBuf = Buffer.from(String(signature).trim(), "utf8");
  if (expectedBuf.length !== actualBuf.length) return false;
  return crypto.timingSafeEqual(expectedBuf, actualBuf);
}

function verifyRazorpayWebhookSignature(rawBody, signature, webhookSecret) {
  if (!rawBody || !signature || !webhookSecret) return false;
  const expected = crypto
    .createHmac("sha256", webhookSecret)
    .update(rawBody)
    .digest("hex");

  const expectedBuf = Buffer.from(expected, "utf8");
  const actualBuf = Buffer.from(String(signature).trim(), "utf8");
  if (expectedBuf.length !== actualBuf.length) return false;
  return crypto.timingSafeEqual(expectedBuf, actualBuf);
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

// POST /api/payments/razorpay/order - Create server-verified Razorpay Order in INR paise
router.post("/razorpay/order", optionalAuth, async (req, res) => {
  try {
    const { items = [], discountCode = "", shippingMethod = "standard" } = req.body;
    const { pricing } = await computeOrderPricingAndValidateStock({
      items,
      discountCode,
      shippingMethod
    });

    if (pricing.amountPaise <= 0) {
      return res.status(400).json({
        success: false,
        message: "Order total must be greater than ₹0 for Razorpay checkout."
      });
    }

    const { keyId, keySecret, configured } = getRazorpayCredentials();

    if (!configured) {
      return res.json({
        success: true,
        mode: "test_unconfigured",
        keyId: null,
        razorpayOrder: {
          id: `order_demo_${Date.now().toString(36)}`,
          amount: pricing.amountPaise,
          currency: "INR",
          receipt: `vm_${Date.now()}`
        },
        pricing
      });
    }

    const razorpay = new Razorpay({ key_id: keyId, key_secret: keySecret });
    const razorpayOrder = await razorpay.orders.create({
      amount: pricing.amountPaise,
      currency: "INR",
      receipt: `vm_${Date.now()}`,
      notes: {
        brand: "V-MIND FASHION",
        shippingMethod: pricing.shippingMethod,
        discountCode: pricing.discountCode || "none"
      }
    });

    return res.json({
      success: true,
      mode: "live",
      keyId,
      razorpayOrder,
      pricing
    });
  } catch (error) {
    console.error("Create Razorpay order error:", error);
    return res.status(error.status || 500).json({
      success: false,
      message: error.message || "Failed to initialize Razorpay payment order."
    });
  }
});

// POST /api/payments/razorpay/verify - Cryptographically verify Razorpay payment and create Order
router.post("/razorpay/verify", optionalAuth, async (req, res) => {
  try {
    const {
      razorpay_order_id,
      razorpay_payment_id,
      razorpay_signature,
      orderData = {}
    } = req.body;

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
      shippingMethod = "standard",
      discountCode = "",
      items = [],
      paymentLabel = "Razorpay Online"
    } = orderData;

    const fullName = (customer || `${firstName || ""} ${lastName || ""}`).trim();
    if (!fullName || !email || !address || !city) {
      return res.status(400).json({
        success: false,
        message: "Customer name, email, shipping address, and city are required."
      });
    }

    const { keySecret, configured } = getRazorpayCredentials();

    if (configured) {
      if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature) {
        return res.status(400).json({
          success: false,
          message: "Missing Razorpay payment verification parameters."
        });
      }

      const isValid = verifyRazorpaySignature(
        razorpay_order_id,
        razorpay_payment_id,
        razorpay_signature,
        keySecret
      );
      if (!isValid) {
        return res.status(400).json({
          success: false,
          message: "Invalid Razorpay payment signature."
        });
      }
    } else if (!String(razorpay_order_id || "").startsWith("order_demo_")) {
      return res.status(400).json({
        success: false,
        message: "Razorpay keys are not configured on the backend."
      });
    }

    // Idempotency guard so double callbacks don't create duplicate orders
    if (razorpay_payment_id) {
      const existing = await Order.findOne({ razorpayPaymentId: razorpay_payment_id }).lean();
      if (existing) {
        return res.json({ success: true, order: existing, idempotent: true });
      }
    }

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
      paymentLabel: configured ? paymentLabel : `${paymentLabel} (Test)`,
      paymentMethod: "razorpay",
      paymentStatus: "Paid",
      paymentId: razorpay_payment_id,
      razorpayOrderId: razorpay_order_id || "",
      razorpayPaymentId: razorpay_payment_id || "",
      razorpaySignature: razorpay_signature || ""
    });

    return res.status(201).json({
      success: true,
      order
    });
  } catch (error) {
    console.error("Verify Razorpay payment error:", error);
    return res.status(error.status || 500).json({
      success: false,
      message: error.message || "Failed to verify Razorpay payment."
    });
  }
});

// POST /api/payments/razorpay/webhook - Server-to-server Razorpay webhook reconciliation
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
    const razorpayOrderId = paymentEntity?.order_id;
    const razorpayPaymentId = paymentEntity?.id;

    if (razorpayOrderId) {
      if (event === "payment.captured") {
        await Order.updateOne(
          { razorpayOrderId },
          { paymentStatus: "Paid", razorpayPaymentId: razorpayPaymentId || undefined }
        );
      } else if (event === "payment.failed") {
        await Order.updateOne({ razorpayOrderId }, { paymentStatus: "Failed" });
      } else if (event === "refund.processed") {
        await Order.updateOne({ razorpayOrderId }, { paymentStatus: "Refunded" });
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
