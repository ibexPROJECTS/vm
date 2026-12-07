const express = require("express");
const Order = require("../models/Order");
const Product = require("../models/Product");
const { protect, optionalAuth, requireAdmin } = require("../middleware/auth");
const { finalizeVerifiedOrder } = require("../utils/orderHelper");

const router = express.Router();

// POST /api/orders - Place new order (guest or authenticated)
router.post("/", optionalAuth, async (req, res) => {
  try {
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
      paymentId
    });

    return res.status(201).json({
      success: true,
      order
    });
  } catch (error) {
    console.error("Create order error:", error);
    return res.status(error.status || 500).json({
      success: false,
      message: error.message || "Failed to place order."
    });
  }
});

// GET /api/orders/track/:trackingId - Public shipment tracking for /contact
router.get("/track/:trackingId", async (req, res) => {
  try {
    const rawId = req.params.trackingId.trim().toUpperCase();
    const order = await Order.findOne({
      $or: [{ id: rawId }, { awb: rawId }]
    }).lean();

    if (!order) {
      return res.status(404).json({
        success: false,
        message: "Order ID or AWB number not found."
      });
    }

    const statusLabelMap = {
      Processing: "Order Confirmed & Packing at Jaipur Studio",
      Shipped: "In Transit with BlueDart Express",
      Delivered: "Delivered Successfully",
      Cancelled: "Order Cancelled"
    };

    return res.json({
      success: true,
      tracking: {
        id: order.id,
        awb: order.awb,
        status: statusLabelMap[order.status] || order.status,
        rawStatus: order.status,
        estimatedDelivery: order.status === "Delivered" ? "Delivered" : order.estimatedDelivery || "2-3 business days",
        origin: order.origin || "V-MIND Warehouse, Jaipur, Rajasthan",
        destination: order.city,
        date: order.date
      }
    });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Tracking lookup failed." });
  }
});

// GET /api/orders/my - Orders for currently authenticated user
router.get("/my", protect, async (req, res) => {
  try {
    const orders = await Order.find({
      $or: [{ user: req.user._id }, { email: req.user.email }]
    })
      .sort({ createdAt: -1 })
      .lean();

    return res.json({ success: true, count: orders.length, orders });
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

// PATCH /api/orders/:id/status - Admin update fulfillment status
router.patch("/:id/status", protect, requireAdmin, async (req, res) => {
  try {
    const { status } = req.body;
    const allowed = ["Processing", "Shipped", "Delivered", "Cancelled"];
    if (!allowed.includes(status)) {
      return res.status(400).json({ success: false, message: "Invalid order status." });
    }

    const updated = await Order.findOneAndUpdate(
      { id: req.params.id.toUpperCase() },
      { status },
      { new: true }
    ).lean();

    if (!updated) {
      return res.status(404).json({ success: false, message: "Order not found." });
    }

    return res.json({ success: true, order: updated });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Failed to update order status." });
  }
});

// PATCH /api/orders/:id/cancel - Customer self-service order cancellation (Processing orders only)
router.patch("/:id/cancel", protect, async (req, res) => {
  try {
    const orderId = req.params.id.trim().toUpperCase();
    const order = await Order.findOne({ id: orderId });

    if (!order) {
      return res.status(404).json({ success: false, message: "Order not found." });
    }

    const isOwner =
      req.user.role === "admin" ||
      (order.user && order.user.toString() === req.user._id.toString()) ||
      order.email === req.user.email;

    if (!isOwner) {
      return res.status(403).json({ success: false, message: "Not authorized to cancel this order." });
    }

    if (order.status !== "Processing") {
      return res.status(400).json({
        success: false,
        message: `Orders in '${order.status}' stage cannot be cancelled online.`
      });
    }

    order.status = "Cancelled";
    order.cancellationReason = (req.body?.reason || "Cancelled by customer").trim();
    order.cancelledAt = new Date();
    if (order.paymentStatus === "Paid") {
      order.paymentStatus = "Refunded";
    }
    await order.save();

    // Restore product stock
    for (const item of order.items) {
      if (item.productId) {
        await Product.updateOne(
          { id: item.productId },
          { $inc: { stock: item.qty || 1 } }
        );
      }
    }

    return res.json({ success: true, order: order.toObject() });
  } catch (error) {
    console.error("Cancel order error:", error);
    return res.status(500).json({ success: false, message: "Failed to cancel order." });
  }
});

module.exports = router;
