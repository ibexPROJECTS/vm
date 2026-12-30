const mongoose = require("mongoose");

const orderItemSchema = new mongoose.Schema(
  {
    productId: { type: String, default: "" },
    name: { type: String, required: true },
    size: { type: String, default: "L" },
    qty: { type: Number, required: true, min: 1 },
    price: { type: Number, required: true, min: 0 },
    image: { type: String, default: "" }
  },
  { _id: false }
);

const orderSchema = new mongoose.Schema(
  {
    id: {
      type: String,
      required: true,
      unique: true,
      uppercase: true,
      trim: true
    },
    user: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      default: null
    },
    customer: {
      type: String,
      required: [true, "Customer name is required"],
      trim: true
    },
    email: {
      type: String,
      required: [true, "Customer email is required"],
      lowercase: true,
      trim: true
    },
    phone: {
      type: String,
      default: ""
    },
    city: {
      type: String,
      required: true,
      trim: true
    },
    state: {
      type: String,
      default: "Rajasthan"
    },
    pincode: {
      type: String,
      default: "302012"
    },
    address: {
      type: String,
      required: [true, "Shipping address is required"]
    },
    apartment: {
      type: String,
      default: ""
    },
    date: {
      type: String,
      default: () =>
        new Date().toLocaleDateString("en-IN", {
          day: "2-digit",
          month: "short",
          year: "numeric"
        })
    },
    items: {
      type: [orderItemSchema],
      required: true,
      validate: [(arr) => arr.length > 0, "Order must contain at least one item"]
    },
    subtotal: {
      type: Number,
      required: true,
      min: 0
    },
    discountCode: {
      type: String,
      default: ""
    },
    discountPercent: {
      type: Number,
      default: 0
    },
    discountAmount: {
      type: Number,
      default: 0
    },
    shipping: {
      type: Number,
      default: 0
    },
    shippingMethod: {
      type: String,
      enum: ["standard", "express"],
      default: "standard"
    },
    total: {
      type: Number,
      required: true,
      min: 0
    },
    payment: {
      type: String,
      default: "Razorpay Online"
    },
    paymentMethod: {
      type: String,
      enum: ["razorpay", "online", "upi", "card", "netbanking"],
      default: "razorpay"
    },
    paymentStatus: {
      type: String,
      enum: ["Pending", "Paid", "Refunded", "Failed"],
      default: "Paid"
    },
    paymentId: {
      type: String,
      default: ""
    },
    razorpayOrderId: {
      type: String,
      index: true,
      default: ""
    },
    razorpayPaymentId: {
      type: String,
      default: ""
    },
    razorpaySignature: {
      type: String,
      default: ""
    },
    idempotencyKey: {
      type: String,
      unique: true,
      sparse: true
    },
    status: {
      type: String,
      enum: ["Processing", "Shipped", "Delivered", "Cancelled"],
      default: "Processing"
    },
    shipmentStatus: {
      type: String,
      enum: [
        "Not Created",
        "Created",
        "AWB Assigned",
        "Pickup Scheduled",
        "In Transit",
        "Out for Delivery",
        "Delivered",
        "Cancelled",
        "Delivery Exception"
      ],
      default: "Not Created"
    },
    cancellationReason: {
      type: String,
      default: ""
    },
    cancelledAt: {
      type: Date,
      default: null
    },
    cancellationState: {
      type: String,
      enum: ["none", "cancel_pending_provider", "cancel_failed", "completed"],
      default: "none"
    },
    inventoryRestored: {
      type: Boolean,
      default: false
    },
    restoredProductIds: {
      type: [String],
      default: []
    },
    rollbackStatus: {
      type: String,
      enum: ["none", "succeeded", "failed"],
      default: "none"
    },
    rollbackErrors: {
      type: [String],
      default: []
    },
    awb: {
      type: String,
      default: ""
    },
    estimatedDelivery: {
      type: String,
      default: ""
    },
    origin: {
      type: String,
      default: "V-MIND Warehouse, Jaipur, Rajasthan"
    },
    shiprocket: {
      orderId: { type: Number, default: null, index: true },
      shipmentId: { type: Number, default: null, index: true },
      channelOrderId: { type: String, default: "" },
      awb: { type: String, default: "", index: true },
      courierId: { type: Number, default: null },
      courierName: { type: String, default: "" },
      actualCourierCharge: { type: Number, default: null },
      etd: { type: String, default: "" },
      pickupTokenNumber: { type: String, default: "" },
      pickupScheduledDate: { type: String, default: "" },
      labelUrl: { type: String, default: "" },
      manifestUrl: { type: String, default: "" },
      lastError: { type: String, default: "" },
      lastSyncedAt: { type: Date, default: null },
      lastTrackingSyncAt: { type: Date, default: null },
      trackingSyncLockKey: { type: String, default: "" },
      trackingSyncExpiresAt: { type: Date, default: null },
      bookingLockKey: { type: String, default: "" },
      lockOperation: { type: String, default: "" },
      lockAcquiredAt: { type: Date, default: null },
      lockExpiresAt: { type: Date, default: null },
      operationState: { type: String, default: "idle" },
      pendingOperation: { type: String, default: "" },
      weightKg: { type: Number, default: null },
      lengthCm: { type: Number, default: null },
      breadthCm: { type: Number, default: null },
      heightCm: { type: Number, default: null },
      processedWebhookKeys: { type: [String], default: [] },
      trackingEvents: {
        type: [
          {
            date: { type: String, default: "" },
            status: { type: String, default: "" },
            activity: { type: String, default: "" },
            location: { type: String, default: "" },
            srStatus: { type: String, default: "" }
          }
        ],
        default: []
      }
    }
  },
  {
    timestamps: true
  }
);

orderSchema.index(
  { razorpayPaymentId: 1 },
  {
    name: "razorpayPaymentId_partial_unique_v1",
    unique: true,
    partialFilterExpression: {
      razorpayPaymentId: {
        $type: "string",
        $gt: ""
      }
    }
  }
);

module.exports = mongoose.model("Order", orderSchema);
