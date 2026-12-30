const mongoose = require("mongoose");

const intentItemSchema = new mongoose.Schema(
  {
    productId: { type: String, required: true },
    name: { type: String, required: true },
    size: { type: String, default: "L" },
    qty: { type: Number, required: true, min: 1 },
    price: { type: Number, required: true, min: 0 },
    image: { type: String, default: "" }
  },
  { _id: false }
);

const checkoutIntentSchema = new mongoose.Schema(
  {
    razorpayOrderId: {
      type: String,
      required: true,
      unique: true,
      index: true,
      trim: true
    },
    mode: {
      type: String,
      enum: ["live", "test_unconfigured"],
      required: true
    },
    user: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      default: null,
      index: true
    },
    items: {
      type: [intentItemSchema],
      required: true
    },
    pricing: {
      subtotal: { type: Number, required: true, min: 0 },
      discountCode: { type: String, default: "" },
      discountPercent: { type: Number, default: 0 },
      discountAmount: { type: Number, default: 0 },
      shippingFee: { type: Number, default: 0 },
      shippingMethod: { type: String, enum: ["standard", "express"], default: "standard" },
      total: { type: Number, required: true, min: 0 },
      amountPaise: { type: Number, required: true, min: 1 }
    },
    courierQuote: {
      checked: { type: Boolean, default: false },
      serviceable: { type: Boolean, default: null },
      actualCourierCharge: { type: Number, default: null },
      courierName: { type: String, default: "" },
      etd: { type: String, default: "" }
    },
    expectedAmountPaise: {
      type: Number,
      required: true,
      min: 1
    },
    currency: {
      type: String,
      default: "INR",
      uppercase: true,
      trim: true
    },
    pincode: {
      type: String,
      default: ""
    },
    idempotencyKey: {
      type: String,
      default: "",
      index: true
    },
    reconcileTokenHash: {
      type: String,
      default: "",
      index: true
    },
    reconcileTokenExpiresAt: {
      type: Date,
      default: null
    },
    customerSnapshot: {
      customer: { type: String, default: "" },
      email: { type: String, lowercase: true, trim: true, default: "" },
      phone: { type: String, default: "" },
      address: { type: String, default: "" },
      apartment: { type: String, default: "" },
      city: { type: String, default: "" },
      state: { type: String, default: "Rajasthan" },
      pincode: { type: String, default: "" },
      paymentLabel: { type: String, default: "Razorpay Online" }
    },
    status: {
      type: String,
      enum: [
        "created",
        "paid_pending_finalization",
        "finalized",
        "failed",
        "refunded",
        "expired",
        "recovery_required"
      ],
      default: "created",
      index: true
    },
    finalizationClaimId: {
      type: String,
      default: "",
      index: true
    },
    finalizationClaimedAt: {
      type: Date,
      default: null
    },
    finalizationClaimExpiresAt: {
      type: Date,
      default: null,
      index: true
    },
    razorpayPaymentId: {
      type: String,
      default: "",
      index: true
    },
    orderId: {
      type: String,
      default: ""
    },
    lastError: {
      type: String,
      default: ""
    },
    expiresAt: {
      type: Date,
      required: true
    }
  },
  {
    timestamps: true
  }
);

module.exports = mongoose.model("CheckoutIntent", checkoutIntentSchema);
