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
      index: true,
      default: ""
    },
    razorpaySignature: {
      type: String,
      default: ""
    },
    status: {
      type: String,
      enum: ["Processing", "Shipped", "Delivered", "Cancelled"],
      default: "Processing"
    },
    cancellationReason: {
      type: String,
      default: ""
    },
    cancelledAt: {
      type: Date,
      default: null
    },
    awb: {
      type: String,
      default: () => `BLUEDART-${Math.floor(1000000 + Math.random() * 9000000)}`
    },
    estimatedDelivery: {
      type: String,
      default: "2-3 business days"
    },
    origin: {
      type: String,
      default: "V-MIND Warehouse, Jaipur, Rajasthan"
    }
  },
  {
    timestamps: true
  }
);

module.exports = mongoose.model("Order", orderSchema);
