const mongoose = require("mongoose");

const rollbackFailureSchema = new mongoose.Schema(
  {
    recoveryKey: {
      type: String,
      default: "",
      trim: true
    },
    operation: {
      type: String,
      enum: [
        "checkout_stock_rollback",
        "checkout_coupon_rollback",
        "checkout_compensation_rollback",
        "order_cancel_stock_rollback"
      ],
      required: true
    },
    status: {
      type: String,
      enum: ["pending_recovery", "resolved"],
      default: "pending_recovery",
      index: true
    },
    orderId: {
      type: String,
      default: "",
      index: true
    },
    razorpayOrderId: {
      type: String,
      default: ""
    },
    razorpayPaymentId: {
      type: String,
      default: ""
    },
    idempotencyKey: {
      type: String,
      default: ""
    },
    items: {
      type: [
        {
          id: { type: String, default: "" },
          productId: { type: String, default: "" },
          name: { type: String, default: "" },
          qty: { type: Number, default: 1 },
          restorationState: {
            type: String,
            enum: ["pending", "restored", "ambiguous"],
            default: "pending"
          },
          restoredAt: { type: Date, default: null },
          lastError: { type: String, default: "" }
        }
      ],
      default: []
    },
    couponCode: {
      type: String,
      default: ""
    },
    couponRestorationState: {
      type: String,
      enum: ["none", "pending", "restored", "ambiguous"],
      default: "none"
    },
    couponRestoredAt: {
      type: Date,
      default: null
    },
    couponLastError: {
      type: String,
      default: ""
    },
    primaryError: {
      type: String,
      default: ""
    },
    rollbackError: {
      type: String,
      required: true
    },
    attempts: {
      type: Number,
      default: 1
    },
    reconciliationClaimId: {
      type: String,
      default: "",
      index: true
    },
    reconciliationClaimedAt: {
      type: Date,
      default: null
    },
    reconciliationClaimExpiresAt: {
      type: Date,
      default: null
    },
    resolvedAt: {
      type: Date,
      default: null
    }
  },
  {
    timestamps: true
  }
);

rollbackFailureSchema.index(
  { recoveryKey: 1 },
  {
    unique: true,
    partialFilterExpression: { recoveryKey: { $type: "string", $gt: "" } }
  }
);

module.exports = mongoose.model("RollbackFailure", rollbackFailureSchema);
