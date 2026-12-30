const mongoose = require("mongoose");

/**
 * Durable deduplication ledger for idempotent inventory and coupon rollback mutations.
 * Retention policy: records are preserved while replay/reconciliation remains possible.
 * Future archival may safely prune only "applied" records whose parent recovery/order is
 * verified settled and older than an explicit retention window (e.g. >= 180 days).
 */
const rollbackAppliedKeySchema = new mongoose.Schema(
  {
    mutationKey: {
      type: String,
      required: true,
      unique: true,
      trim: true
    },
    resourceType: {
      type: String,
      enum: ["product", "coupon"],
      required: true,
      index: true
    },
    resourceId: {
      type: String,
      required: true,
      trim: true,
      index: true
    },
    recoveryKey: {
      type: String,
      default: "",
      trim: true,
      index: true
    },
    orderId: {
      type: String,
      default: "",
      trim: true
    },
    delta: {
      type: Number,
      required: true
    },
    state: {
      type: String,
      enum: ["claimed", "applied", "recoverable"],
      default: "claimed",
      index: true
    },
    claimedBy: {
      type: String,
      default: ""
    },
    appliedAt: {
      type: Date,
      default: null
    }
  },
  {
    timestamps: true
  }
);

module.exports = mongoose.model("RollbackAppliedKey", rollbackAppliedKeySchema);
