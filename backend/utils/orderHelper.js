const Order = require("../models/Order");
const Product = require("../models/Product");
const Coupon = require("../models/Coupon");

/**
 * Compute authoritative INR totals from MongoDB Product & Coupon records
 * and validate available stock without mutating inventory yet.
 */
async function computeOrderPricingAndValidateStock({
  items = [],
  discountCode = "",
  shippingMethod = "standard"
}) {
  if (!Array.isArray(items) || items.length === 0) {
    const err = new Error("Order must include at least one product item.");
    err.status = 400;
    throw err;
  }

  const resolvedItems = [];
  const stockDeductions = [];
  let subtotal = 0;

  for (const item of items) {
    const qty = Math.max(1, parseInt(item.qty || item.quantity || 1, 10));
    let unitPrice = Number(item.price || 0);
    let productName = item.name || "Streetwear Apparel";
    let image = item.image || "";

    if (item.productId) {
      const dbProduct = await Product.findOne({ id: item.productId });
      if (dbProduct) {
        if (typeof dbProduct.stock === "number" && dbProduct.stock < qty) {
          const stockErr = new Error(
            dbProduct.stock === 0
              ? `"${dbProduct.name}" is currently sold out.`
              : `Only ${dbProduct.stock} unit(s) of "${dbProduct.name}" left in stock.`
          );
          stockErr.status = 400;
          throw stockErr;
        }
        unitPrice = dbProduct.price;
        productName = dbProduct.name;
        image = image || dbProduct.primaryImage;
        if (typeof dbProduct.stock === "number") {
          stockDeductions.push({ product: dbProduct, qty });
        }
      }
    }

    subtotal += unitPrice * qty;
    resolvedItems.push({
      productId: item.productId || "",
      name: productName,
      size: item.size || "L",
      qty,
      price: unitPrice,
      image
    });
  }

  let appliedCode = "";
  let discountPercent = 0;
  let discountAmount = 0;
  let isFreeShippingCoupon = false;
  let couponDoc = null;

  if (discountCode && discountCode.trim()) {
    const cleanCode = discountCode.trim().toUpperCase();
    const coupon = await Coupon.findOne({ code: cleanCode, status: "Active" });
    if (coupon) {
      couponDoc = coupon;
      appliedCode = coupon.code;
      if (coupon.type === "shipping") {
        isFreeShippingCoupon = true;
      } else {
        discountPercent = coupon.discount;
        discountAmount = Math.round((subtotal * discountPercent) / 100);
      }
    }
  }

  const cleanShippingMethod = shippingMethod === "express" ? "express" : "standard";
  const shippingFee =
    cleanShippingMethod === "express" && subtotal < 1999 && !isFreeShippingCoupon ? 99 : 0;
  const total = Math.max(0, subtotal - discountAmount + shippingFee);

  return {
    resolvedItems,
    stockDeductions,
    couponDoc,
    pricing: {
      subtotal,
      discountCode: appliedCode,
      discountPercent,
      discountAmount,
      shippingFee,
      shippingMethod: cleanShippingMethod,
      total,
      amountPaise: Math.round(total * 100)
    }
  };
}

/**
 * Deduct inventory, record coupon usage, and persist an Order document.
 */
async function finalizeVerifiedOrder({
  user = null,
  customer,
  email,
  phone = "",
  address,
  apartment = "",
  city,
  state = "Rajasthan",
  pincode = "302012",
  shippingMethod = "standard",
  discountCode = "",
  items = [],
  paymentLabel = "Razorpay Online",
  paymentMethod = "razorpay",
  paymentStatus = "Paid",
  paymentId = "",
  razorpayOrderId = "",
  razorpayPaymentId = "",
  razorpaySignature = ""
}) {
  const { resolvedItems, stockDeductions, couponDoc, pricing } =
    await computeOrderPricingAndValidateStock({ items, discountCode, shippingMethod });

  for (const entry of stockDeductions) {
    entry.product.stock = Math.max(0, entry.product.stock - entry.qty);
    await entry.product.save();
  }

  if (couponDoc) {
    couponDoc.uses += 1;
    await couponDoc.save();
  }

  const orderId = `VM-${Math.floor(100000 + Math.random() * 900000)}`;
  const fullAddress = apartment ? `${address}, ${apartment}` : address;

  const order = await Order.create({
    id: orderId,
    user: user ? user._id : null,
    customer: customer.trim(),
    email: email.trim().toLowerCase(),
    phone,
    city: state ? `${city}, ${state}` : city,
    state: state || "Rajasthan",
    pincode: pincode || "302012",
    address: `${fullAddress}, ${city}${state ? `, ${state}` : ""}${pincode ? ` - ${pincode}` : ""}`,
    apartment,
    date: "Just now",
    items: resolvedItems,
    subtotal: pricing.subtotal,
    discountCode: pricing.discountCode,
    discountPercent: pricing.discountPercent,
    discountAmount: pricing.discountAmount,
    shipping: pricing.shippingFee,
    shippingMethod: pricing.shippingMethod,
    total: pricing.total,
    payment: paymentLabel,
    paymentMethod,
    paymentStatus,
    paymentId: paymentId || razorpayPaymentId || `PAY-VM-${Date.now().toString().slice(-6)}`,
    razorpayOrderId,
    razorpayPaymentId,
    razorpaySignature,
    estimatedDelivery: pricing.shippingMethod === "express" ? "1-2 business days" : "2-5 business days",
    status: "Processing"
  });

  return order.toObject();
}

module.exports = {
  computeOrderPricingAndValidateStock,
  finalizeVerifiedOrder
};
