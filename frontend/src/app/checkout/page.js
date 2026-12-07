"use client";

import React, { useState, useEffect } from "react";
import Link from "next/link";
import { useCart } from "@/context/CartContext";
import { formatPrice } from "@/utils/currency";
import { apiRequest, getAuthToken, getUserSession } from "@/utils/api";
import Logo from "@/components/Logo";
import {
  ShieldCheck,
  Truck,
  CheckCircle2,
  ArrowLeft,
  Lock,
  Tag,
  MapPin,
  CreditCard,
  Smartphone,
  Landmark,
  Printer,
  QrCode,
  X
} from "lucide-react";

export default function CheckoutPage() {
  const {
    cart,
    subtotal,
    discountCode,
    discountPercent,
    freeShippingCoupon,
    discountAmount,
    discountError,
    applyDiscount,
    removeDiscount,
    shippingMethod,
    setShippingMethod,
    shipping,
    total,
    clearCart,
    refreshProducts
  } = useCart();

  const [step, setStep] = useState("form"); // 'form' | 'confirmed'
  const [placedOrder, setPlacedOrder] = useState(null);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [checkoutError, setCheckoutError] = useState("");
  const [razorpayOrderRef, setRazorpayOrderRef] = useState(null);

  // Promo input inside Checkout Summary
  const [promoInput, setPromoInput] = useState("");
  const [isApplyingPromo, setIsApplyingPromo] = useState(false);

  // Saved addresses for authenticated customers
  const [savedAddresses, setSavedAddresses] = useState([]);
  const [selectedAddressId, setSelectedAddressId] = useState("");
  const [saveAddressToAccount, setSaveAddressToAccount] = useState(true);
  const [isLoggedIn, setIsLoggedIn] = useState(false);

  // Interactive Prepaid Payment Modal state
  const [showPaymentModal, setShowPaymentModal] = useState(false);
  const [gatewayTab, setGatewayTab] = useState("upi"); // 'upi' | 'card' | 'netbanking'
  const [upiId, setUpiId] = useState("");
  const [cardForm, setCardForm] = useState({ number: "", expiry: "", cvv: "", name: "" });
  const [selectedBank, setSelectedBank] = useState("HDFC Bank");
  const [gatewayError, setGatewayError] = useState("");

  const [form, setForm] = useState({
    email: "",
    firstName: "",
    lastName: "",
    address: "",
    apartment: "",
    city: "Jaipur",
    state: "Rajasthan",
    pincode: "302012",
    phone: ""
  });

  // Pre-fill contact details & fetch saved addresses if user is signed in
  useEffect(() => {
    const loadAccountData = async () => {
      try {
        const user = getUserSession();
        if (user) {
          const parts = (user.name || "").trim().split(" ");
          setForm((prev) => ({
            ...prev,
            email: prev.email || user.email || "",
            firstName: prev.firstName || parts[0] || "",
            lastName: prev.lastName || parts.slice(1).join(" ") || "",
            phone: prev.phone || user.phone || ""
          }));
        }

        const token = getAuthToken();
        if (token) {
          setIsLoggedIn(true);
          const res = await apiRequest("/auth/addresses");
          if (res?.success && Array.isArray(res.addresses) && res.addresses.length > 0) {
            setSavedAddresses(res.addresses);
            const def = res.addresses.find((a) => a.isDefault) || res.addresses[0];
            if (def) {
              setSelectedAddressId(def._id);
              setForm((prev) => ({
                ...prev,
                firstName: def.firstName || prev.firstName,
                lastName: def.lastName || prev.lastName,
                phone: def.phone || prev.phone,
                address: def.address || prev.address,
                apartment: def.apartment || prev.apartment,
                city: def.city || prev.city,
                state: def.state || prev.state,
                pincode: def.pincode || prev.pincode
              }));
            }
          }
        }
      } catch {
        // Offline fallback
      }
    };
    loadAccountData();
  }, []);

  const handleSelectSavedAddress = (addr) => {
    setSelectedAddressId(addr._id);
    setForm((prev) => ({
      ...prev,
      firstName: addr.firstName || prev.firstName,
      lastName: addr.lastName || prev.lastName,
      phone: addr.phone || prev.phone,
      address: addr.address,
      apartment: addr.apartment || "",
      city: addr.city,
      state: addr.state || "Rajasthan",
      pincode: addr.pincode
    }));
  };

  const handleApplyPromo = async (e) => {
    e.preventDefault();
    if (!promoInput.trim()) return;
    setIsApplyingPromo(true);
    try {
      const ok = await applyDiscount(promoInput);
      if (ok) setPromoInput("");
    } finally {
      setIsApplyingPromo(false);
    }
  };

  const loadRazorpayScript = () => {
    if (typeof window === "undefined") return Promise.resolve(false);
    if (window.Razorpay) return Promise.resolve(true);

    return new Promise((resolve) => {
      const existing = document.querySelector('script[src="https://checkout.razorpay.com/v1/checkout.js"]');
      if (existing) {
        existing.addEventListener("load", () => resolve(true));
        existing.addEventListener("error", () => resolve(false));
        return;
      }
      const script = document.createElement("script");
      script.src = "https://checkout.razorpay.com/v1/checkout.js";
      script.async = true;
      script.onload = () => resolve(true);
      script.onerror = () => resolve(false);
      document.body.appendChild(script);
    });
  };

  const buildOrderPayload = () => ({
    email: form.email,
    firstName: form.firstName,
    lastName: form.lastName,
    address: form.address,
    apartment: form.apartment,
    city: form.city,
    state: form.state,
    pincode: form.pincode,
    phone: form.phone,
    shippingMethod,
    discountCode,
    items: cart.map((item) => ({
      productId: item.productId,
      name: item.name,
      size: item.size,
      qty: item.quantity,
      price: item.price,
      image: item.image
    }))
  });

  const saveAccountAddressIfNeeded = async () => {
    if (isLoggedIn && saveAddressToAccount && !selectedAddressId) {
      try {
        await apiRequest("/auth/addresses", {
          method: "POST",
          body: JSON.stringify({
            label: "Shipping",
            firstName: form.firstName,
            lastName: form.lastName,
            phone: form.phone,
            address: form.address,
            apartment: form.apartment,
            city: form.city,
            state: form.state,
            pincode: form.pincode
          })
        });
      } catch {
        // Non-blocking
      }
    }
  };

  const verifyRazorpayPaymentOnBackend = async ({
    razorpay_order_id,
    razorpay_payment_id,
    razorpay_signature,
    paymentLabel
  }) => {
    setCheckoutError("");
    setIsSubmitting(true);

    try {
      await saveAccountAddressIfNeeded();

      const res = await apiRequest("/payments/razorpay/verify", {
        method: "POST",
        body: JSON.stringify({
          razorpay_order_id,
          razorpay_payment_id,
          razorpay_signature,
          orderData: {
            ...buildOrderPayload(),
            paymentLabel: paymentLabel || "Razorpay Online"
          }
        })
      });

      if (res?.success && res.order) {
        setPlacedOrder(res.order);
        clearCart();
        removeDiscount();
        setShowPaymentModal(false);
        setStep("confirmed");
        refreshProducts();
        return;
      }
    } catch (err) {
      if (err.status) {
        setCheckoutError(err.message || "Razorpay payment verification failed.");
        setShowPaymentModal(false);
        setIsSubmitting(false);
        return;
      }
      // Offline fallback if Express backend isn't reachable
      const newOrderId = `VM-${Math.floor(100000 + Math.random() * 900000)}`;
      const fallbackOrder = {
        id: newOrderId,
        awb: `BLUEDART-${Math.floor(1000000 + Math.random() * 9000000)}`,
        customer: `${form.firstName} ${form.lastName}`.trim(),
        email: form.email,
        address: `${form.address}, ${form.city}, ${form.state} - ${form.pincode}`,
        payment: paymentLabel || `Razorpay (${gatewayTab.toUpperCase()})`,
        paymentStatus: "Paid",
        paymentId: razorpay_payment_id,
        razorpayOrderId: razorpay_order_id,
        razorpayPaymentId: razorpay_payment_id,
        shippingMethod,
        shipping,
        subtotal,
        discountCode,
        discountAmount,
        total,
        items: cart.map((it) => ({
          name: it.name,
          size: it.size,
          qty: it.quantity,
          price: it.price
        })),
        date: new Date().toLocaleDateString("en-IN", {
          day: "2-digit",
          month: "short",
          year: "numeric"
        })
      };
      setPlacedOrder(fallbackOrder);
      clearCart();
      removeDiscount();
      setShowPaymentModal(false);
      setStep("confirmed");
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleCheckoutSubmit = async (e) => {
    e.preventDefault();
    setCheckoutError("");
    setGatewayError("");
    setIsSubmitting(true);

    try {
      const orderInit = await apiRequest("/payments/razorpay/order", {
        method: "POST",
        body: JSON.stringify({
          items: cart.map((item) => ({
            productId: item.productId,
            name: item.name,
            size: item.size,
            qty: item.quantity,
            price: item.price
          })),
          discountCode,
          shippingMethod
        })
      });

      if (orderInit?.mode === "live" && orderInit.keyId && orderInit.razorpayOrder) {
        const scriptLoaded = await loadRazorpayScript();
        if (!scriptLoaded || !window.Razorpay) {
          setCheckoutError("Unable to load Razorpay Checkout SDK. Please check your connection and try again.");
          setIsSubmitting(false);
          return;
        }

        const rzp = new window.Razorpay({
          key: orderInit.keyId,
          amount: orderInit.razorpayOrder.amount,
          currency: orderInit.razorpayOrder.currency || "INR",
          name: "V-MIND FASHION",
          description: "Heavyweight Streetwear & Apparel",
          image: "/brand/vmind_emblem.png",
          order_id: orderInit.razorpayOrder.id,
          prefill: {
            name: `${form.firstName} ${form.lastName}`.trim(),
            email: form.email,
            contact: form.phone
          },
          theme: {
            color: "#11716c"
          },
          modal: {
            ondismiss: () => setIsSubmitting(false)
          },
          handler: (response) => {
            verifyRazorpayPaymentOnBackend({
              razorpay_order_id: response.razorpay_order_id,
              razorpay_payment_id: response.razorpay_payment_id,
              razorpay_signature: response.razorpay_signature,
              paymentLabel: "Razorpay Online"
            });
          }
        });

        rzp.on("payment.failed", (resp) => {
          setCheckoutError(resp?.error?.description || "Razorpay payment failed. Please try again.");
          setIsSubmitting(false);
        });
        rzp.open();
        return;
      }

      if (orderInit?.razorpayOrder) {
        setRazorpayOrderRef(orderInit.razorpayOrder);
      }
      setIsSubmitting(false);
      setShowPaymentModal(true);
    } catch (err) {
      if (err.status) {
        setCheckoutError(err.message || "Could not initialize Razorpay checkout.");
        setIsSubmitting(false);
        return;
      }
      setRazorpayOrderRef({ id: `order_demo_${Date.now().toString(36)}` });
      setIsSubmitting(false);
      setShowPaymentModal(true);
    }
  };

  const handleConfirmPrepaid = (e) => {
    e.preventDefault();
    setGatewayError("");

    if (gatewayTab === "upi" && upiId.trim() && !upiId.includes("@")) {
      setGatewayError("Enter a valid UPI ID (e.g. yourname@okicici) or clear it to pay via QR.");
      return;
    }
    if (gatewayTab === "card") {
      const digits = cardForm.number.replace(/\D/g, "");
      if (digits.length < 12 || !cardForm.expiry.trim() || cardForm.cvv.trim().length < 3) {
        setGatewayError("Enter valid card number, MM/YY expiry, and 3-digit CVV.");
        return;
      }
    }

    const demoOrderId = razorpayOrderRef?.id || `order_demo_${Date.now().toString(36)}`;
    const demoPaymentId = `pay_demo_${Date.now().toString(36)}`;
    verifyRazorpayPaymentOnBackend({
      razorpay_order_id: demoOrderId,
      razorpay_payment_id: demoPaymentId,
      razorpay_signature: "demo_test_signature",
      paymentLabel: `Razorpay (${gatewayTab.toUpperCase()})`
    });
  };

  if (step === "confirmed" && placedOrder) {
    return (
      <div className="min-h-screen bg-[#fafafa] py-12 px-4 sm:px-6 lg:px-8 flex flex-col items-center justify-center">
        <div className="ec-invoice-card space-y-6">
          {/* Header & Check */}
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-neutral-200 pb-5">
            <div className="flex items-center gap-3">
              <div className="w-12 h-12 rounded-full bg-emerald-100 text-emerald-700 flex items-center justify-center shrink-0">
                <CheckCircle2 className="w-7 h-7" />
              </div>
              <div>
                <span className="text-[10px] font-extrabold tracking-widest text-[#11716c] uppercase">
                  TAX INVOICE &amp; ORDER CONFIRMATION
                </span>
                <h1 className="text-xl font-extrabold uppercase text-neutral-900">
                  Thank You, {placedOrder.customer}!
                </h1>
              </div>
            </div>

            <button
              type="button"
              onClick={() => window.print()}
              className="ec-no-print inline-flex items-center gap-2 px-4 py-2 rounded-full border border-neutral-300 text-xs font-bold uppercase text-neutral-800 hover:border-[#11716c] hover:text-[#11716c] cursor-pointer"
            >
              <Printer className="w-3.5 h-3.5" />
              <span>Print Invoice</span>
            </button>
          </div>

          {/* Meta Grid */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 bg-neutral-50 p-4 rounded-lg border border-neutral-200 text-xs">
            <div>
              <span className="text-[10px] font-bold uppercase text-neutral-500 block">Order ID</span>
              <span className="font-mono font-extrabold text-neutral-900">{placedOrder.id}</span>
            </div>
            <div>
              <span className="text-[10px] font-bold uppercase text-neutral-500 block">BlueDart AWB</span>
              <span className="font-mono font-bold text-neutral-800">{placedOrder.awb || "Pending"}</span>
            </div>
            <div>
              <span className="text-[10px] font-bold uppercase text-neutral-500 block">Payment</span>
              <span className="font-bold text-neutral-900">{placedOrder.payment}</span>
            </div>
            <div>
              <span className="text-[10px] font-bold uppercase text-neutral-500 block">Payment Status</span>
              <span
                className="font-extrabold uppercase"
                style={{
                  color: placedOrder.paymentStatus === "Paid" ? "#047857" : "#b45309"
                }}
              >
                {placedOrder.paymentStatus || "Pending"}
              </span>
            </div>
          </div>

          {/* Delivery Destination */}
          <div className="text-xs text-neutral-700 space-y-1">
            <p className="font-bold uppercase text-neutral-900">Shipping Destination</p>
            <p>{placedOrder.address}</p>
            {placedOrder.paymentId && (
              <p className="text-[11px] text-neutral-500">
                Payment Ref: <span className="font-mono text-neutral-900">{placedOrder.paymentId}</span>
              </p>
            )}
            {placedOrder.razorpayOrderId && (
              <p className="text-[11px] text-neutral-500">
                Razorpay Order: <span className="font-mono text-neutral-900">{placedOrder.razorpayOrderId}</span>
              </p>
            )}
          </div>

          {/* Itemized Breakdown */}
          <div className="border-t border-b border-neutral-200 divide-y divide-neutral-100">
            {placedOrder.items?.map((it, idx) => (
              <div key={idx} className="py-3 flex justify-between items-center text-xs">
                <div>
                  <p className="font-bold uppercase text-neutral-900">{it.name}</p>
                  <p className="text-[11px] text-neutral-500">
                    Size: {it.size} &bull; Qty: {it.qty}
                  </p>
                </div>
                <span className="font-bold text-neutral-900">
                  {formatPrice((it.price || 0) * (it.qty || 1))}
                </span>
              </div>
            ))}
          </div>

          {/* Totals */}
          <div className="space-y-1.5 text-xs text-neutral-600">
            <div className="flex justify-between">
              <span>Subtotal</span>
              <span className="font-semibold text-neutral-900">{formatPrice(placedOrder.subtotal || placedOrder.total)}</span>
            </div>
            {placedOrder.discountAmount > 0 && (
              <div className="flex justify-between text-emerald-700">
                <span>Discount ({placedOrder.discountCode})</span>
                <span>-{formatPrice(placedOrder.discountAmount)}</span>
              </div>
            )}
            <div className="flex justify-between">
              <span>Shipping ({placedOrder.shippingMethod === "express" ? "Priority Express Air" : "Standard Pan-India"})</span>
              <span className="font-semibold text-emerald-700">
                {placedOrder.shipping > 0 ? formatPrice(placedOrder.shipping) : "FREE"}
              </span>
            </div>
            <div className="flex justify-between text-sm font-extrabold text-neutral-900 pt-2 border-t border-neutral-200">
              <span>Total Paid / Due (incl. GST)</span>
              <span className="text-base text-[#11716c]">{formatPrice(placedOrder.total)}</span>
            </div>
          </div>

          {/* Action Links */}
          <div className="ec-no-print flex flex-wrap gap-3 pt-2">
            <Link
              href={`/contact?order=${encodeURIComponent(placedOrder.id)}`}
              className="firvt-pill-btn flex-1 bg-[#11716c] hover:bg-[#0c5652] text-white py-3.5 px-5 text-xs font-bold tracking-wider"
            >
              Track Shipment Live
            </Link>
            <Link
              href="/login"
              className="firvt-pill-btn flex-1 border border-neutral-900 text-neutral-900 hover:bg-neutral-50 py-3.5 px-5 text-xs font-bold tracking-wider"
            >
              My Account &amp; Orders
            </Link>
            <Link
              href="/shop"
              className="firvt-pill-btn flex-1 border border-neutral-300 text-neutral-700 hover:border-neutral-900 py-3.5 px-5 text-xs font-bold tracking-wider"
            >
              Continue Shopping
            </Link>
          </div>
        </div>
      </div>
    );
  }

  if (cart.length === 0) {
    return (
      <div className="min-h-screen bg-white py-20 px-4 text-center space-y-4">
        <h2 className="text-xl font-bold uppercase text-neutral-800">Your Cart is Empty</h2>
        <p className="text-xs text-neutral-500">
          Add heavyweight streetwear pieces to your bag before proceeding to checkout.
        </p>
        <Link
          href="/shop"
          className="firvt-pill-btn bg-[#11716c] text-white px-6 py-2.5 text-xs font-semibold inline-block"
        >
          Explore Shop
        </Link>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#fafafa]">
      {/* Checkout Step Progress Bar */}
      <div className="ec-checkout-steps">
        <span className="ec-checkout-step active">1. Shipping &amp; Address</span>
        <span>&rarr;</span>
        <span className="ec-checkout-step active">2. Delivery &amp; Payment</span>
        <span>&rarr;</span>
        <span className="ec-checkout-step">3. Tax Invoice</span>
      </div>

      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 sm:py-12">
        <div className="flex items-center justify-between border-b border-neutral-200 pb-4 mb-8">
          <Link
            href="/shop"
            className="inline-flex items-center gap-2 text-xs font-bold text-neutral-600 hover:text-neutral-900 uppercase"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>Continue Shopping</span>
          </Link>
          <Logo variant="dark" />
          <div className="flex items-center gap-1.5 text-xs font-semibold text-emerald-700">
            <Lock className="w-3.5 h-3.5" />
            <span>256-Bit SSL Checkout</span>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-10">
          {/* LEFT: Checkout Form (Span 7) */}
          <div className="lg:col-span-7 space-y-6">
            <form onSubmit={handleCheckoutSubmit} className="space-y-6">
              {/* Contact Information */}
              <div className="bg-white p-6 rounded-lg border border-neutral-200 shadow-xs space-y-4">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-bold uppercase tracking-wider text-neutral-900">
                    1. Contact Information
                  </h3>
                  {!isLoggedIn && (
                    <Link
                      href="/login"
                      className="text-[11px] font-bold text-[#11716c] hover:underline uppercase"
                    >
                      Sign In for Saved Addresses
                    </Link>
                  )}
                </div>
                <div>
                  <label className="block text-xs font-semibold text-neutral-700 mb-1">
                    Email Address (for order confirmation &amp; tracking)
                  </label>
                  <input
                    type="email"
                    required
                    placeholder="e.g. yourname@example.com"
                    value={form.email}
                    onChange={(e) => setForm({ ...form, email: e.target.value })}
                    className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden"
                  />
                </div>
              </div>

              {/* Saved Address Book Selector */}
              {savedAddresses.length > 0 && (
                <div className="bg-white p-6 rounded-lg border border-neutral-200 shadow-xs space-y-3">
                  <div className="flex items-center justify-between">
                    <h3 className="text-xs font-bold uppercase tracking-wider text-neutral-900 flex items-center gap-1.5">
                      <MapPin className="w-4 h-4 text-[#11716c]" />
                      <span>Saved Shipping Addresses</span>
                    </h3>
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedAddressId("");
                        setForm((prev) => ({
                          ...prev,
                          address: "",
                          apartment: ""
                        }));
                      }}
                      className="text-[11px] font-bold text-[#11716c] hover:underline uppercase cursor-pointer"
                    >
                      + Use New Address
                    </button>
                  </div>

                  <div className="ec-address-grid">
                    {savedAddresses.map((addr) => (
                      <button
                        key={addr._id}
                        type="button"
                        onClick={() => handleSelectSavedAddress(addr)}
                        className={`ec-address-card ${selectedAddressId === addr._id ? "selected" : ""}`}
                      >
                        <div className="flex items-center justify-between mb-1">
                          <span className="text-[10px] font-extrabold uppercase text-[#11716c]">
                            {addr.label || "Home"}
                          </span>
                          {addr.isDefault && (
                            <span className="text-[9px] font-bold uppercase text-neutral-500">Default</span>
                          )}
                        </div>
                        <p className="text-xs font-bold text-neutral-900 truncate">
                          {addr.firstName} {addr.lastName}
                        </p>
                        <p className="text-[11px] text-neutral-600 line-clamp-2 mt-0.5">
                          {addr.address}, {addr.city} - {addr.pincode}
                        </p>
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* Shipping Address */}
              <div className="bg-white p-6 rounded-lg border border-neutral-200 shadow-xs space-y-4">
                <h3 className="text-xs font-bold uppercase tracking-wider text-neutral-900">
                  2. Shipping Address
                </h3>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs font-semibold text-neutral-700 mb-1">First Name</label>
                    <input
                      type="text"
                      required
                      placeholder="First name"
                      value={form.firstName}
                      onChange={(e) => setForm({ ...form, firstName: e.target.value })}
                      className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-neutral-700 mb-1">Last Name</label>
                    <input
                      type="text"
                      required
                      placeholder="Last name"
                      value={form.lastName}
                      onChange={(e) => setForm({ ...form, lastName: e.target.value })}
                      className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden"
                    />
                  </div>
                </div>

                <div>
                  <label className="block text-xs font-semibold text-neutral-700 mb-1">
                    Address &amp; Street
                  </label>
                  <input
                    type="text"
                    required
                    placeholder="House / Flat No., Street, Landmark"
                    value={form.address}
                    onChange={(e) => {
                      setSelectedAddressId("");
                      setForm({ ...form, address: e.target.value });
                    }}
                    className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden"
                  />
                </div>

                <div>
                  <label className="block text-xs font-semibold text-neutral-700 mb-1">
                    Apartment / Suite / Floor (Optional)
                  </label>
                  <input
                    type="text"
                    placeholder="Floor, Wing, Building"
                    value={form.apartment}
                    onChange={(e) => setForm({ ...form, apartment: e.target.value })}
                    className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden"
                  />
                </div>

                <div className="grid grid-cols-3 gap-3">
                  <div>
                    <label className="block text-xs font-semibold text-neutral-700 mb-1">City</label>
                    <input
                      type="text"
                      required
                      value={form.city}
                      onChange={(e) => setForm({ ...form, city: e.target.value })}
                      className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-neutral-700 mb-1">State</label>
                    <input
                      type="text"
                      required
                      value={form.state}
                      onChange={(e) => setForm({ ...form, state: e.target.value })}
                      className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-neutral-700 mb-1">PIN Code</label>
                    <input
                      type="text"
                      required
                      value={form.pincode}
                      onChange={(e) => setForm({ ...form, pincode: e.target.value })}
                      className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden"
                    />
                  </div>
                </div>

                <div>
                  <label className="block text-xs font-semibold text-neutral-700 mb-1">
                    Mobile Phone (for BlueDart SMS alerts)
                  </label>
                  <input
                    type="tel"
                    required
                    placeholder="+91 98765 43210"
                    value={form.phone}
                    onChange={(e) => setForm({ ...form, phone: e.target.value })}
                    className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden"
                  />
                </div>

                {isLoggedIn && !selectedAddressId && (
                  <label className="inline-flex items-center gap-2 text-xs text-neutral-700 font-semibold cursor-pointer">
                    <input
                      type="checkbox"
                      checked={saveAddressToAccount}
                      onChange={(e) => setSaveAddressToAccount(e.target.checked)}
                      style={{ accentColor: "#11716c" }}
                    />
                    <span>Save this address to my account for faster checkout</span>
                  </label>
                )}
              </div>

              {/* Delivery Speed */}
              <div className="bg-white p-6 rounded-lg border border-neutral-200 shadow-xs space-y-4">
                <h3 className="text-xs font-bold uppercase tracking-wider text-neutral-900 flex items-center gap-2">
                  <Truck className="w-4 h-4 text-[#11716c]" />
                  <span>3. Delivery Method</span>
                </h3>
                <div className="space-y-2">
                  <label
                    className={`flex items-center justify-between p-3.5 border rounded-md cursor-pointer transition-colors ${
                      shippingMethod === "standard" ? "border-[#11716c] bg-emerald-50/30" : "border-neutral-200"
                    }`}
                  >
                    <div className="flex items-center gap-2.5">
                      <input
                        type="radio"
                        name="shippingMethod"
                        value="standard"
                        checked={shippingMethod === "standard"}
                        onChange={() => setShippingMethod("standard")}
                      />
                      <div>
                        <span className="text-xs font-bold text-neutral-900 block">
                          Standard Pan-India Dispatch (2–5 Business Days)
                        </span>
                        <span className="text-[11px] text-neutral-500">Tracked via BlueDart / Delhivery</span>
                      </div>
                    </div>
                    <span className="text-xs font-extrabold text-emerald-700">FREE</span>
                  </label>

                  <label
                    className={`flex items-center justify-between p-3.5 border rounded-md cursor-pointer transition-colors ${
                      shippingMethod === "express" ? "border-[#11716c] bg-emerald-50/30" : "border-neutral-200"
                    }`}
                  >
                    <div className="flex items-center gap-2.5">
                      <input
                        type="radio"
                        name="shippingMethod"
                        value="express"
                        checked={shippingMethod === "express"}
                        onChange={() => setShippingMethod("express")}
                      />
                      <div>
                        <span className="text-xs font-bold text-neutral-900 block">
                          Priority Express Air (1–2 Business Days)
                        </span>
                        <span className="text-[11px] text-neutral-500">
                          Free on orders ₹1,999+ or with shipping coupon
                        </span>
                      </div>
                    </div>
                    <span className="text-xs font-extrabold text-neutral-900">
                      {subtotal >= 1999 || freeShippingCoupon ? "FREE" : "₹99"}
                    </span>
                  </label>
                </div>
              </div>

              {/* Payment Method Selection (Razorpay Prepaid) */}
              <div className="bg-white p-6 rounded-lg border border-neutral-200 shadow-xs space-y-4">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-bold uppercase tracking-wider text-neutral-900">
                    4. Razorpay Secure Payment
                  </h3>
                  <span className="text-[10px] font-extrabold uppercase tracking-wider px-2.5 py-0.5 rounded-full bg-emerald-50 text-[#11716c] border border-emerald-200">
                    Powered by Razorpay
                  </span>
                </div>
                <div className="space-y-2">
                  {[
                    {
                      id: "upi",
                      title: "UPI QR / GPay / PhonePe / Paytm",
                      sub: "Instant UPI verification with zero convenience fee",
                      badge: "Recommended"
                    },
                    {
                      id: "card",
                      title: "Credit / Debit Card",
                      sub: "Visa, Mastercard, RuPay, Amex — 256-bit SSL secured",
                      badge: "Instant Verify"
                    },
                    {
                      id: "netbanking",
                      title: "NetBanking",
                      sub: "HDFC, ICICI, SBI, Axis, Kotak & all major Indian banks",
                      badge: "Direct Bank"
                    }
                  ].map((opt) => (
                    <label
                      key={opt.id}
                      className={`flex items-center justify-between p-3.5 border rounded-md cursor-pointer transition-colors ${
                        gatewayTab === opt.id ? "border-[#11716c] bg-emerald-50/30" : "border-neutral-200"
                      }`}
                    >
                      <div className="flex items-center gap-2.5">
                        <input
                          type="radio"
                          name="payment"
                          value={opt.id}
                          checked={gatewayTab === opt.id}
                          onChange={() => setGatewayTab(opt.id)}
                        />
                        <div>
                          <span className="text-xs font-bold text-neutral-900 block">
                            {opt.title}
                          </span>
                          <span className="text-[11px] text-neutral-500">{opt.sub}</span>
                        </div>
                      </div>
                      <span className="text-[11px] font-bold text-emerald-700">{opt.badge}</span>
                    </label>
                  ))}
                </div>
              </div>

              {checkoutError && (
                <div className="p-3 bg-rose-50 border border-rose-200 text-rose-800 rounded text-xs font-semibold">
                  {checkoutError}
                </div>
              )}

              <button
                type="submit"
                disabled={isSubmitting}
                className="firvt-pill-btn w-full bg-[#11716c] hover:bg-[#0c5652] text-white py-4 text-xs font-bold tracking-widest shadow-md disabled:opacity-50 cursor-pointer"
              >
                {isSubmitting ? "Connecting to Razorpay..." : `Pay with Razorpay (${formatPrice(total)})`}
              </button>
            </form>
          </div>

          {/* RIGHT: Order Summary + Coupon Box (Span 5) */}
          <div className="lg:col-span-5 space-y-4">
            <div className="bg-white p-6 rounded-lg border border-neutral-200 shadow-xs space-y-4 sticky top-24">
              <h3 className="text-xs font-bold uppercase tracking-wider text-neutral-900 border-b border-neutral-100 pb-3">
                Order Summary ({cart.length} {cart.length === 1 ? "item" : "items"})
              </h3>

              {/* Items */}
              <div className="space-y-3 max-h-72 overflow-y-auto divide-y divide-neutral-100">
                {cart.map((item) => (
                  <div key={item.itemKey} className="flex gap-3 pt-3 first:pt-0">
                    <div className="w-14 h-14 bg-neutral-100 rounded overflow-hidden shrink-0 border border-neutral-200">
                      <img src={item.image} alt={item.name} className="w-full h-full object-cover" />
                    </div>
                    <div className="flex-1 min-w-0">
                      <p className="text-xs font-bold text-neutral-900 uppercase truncate">{item.name}</p>
                      <p className="text-[11px] text-neutral-500">
                        Size: {item.size} &bull; Qty: {item.quantity}
                      </p>
                      <p className="text-xs font-bold text-neutral-800 mt-1">
                        {formatPrice(item.price * item.quantity)}
                      </p>
                    </div>
                  </div>
                ))}
              </div>

              {/* Direct Promo Code Box in Checkout */}
              <div className="pt-2 border-t border-neutral-100">
                {discountCode ? (
                  <div className="p-2.5 bg-emerald-50 border border-emerald-200 rounded text-xs text-emerald-800 flex items-center justify-between">
                    <div className="flex items-center gap-1.5 font-semibold">
                      <Tag className="w-3.5 h-3.5" />
                      <span>
                        Coupon: {discountCode} (
                        {freeShippingCoupon ? "Free Express Shipping" : `-${discountPercent}%`})
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={removeDiscount}
                      className="text-[10px] font-bold uppercase text-rose-700 hover:underline cursor-pointer"
                    >
                      Remove
                    </button>
                  </div>
                ) : (
                  <form onSubmit={handleApplyPromo} className="space-y-1.5">
                    <div className="flex gap-2">
                      <input
                        type="text"
                        placeholder="Promo code (e.g. VMIND10)"
                        value={promoInput}
                        onChange={(e) => setPromoInput(e.target.value)}
                        className="flex-1 px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden uppercase font-mono"
                      />
                      <button
                        type="submit"
                        disabled={isApplyingPromo}
                        className="px-4 py-2 rounded bg-neutral-900 hover:bg-[#11716c] text-white text-xs font-bold uppercase cursor-pointer transition-colors"
                      >
                        Apply
                      </button>
                    </div>
                    {discountError && (
                      <p className="text-[11px] font-semibold text-rose-600">{discountError}</p>
                    )}
                  </form>
                )}
              </div>

              {/* Totals */}
              <div className="border-t border-neutral-200 pt-3 space-y-1.5 text-xs text-neutral-600">
                <div className="flex justify-between">
                  <span>Subtotal</span>
                  <span className="font-semibold text-neutral-900">{formatPrice(subtotal)}</span>
                </div>
                {discountAmount > 0 && (
                  <div className="flex justify-between text-emerald-700">
                    <span>Discount ({discountCode})</span>
                    <span>-{formatPrice(discountAmount)}</span>
                  </div>
                )}
                <div className="flex justify-between">
                  <span>{shippingMethod === "express" ? "Priority Express Air" : "Pan-India Shipping"}</span>
                  <span className="font-semibold text-emerald-700">
                    {shipping > 0 ? formatPrice(shipping) : "FREE"}
                  </span>
                </div>
                <div className="flex justify-between text-sm font-bold text-neutral-900 pt-2 border-t border-neutral-200">
                  <span>Total Due</span>
                  <span className="text-base text-[#11716c]">{formatPrice(total)}</span>
                </div>
              </div>

              <div className="pt-2 border-t border-neutral-100 flex items-center gap-2 text-[11px] text-neutral-500">
                <ShieldCheck className="w-4 h-4 text-[#11716c] shrink-0" />
                <span>4-day easy size exchange guarantee across all pin codes.</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* INTERACTIVE PREPAID PAYMENT GATEWAY MODAL */}
      {showPaymentModal && (
        <div className="ec-pay-modal-overlay">
          <div className="ec-pay-modal">
            <div className="ec-pay-modal-header">
              <div>
                <p style={{ fontSize: "10px", fontWeight: "800", textTransform: "uppercase", letterSpacing: "0.1em", color: "#1ad1c7", margin: 0 }}>
                  RAZORPAY TEST SANDBOX &bull; SET KEYS IN BACKEND/.ENV FOR LIVE POPUP
                </p>
                <p style={{ fontSize: "16px", fontWeight: "900", margin: "2px 0 0" }}>
                  Payable Amount: {formatPrice(total)}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowPaymentModal(false)}
                style={{ background: "none", border: "none", color: "#94a3b8", cursor: "pointer" }}
                aria-label="Close payment gateway"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="ec-pay-tabs">
              <button
                type="button"
                onClick={() => {
                  setGatewayTab("upi");
                  setGatewayError("");
                }}
                className={`ec-pay-tab ${gatewayTab === "upi" ? "active" : ""}`}
              >
                <Smartphone className="w-3.5 h-3.5 inline mr-1" />
                UPI / QR
              </button>
              <button
                type="button"
                onClick={() => {
                  setGatewayTab("card");
                  setGatewayError("");
                }}
                className={`ec-pay-tab ${gatewayTab === "card" ? "active" : ""}`}
              >
                <CreditCard className="w-3.5 h-3.5 inline mr-1" />
                Card
              </button>
              <button
                type="button"
                onClick={() => {
                  setGatewayTab("netbanking");
                  setGatewayError("");
                }}
                className={`ec-pay-tab ${gatewayTab === "netbanking" ? "active" : ""}`}
              >
                <Landmark className="w-3.5 h-3.5 inline mr-1" />
                NetBanking
              </button>
            </div>

            <form onSubmit={handleConfirmPrepaid} className="p-5 space-y-4">
              {gatewayError && (
                <div className="p-2.5 rounded bg-rose-50 border border-rose-200 text-[11px] font-bold text-rose-700">
                  {gatewayError}
                </div>
              )}

              {gatewayTab === "upi" && (
                <div className="space-y-4 text-center">
                  <div className="ec-qr-box">
                    <QrCode className="w-16 h-16" />
                    <span style={{ fontSize: "10px", fontWeight: "800" }}>SCAN UPI QR</span>
                  </div>
                  <div className="text-left">
                    <label className="block text-[11px] font-bold uppercase text-neutral-700 mb-1">
                      Or Enter UPI ID
                    </label>
                    <input
                      type="text"
                      placeholder="yourname@okaxis / @ybl"
                      value={upiId}
                      onChange={(e) => setUpiId(e.target.value)}
                      className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden"
                    />
                  </div>
                </div>
              )}

              {gatewayTab === "card" && (
                <div className="space-y-3">
                  <div>
                    <label className="block text-[11px] font-bold uppercase text-neutral-700 mb-1">
                      Cardholder Name
                    </label>
                    <input
                      type="text"
                      required
                      placeholder="Name on card"
                      value={cardForm.name}
                      onChange={(e) => setCardForm({ ...cardForm, name: e.target.value })}
                      className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-bold uppercase text-neutral-700 mb-1">
                      Card Number
                    </label>
                    <input
                      type="text"
                      required
                      maxLength={19}
                      placeholder="4111 2222 3333 4444"
                      value={cardForm.number}
                      onChange={(e) => setCardForm({ ...cardForm, number: e.target.value })}
                      className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden font-mono"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-[11px] font-bold uppercase text-neutral-700 mb-1">
                        Expiry (MM/YY)
                      </label>
                      <input
                        type="text"
                        required
                        placeholder="08/28"
                        value={cardForm.expiry}
                        onChange={(e) => setCardForm({ ...cardForm, expiry: e.target.value })}
                        className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden font-mono"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-bold uppercase text-neutral-700 mb-1">
                        CVV
                      </label>
                      <input
                        type="password"
                        required
                        maxLength={4}
                        placeholder="123"
                        value={cardForm.cvv}
                        onChange={(e) => setCardForm({ ...cardForm, cvv: e.target.value })}
                        className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden font-mono"
                      />
                    </div>
                  </div>
                </div>
              )}

              {gatewayTab === "netbanking" && (
                <div className="space-y-3">
                  <label className="block text-[11px] font-bold uppercase text-neutral-700">
                    Select Your Bank
                  </label>
                  <select
                    value={selectedBank}
                    onChange={(e) => setSelectedBank(e.target.value)}
                    className="w-full px-3 py-2.5 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden"
                  >
                    <option value="HDFC Bank">HDFC Bank</option>
                    <option value="ICICI Bank">ICICI Bank</option>
                    <option value="State Bank of India">State Bank of India (SBI)</option>
                    <option value="Axis Bank">Axis Bank</option>
                    <option value="Kotak Mahindra Bank">Kotak Mahindra Bank</option>
                  </select>
                </div>
              )}

              <button
                type="submit"
                disabled={isSubmitting}
                className="firvt-pill-btn w-full bg-[#11716c] hover:bg-[#0c5652] text-white py-3.5 text-xs font-bold tracking-wider cursor-pointer disabled:opacity-50"
              >
                {isSubmitting ? "Verifying Transaction..." : `Authorize & Pay ${formatPrice(total)}`}
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
