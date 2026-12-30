"use client";

import React, { useState, useEffect, useRef } from "react";
import Link from "next/link";
import { useCart } from "@/context/CartContext";
import { formatPrice } from "@/utils/currency";
import {
  apiRequest,
  getAuthToken,
  getUserSession,
  buildCheckoutFingerprint,
  persistCheckoutRecoverySession,
  clearCheckoutRecoverySession,
  reconcileHydratedCheckoutSession,
  resolveReconcileTokenForOrder,
  storeGuestTrackingToken
} from "@/utils/api";
import Logo from "@/components/Logo";
import { useLoading, createIdempotencyKey } from "@/hooks/useAsyncAction";
import { LoadingButton, InlineLoader } from "@/components/LoadingUI";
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
    isLoaded: isCartLoaded,
    clearCart,
    refreshProducts
  } = useCart();

  const [step, setStep] = useState("form"); // 'form' | 'confirmed'
  const [checkoutStage, setCheckoutStage] = useState("shipping"); // 'shipping' | 'payment'
  const [placedOrder, setPlacedOrder] = useState(null);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [checkoutError, setCheckoutError] = useState("");
  const [pendingVerification, setPendingVerification] = useState(null);
  const [razorpayOrderRef, setRazorpayOrderRef] = useState(null);
  const [razorpayConfig, setRazorpayConfig] = useState({ checked: false, configured: false });
  const [isAccountHydrated, setIsAccountHydrated] = useState(false);
  const orderIdemKeyRef = useRef("");
  const verifyIdemKeyRef = useRef("");
  const demoPaymentIdRef = useRef("");
  const reconcileTokenRef = useRef("");
  const hydratedFingerprintRef = useRef(null);
  const { isLoading: isActionLoading, runWithLock } = useLoading();

  // Promo input inside Checkout Summary
  const [promoInput, setPromoInput] = useState("");
  const [isApplyingPromo, setIsApplyingPromo] = useState(false);

  // Saved addresses for authenticated customers
  const [savedAddresses, setSavedAddresses] = useState([]);
  const [selectedAddressId, setSelectedAddressId] = useState("");
  const [saveAddressToAccount, setSaveAddressToAccount] = useState(true);
  const [isLoggedIn, setIsLoggedIn] = useState(false);

  // Live Shiprocket delivery serviceability check state
  const [serviceability, setServiceability] = useState({
    loading: false,
    checkedPin: "",
    active: false,
    serviceable: null,
    estimatedDelivery: "",
    courierName: "",
    actualBestCourierCharge: null,
    couriers: [],
    error: "",
    message: ""
  });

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

  // Reconcile or reset tab-scoped checkout session ONLY after CartContext & saved address hydration finishes
  useEffect(() => {
    if (!isCartLoaded || !isAccountHydrated) return;

    const currentFingerprint = buildCheckoutFingerprint({
      items: cart,
      total,
      subtotal,
      shippingMethod,
      discountCode,
      pincode: form.pincode,
      cartLength: cart.length
    });

    if (hydratedFingerprintRef.current === null) {
      hydratedFingerprintRef.current = currentFingerprint;
      const result = reconcileHydratedCheckoutSession({
        hydratedFingerprint: currentFingerprint
      });
      if (result.restored && result.session) {
        reconcileTokenRef.current = result.session.reconcileToken;
        if (result.session.razorpayOrderId) {
          setRazorpayOrderRef((prev) => prev || { id: result.session.razorpayOrderId });
        }
        if (result.session.pendingVerification) {
          setPendingVerification(result.session.pendingVerification);
        }
      }
      return;
    }

    if (hydratedFingerprintRef.current !== currentFingerprint) {
      hydratedFingerprintRef.current = currentFingerprint;
      orderIdemKeyRef.current = "";
      verifyIdemKeyRef.current = "";
      demoPaymentIdRef.current = "";
      reconcileTokenRef.current = "";
      setRazorpayOrderRef(null);
      setPendingVerification(null);
      clearCheckoutRecoverySession();
    }
  }, [isCartLoaded, isAccountHydrated, cart, total, subtotal, shippingMethod, discountCode, form.pincode]);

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
      } finally {
        setIsAccountHydrated(true);
      }
    };
    const fetchPayConfig = async () => {
      try {
        const payRes = await apiRequest("/payments/config");
        if (payRes?.success) {
          setRazorpayConfig({ checked: true, configured: Boolean(payRes.configured) });
        }
      } catch {
        // Ignore offline fallback
      }
    };
    loadAccountData();
    fetchPayConfig();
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
    await runWithLock("apply_promo", async () => {
      setIsApplyingPromo(true);
      try {
        const ok = await applyDiscount(promoInput);
        if (ok) setPromoInput("");
      } finally {
        setIsApplyingPromo(false);
      }
    });
  };

  const checkDeliveryServiceability = React.useCallback(
    async (pinValue) => {
      const cleanPin = String(pinValue || "").trim();
      if (!/^[1-9][0-9]{5}$/.test(cleanPin)) {
        setServiceability({
          loading: false,
          checkedPin: cleanPin,
          active: false,
          serviceable: null,
          estimatedDelivery: "",
          courierName: "",
          actualBestCourierCharge: null,
          couriers: [],
          error: cleanPin.length >= 6 ? "Please enter a valid 6-digit Indian PIN code." : "",
          message: ""
        });
        return;
      }

      await runWithLock("serviceability", async () => {
        setServiceability((prev) => ({
          ...prev,
          loading: true,
          error: "",
          message: ""
        }));

        try {
          const res = await apiRequest("/shipping/serviceability", {
            method: "POST",
            body: JSON.stringify({
              deliveryPincode: cleanPin,
              cod: 0,
              items: cart.map((it) => ({
                productId: it.productId,
                qty: it.quantity
              }))
            })
          });

          setServiceability({
            loading: false,
            checkedPin: cleanPin,
            active: Boolean(res?.active),
            serviceable: res?.serviceable ?? null,
            estimatedDelivery: res?.estimatedDelivery || "",
            courierName: res?.recommendedCourier?.courierName || "",
            actualBestCourierCharge:
              res?.actualBestCourierCharge !== undefined ? res.actualBestCourierCharge : null,
            couriers: Array.isArray(res?.couriers) ? res.couriers : [],
            error:
              res?.active && res?.serviceable === false
                ? `Delivery is currently unavailable for PIN code ${cleanPin}.`
                : "",
            message: res?.message || ""
          });
        } catch (err) {
          setServiceability({
            loading: false,
            checkedPin: cleanPin,
            active: true,
            serviceable: false,
            estimatedDelivery: "",
            courierName: "",
            actualBestCourierCharge: null,
            couriers: [],
            error: err.message || "Unable to verify PIN code delivery serviceability.",
            message: ""
          });
        }
      });
    },
    [cart, runWithLock]
  );

  useEffect(() => {
    const cleanPin = String(form.pincode || "").trim();
    if (!/^[1-9][0-9]{5}$/.test(cleanPin)) return;
    const timer = setTimeout(() => {
      checkDeliveryServiceability(cleanPin);
    }, 350);
    return () => clearTimeout(timer);
  }, [form.pincode, checkDeliveryServiceability]);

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
    if (!verifyIdemKeyRef.current) {
      verifyIdemKeyRef.current = createIdempotencyKey("rzp_verify");
    }

    await runWithLock("razorpay_verify", async () => {
      setCheckoutError("");
      setIsSubmitting(true);

      try {
        await saveAccountAddressIfNeeded();

        const activeVerifyReconcileToken = resolveReconcileTokenForOrder(
          razorpay_order_id,
          reconcileTokenRef.current
        );
        const res = await apiRequest("/payments/razorpay/verify", {
          method: "POST",
          headers: {
            "X-Idempotency-Key": verifyIdemKeyRef.current,
            ...(activeVerifyReconcileToken ? { "X-Reconcile-Token": activeVerifyReconcileToken } : {})
          },
          body: JSON.stringify({
            razorpay_order_id,
            razorpay_payment_id,
            razorpay_signature,
            reconcileToken: activeVerifyReconcileToken,
            orderData: {
              ...buildOrderPayload(),
              paymentLabel: paymentLabel || "Razorpay Online"
            }
          })
        });

        if (res?.success && res.order) {
          verifyIdemKeyRef.current = "";
          orderIdemKeyRef.current = "";
          demoPaymentIdRef.current = "";
          reconcileTokenRef.current = "";
          clearCheckoutRecoverySession();
          if (res.order.id && res.order.trackingToken) {
            storeGuestTrackingToken(res.order.id, res.order.trackingToken);
          }
          setPendingVerification(null);
          setPlacedOrder(res.order);
          clearCart();
          removeDiscount();
          setShowPaymentModal(false);
          setStep("confirmed");
          refreshProducts();
          return;
        }

        const nextPending = {
          razorpay_order_id,
          razorpay_payment_id,
          razorpay_signature,
          paymentLabel: paymentLabel || "Razorpay Online",
          isTimeout: false,
          message:
            res?.status === "finalization_in_progress" || res?.inProgress
              ? "Your payment is confirmed and your order is currently finalizing. Click 'Check Order Status' below — do not pay again."
              : res?.message || "Payment verification did not return a confirmed order."
        };
        if (activeVerifyReconcileToken) {
          persistCheckoutRecoverySession({
            reconcileToken: activeVerifyReconcileToken,
            razorpayOrderId: razorpay_order_id,
            pricingFingerprint: hydratedFingerprintRef.current || "",
            pendingVerification: nextPending
          });
        }
        setPendingVerification(nextPending);
        setShowPaymentModal(false);
      } catch (err) {
        const isInProgressOrRecoverable =
          err.status === 409 &&
          Boolean(
            err.data?.code === "FINALIZATION_IN_PROGRESS" ||
              err.data?.status === "finalization_in_progress" ||
              err.data?.retryable ||
              err.data?.recoverable
          );
        if (err.status && err.status >= 400 && err.status < 500 && !isInProgressOrRecoverable) {
          verifyIdemKeyRef.current = "";
          orderIdemKeyRef.current = "";
          demoPaymentIdRef.current = "";
          reconcileTokenRef.current = "";
          clearCheckoutRecoverySession();
          setPendingVerification(null);
          setCheckoutError(err.message || "Razorpay payment verification failed.");
          setShowPaymentModal(false);
          return;
        }
        // Network error, timeout, 5xx, or 409 finalization_in_progress/recoverable: preserve cart & token for safe reconciliation
        const transientPending = {
          razorpay_order_id,
          razorpay_payment_id,
          razorpay_signature,
          paymentLabel: paymentLabel || "Razorpay Online",
          isTimeout: Boolean(err.isTimeout),
          message: isInProgressOrRecoverable
            ? err.data?.message ||
              "Your payment was received and order finalization is currently in progress. Click 'Check Order Status' below — do not pay again."
            : err.isTimeout
            ? "Verification request timed out. Your payment may still have succeeded — do not double-pay. Check status or retry verification below."
            : err.message ||
              "Connection interrupted while verifying payment. Your cart has been preserved so you can check order status or retry verification."
        };
        const activeTransientToken = resolveReconcileTokenForOrder(
          razorpay_order_id,
          reconcileTokenRef.current
        );
        if (activeTransientToken) {
          persistCheckoutRecoverySession({
            reconcileToken: activeTransientToken,
            razorpayOrderId: razorpay_order_id,
            pricingFingerprint: hydratedFingerprintRef.current || "",
            pendingVerification: transientPending
          });
        }
        setPendingVerification(transientPending);
        setShowPaymentModal(false);
      } finally {
        setIsSubmitting(false);
      }
    });
  };

  const handleReconcilePendingOrder = async () => {
    if (!pendingVerification) return;
    await runWithLock("razorpay_reconcile", async () => {
      setCheckoutError("");
      try {
        const params = new URLSearchParams();
        if (pendingVerification.razorpay_payment_id) {
          params.set("paymentId", pendingVerification.razorpay_payment_id);
        }
        if (pendingVerification.razorpay_order_id) {
          params.set("razorpayOrderId", pendingVerification.razorpay_order_id);
        }
        if (verifyIdemKeyRef.current) {
          params.set("idempotencyKey", verifyIdemKeyRef.current);
        }
        const activeReconcileToken = resolveReconcileTokenForOrder(
          pendingVerification.razorpay_order_id,
          reconcileTokenRef.current
        );
        const rec = await apiRequest(`/payments/razorpay/reconcile?${params.toString()}`, {
          headers: activeReconcileToken ? { "X-Reconcile-Token": activeReconcileToken } : {}
        });
        if (rec?.success && rec.found && rec.order) {
          verifyIdemKeyRef.current = "";
          orderIdemKeyRef.current = "";
          demoPaymentIdRef.current = "";
          reconcileTokenRef.current = "";
          clearCheckoutRecoverySession();
          if (rec.order.id && rec.order.trackingToken) {
            storeGuestTrackingToken(rec.order.id, rec.order.trackingToken);
          }
          setPendingVerification(null);
          setPlacedOrder(rec.order);
          clearCart();
          removeDiscount();
          setStep("confirmed");
          refreshProducts();
          return;
        }
        setPendingVerification((prev) =>
          prev
            ? {
                ...prev,
                message:
                  "No finalized order found yet for this payment reference. Click 'Retry Verification' to confirm safely."
              }
            : null
        );
      } catch (err) {
        setCheckoutError(err.message || "Unable to reach server to check payment status.");
      }
    });
  };

  const handleProceedToPayment = async (e) => {
    e.preventDefault();
    setCheckoutError("");
    setGatewayError("");

    if (!form.email.trim() || !form.firstName.trim() || !form.address.trim() || !form.city.trim() || !form.phone.trim()) {
      setCheckoutError("Please complete all required contact and shipping address fields.");
      return;
    }

    if (!/^[1-9][0-9]{5}$/.test(String(form.pincode || "").trim())) {
      setCheckoutError("Please enter a valid 6-digit Indian PIN code before proceeding.");
      return;
    }

    if (serviceability.active && serviceability.serviceable === false) {
      setCheckoutError(
        serviceability.error || "Delivery is unavailable for this PIN code. Please choose a different shipping address."
      );
      return;
    }

    setCheckoutStage("payment");
    if (typeof window !== "undefined") {
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  };

  const handleCheckoutSubmit = async (e) => {
    e.preventDefault();
    setCheckoutError("");
    setGatewayError("");

    if (!/^[1-9][0-9]{5}$/.test(String(form.pincode || "").trim())) {
      setCheckoutError("Please enter a valid 6-digit Indian PIN code before proceeding.");
      setCheckoutStage("shipping");
      return;
    }

    if (serviceability.active && serviceability.serviceable === false) {
      setCheckoutError(
        serviceability.error || "Delivery is unavailable for this PIN code. Please choose a different shipping address."
      );
      setCheckoutStage("shipping");
      return;
    }

    if (!orderIdemKeyRef.current) {
      orderIdemKeyRef.current = createIdempotencyKey("rzp_order");
    }

    await runWithLock("razorpay_order", async () => {
      setIsSubmitting(true);

      try {
        const orderInit = await apiRequest("/payments/razorpay/order", {
          method: "POST",
          headers: { "X-Idempotency-Key": orderIdemKeyRef.current },
          body: JSON.stringify({
            ...buildOrderPayload(),
            pincode: form.pincode,
            discountCode,
            shippingMethod
          })
        });

        if (orderInit?.reconcileToken) {
          const initFp = buildCheckoutFingerprint({
            items: cart,
            total,
            subtotal,
            shippingMethod,
            discountCode,
            pincode: form.pincode,
            cartLength: cart.length
          });
          hydratedFingerprintRef.current = initFp;
          reconcileTokenRef.current = orderInit.reconcileToken;
          persistCheckoutRecoverySession({
            reconcileToken: orderInit.reconcileToken,
            razorpayOrderId: orderInit.razorpayOrder?.id || "",
            pricingFingerprint: initFp,
            pendingVerification: null
          });
        }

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
        setCheckoutError(
          err.message || "Unable to reach V-MIND payment server. Please check your connection and retry."
        );
        setIsSubmitting(false);
      }
    });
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
    if (!demoPaymentIdRef.current) {
      demoPaymentIdRef.current = `pay_demo_${Date.now().toString(36)}`;
    }
    const demoPaymentId = demoPaymentIdRef.current;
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
              <span className="text-[10px] font-bold uppercase text-neutral-500 block">Courier AWB</span>
              <span className="font-mono font-bold text-neutral-800">
                {placedOrder.shiprocket?.awb || placedOrder.awb || "Pending Assignment"}
              </span>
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
        <button
          type="button"
          onClick={() => setCheckoutStage("shipping")}
          className={`ec-checkout-step active cursor-pointer bg-transparent border-0`}
        >
          1. Shiprocket Shipping
        </button>
        <span>&rarr;</span>
        <span className={`ec-checkout-step ${checkoutStage === "payment" ? "active" : ""}`}>
          2. Razorpay Payment
        </span>
        <span>&rarr;</span>
        <span className="ec-checkout-step">3. Order Confirmed</span>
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
          {/* LEFT: Two-Step Shiprocket Shipping -> Razorpay Payment (Span 7) */}
          <div className="lg:col-span-7 space-y-6">
            {checkoutStage === "shipping" ? (
              <form onSubmit={handleProceedToPayment} className="space-y-6">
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
                    <div className="flex gap-1.5">
                      <input
                        type="text"
                        required
                        maxLength={6}
                        value={form.pincode}
                        onChange={(e) => setForm({ ...form, pincode: e.target.value.replace(/\D/g, "") })}
                        className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden font-mono"
                      />
                      <LoadingButton
                        type="button"
                        onClick={() => checkDeliveryServiceability(form.pincode)}
                        loading={serviceability.loading || isActionLoading("serviceability")}
                        loadingText="Checking..."
                        spinnerSize={12}
                        className="px-2.5 py-2 text-[10px] font-bold uppercase rounded border border-neutral-300 text-neutral-700 hover:border-[#11716c] hover:text-[#11716c] shrink-0"
                      >
                        Check
                      </LoadingButton>
                    </div>
                  </div>
                </div>

                {(serviceability.loading || isActionLoading("serviceability")) && (
                  <div className="p-2.5 bg-neutral-50 border border-neutral-200 rounded text-[11px] font-semibold text-neutral-700 flex items-center gap-2">
                    <InlineLoader size={13} label="Checking Shiprocket delivery serviceability..." />
                  </div>
                )}

                {serviceability.error && (
                  <div className="p-2.5 bg-rose-50 border border-rose-200 rounded text-[11px] font-semibold text-rose-700">
                    {serviceability.error}
                  </div>
                )}

                {!serviceability.error && serviceability.active && serviceability.serviceable === true && (
                  <div className="p-3 bg-emerald-50 border border-emerald-200 rounded text-[11px] text-emerald-800 space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-bold">
                        Shiprocket Serviceable: PIN {serviceability.checkedPin}
                        {serviceability.courierName ? ` (${serviceability.courierName})` : ""}
                      </span>
                      {serviceability.estimatedDelivery && (
                        <span className="font-semibold">
                          Est. Delivery: {serviceability.estimatedDelivery}
                        </span>
                      )}
                    </div>
                    {Array.isArray(serviceability.couriers) && serviceability.couriers.length > 0 && (
                      <div className="flex flex-wrap gap-1.5 pt-1">
                        {serviceability.couriers.slice(0, 3).map((c) => (
                          <span
                            key={c.courierId || c.courierName}
                            className="px-2 py-0.5 rounded bg-white border border-emerald-200 text-[10px] font-semibold text-emerald-900"
                          >
                            {c.courierName}
                            {c.estimatedDeliveryDays ? ` (${c.estimatedDeliveryDays}d)` : ""}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {!serviceability.error && !serviceability.loading && serviceability.checkedPin && !serviceability.active && serviceability.message && (
                  <div className="p-2.5 bg-neutral-50 border border-neutral-200 rounded text-[11px] text-neutral-600">
                    {serviceability.message} Standard prepaid shipping rules apply.
                  </div>
                )}

                <div>
                  <label className="block text-xs font-semibold text-neutral-700 mb-1">
                    Mobile Phone (for Courier SMS alerts)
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
                        <span className="text-[11px] text-neutral-500">Tracked via Shiprocket Courier Partners</span>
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

              {checkoutError && (
                <div className="p-3 bg-rose-50 border border-rose-200 text-rose-800 rounded text-xs font-semibold">
                  {checkoutError}
                </div>
              )}

              <LoadingButton
                type="submit"
                loading={serviceability.loading || isActionLoading("serviceability")}
                loadingText="Checking Shiprocket Delivery..."
                disabled={serviceability.active && serviceability.serviceable === false}
                className="firvt-pill-btn w-full bg-[#11716c] hover:bg-[#0c5652] text-white py-4 text-xs font-bold tracking-widest shadow-md"
              >
                Continue to Razorpay Payment &rarr;
              </LoadingButton>
            </form>
            ) : (
            <form onSubmit={handleCheckoutSubmit} className="space-y-6">
              {/* Step 1 Summary Card */}
              <div className="bg-white p-5 rounded-lg border border-neutral-200 shadow-xs space-y-3 text-xs">
                <div className="flex items-center justify-between border-b border-neutral-100 pb-2.5">
                  <span className="font-bold uppercase tracking-wider text-neutral-900 flex items-center gap-1.5">
                    <Truck className="w-4 h-4 text-[#11716c]" />
                    <span>Shipping Confirmed (Shiprocket Check)</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => setCheckoutStage("shipping")}
                    className="text-[11px] font-bold uppercase text-[#11716c] hover:underline cursor-pointer"
                  >
                    Edit Shipping
                  </button>
                </div>
                <div className="text-neutral-700 space-y-1">
                  <p className="font-semibold text-neutral-900">
                    {form.firstName} {form.lastName} &bull; {form.phone}
                  </p>
                  <p>
                    {form.address}
                    {form.apartment ? `, ${form.apartment}` : ""}, {form.city}, {form.state} -{" "}
                    <span className="font-mono font-bold">{form.pincode}</span>
                  </p>
                  <p className="text-[11px] text-neutral-500">
                    Delivery Method:{" "}
                    <span className="font-semibold text-neutral-800">
                      {shippingMethod === "express" ? "Priority Express Air" : "Standard Pan-India Dispatch"}
                    </span>
                    {serviceability.courierName ? ` • Courier: ${serviceability.courierName}` : ""}
                    {serviceability.estimatedDelivery ? ` • ETD: ${serviceability.estimatedDelivery}` : ""}
                  </p>
                </div>
              </div>

              {/* Payment Method Selection (Razorpay Payment Step) */}
              <div className="bg-white p-6 rounded-lg border border-neutral-200 shadow-xs space-y-4">
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <h3 className="text-xs font-bold uppercase tracking-wider text-neutral-900">
                    Razorpay Secure Payment Page
                  </h3>
                  <span className="text-[10px] font-extrabold uppercase tracking-wider px-2.5 py-0.5 rounded-full bg-emerald-50 text-[#11716c] border border-emerald-200">
                    {razorpayConfig.configured ? "Live Razorpay Checkout" : "Razorpay Test Sandbox"}
                  </span>
                </div>

                {razorpayConfig.checked && !razorpayConfig.configured && (
                  <div className="p-3 bg-amber-50 border border-amber-200 rounded text-[11px] text-amber-800">
                    Live Razorpay keys (<code>RAZORPAY_KEY_ID</code> and <code>RAZORPAY_KEY_SECRET</code>) are not yet set in{" "}
                    <code>backend/.env</code>. Test Sandbox modal will open cleanly until keys are added.
                  </div>
                )}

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

              {isActionLoading("razorpay_verify") && (
                <div className="p-3 bg-emerald-50 border border-emerald-200 text-emerald-900 rounded text-xs font-semibold flex items-center gap-2">
                  <InlineLoader size={14} label="Verifying Razorpay payment signature &amp; finalizing your order..." />
                </div>
              )}

              {pendingVerification && (
                <div role="alert" className="p-4 bg-amber-50 border border-amber-300 text-amber-950 rounded-md space-y-3 text-xs">
                  <div className="font-bold uppercase tracking-wider text-amber-900">
                    Payment Verification Pending
                  </div>
                  <p className="leading-relaxed">{pendingVerification.message}</p>
                  {pendingVerification.razorpay_payment_id && (
                    <p className="font-mono text-[11px] text-amber-900">
                      Reference: {pendingVerification.razorpay_payment_id}
                    </p>
                  )}
                  <div className="flex flex-wrap gap-2">
                    <LoadingButton
                      type="button"
                      loading={isActionLoading("razorpay_verify")}
                      loadingText="Retrying Verification..."
                      disabled={isActionLoading("razorpay_reconcile")}
                      onClick={() => verifyRazorpayPaymentOnBackend(pendingVerification)}
                      className="px-4 py-2 rounded bg-[#11716c] hover:bg-[#0c5652] text-white text-[11px] font-bold uppercase"
                    >
                      Retry Verification &amp; Finalize
                    </LoadingButton>
                    <LoadingButton
                      type="button"
                      loading={isActionLoading("razorpay_reconcile")}
                      loadingText="Checking Status..."
                      disabled={isActionLoading("razorpay_verify")}
                      onClick={handleReconcilePendingOrder}
                      className="px-4 py-2 rounded border border-amber-600 text-amber-950 bg-white hover:bg-amber-100 text-[11px] font-bold uppercase"
                    >
                      Check Order Status
                    </LoadingButton>
                  </div>
                </div>
              )}

              {checkoutError && (
                <div className="p-3 bg-rose-50 border border-rose-200 text-rose-800 rounded text-xs font-semibold">
                  {checkoutError}
                </div>
              )}

              <div className="flex gap-3">
                <button
                  type="button"
                  disabled={isSubmitting || isActionLoading("razorpay_order") || isActionLoading("razorpay_verify")}
                  onClick={() => setCheckoutStage("shipping")}
                  className="firvt-pill-btn px-5 py-4 border border-neutral-300 text-neutral-800 hover:border-neutral-900 text-xs font-bold uppercase cursor-pointer disabled:opacity-50"
                >
                  &larr; Back
                </button>
                <LoadingButton
                  type="submit"
                  loading={isSubmitting || isActionLoading("razorpay_order") || isActionLoading("razorpay_verify")}
                  loadingText={
                    isActionLoading("razorpay_verify")
                      ? "Verifying & Placing Order..."
                      : "Connecting to Razorpay..."
                  }
                  disabled={serviceability.active && serviceability.serviceable === false}
                  className="firvt-pill-btn flex-1 bg-[#11716c] hover:bg-[#0c5652] text-white py-4 text-xs font-bold tracking-widest shadow-md"
                >
                  Pay {formatPrice(total)} with Razorpay
                </LoadingButton>
              </div>
            </form>
            )}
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
                      <LoadingButton
                        type="submit"
                        loading={isApplyingPromo || isActionLoading("apply_promo")}
                        loadingText="Applying..."
                        className="px-4 py-2 rounded bg-neutral-900 hover:bg-[#11716c] text-white text-xs font-bold uppercase cursor-pointer transition-colors"
                      >
                        Apply
                      </LoadingButton>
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
                disabled={isSubmitting || isActionLoading("razorpay_verify")}
                onClick={() => setShowPaymentModal(false)}
                style={{
                  background: "none",
                  border: "none",
                  color: "#94a3b8",
                  cursor: isSubmitting || isActionLoading("razorpay_verify") ? "not-allowed" : "pointer",
                  opacity: isSubmitting || isActionLoading("razorpay_verify") ? 0.4 : 1
                }}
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

              <LoadingButton
                type="submit"
                loading={isSubmitting || isActionLoading("razorpay_verify")}
                loadingText="Verifying Transaction..."
                className="firvt-pill-btn w-full bg-[#11716c] hover:bg-[#0c5652] text-white py-3.5 text-xs font-bold tracking-wider cursor-pointer"
              >
                Authorize &amp; Pay {formatPrice(total)}
              </LoadingButton>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
