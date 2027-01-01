"use client";

import React, { useState, useEffect, useCallback, Suspense } from "react";
import { useSearchParams } from "next/navigation";
import { apiRequest, readGuestTrackingToken, storeGuestTrackingToken } from "@/utils/api";
import { useLoading } from "@/hooks/useAsyncAction";
import { LoadingButton, SectionLoader } from "@/components/LoadingUI";
import { Truck, RotateCcw, Check } from "lucide-react";

function ContactContent() {
  const searchParams = useSearchParams();
  const initialOrderParam = searchParams.get("order") || "";
  const initialTrackingTokenParam = searchParams.get("token") || "";

  const [trackingNumber, setTrackingNumber] = useState(initialOrderParam);
  const [trackingToken, setTrackingToken] = useState(initialTrackingTokenParam);
  const [trackingStatus, setTrackingStatus] = useState(null);
  const [trackingError, setTrackingError] = useState("");

  const [formData, setFormData] = useState({ name: "", email: "", phone: "", message: "" });
  const [submitted, setSubmitted] = useState(false);
  const [contactError, setContactError] = useState("");
  const { isLoading, runWithLock } = useLoading();

  const performTrack = useCallback(async (idToLookup, tokenOverride = "") => {
    const clean = (idToLookup || "").trim();
    if (!clean) return;

    await runWithLock("track", async () => {
      setTrackingError("");
      setTrackingStatus(null);
      try {
        const activeToken = (tokenOverride || readGuestTrackingToken(clean) || "").trim();
        const res = await apiRequest(`/orders/track/${encodeURIComponent(clean)}`, {
          headers: activeToken ? { "X-Tracking-Token": activeToken } : {}
        });
        if (res?.success && res.tracking) {
          setTrackingStatus(res.tracking);
          return;
        }
      } catch (err) {
        if (err.status === 404) {
          setTrackingError("Order ID or AWB number not found. Try e.g. VM-90412.");
          return;
        }
        setTrackingError(err.message || "Unable to fetch live shipment tracking right now.");
      }
    });
  }, [runWithLock]);

  useEffect(() => {
    if (initialOrderParam) {
      let resolvedToken = initialTrackingTokenParam;
      if (initialTrackingTokenParam && typeof window !== "undefined") {
        storeGuestTrackingToken(initialOrderParam, initialTrackingTokenParam);
        try {
          window.history.replaceState(null, "", `/contact?order=${encodeURIComponent(initialOrderParam)}`);
        } catch {
          // ignore history errors
        }
      } else if (!resolvedToken) {
        resolvedToken = readGuestTrackingToken(initialOrderParam);
      }
      setTrackingNumber(initialOrderParam);
      setTrackingToken(resolvedToken);
      performTrack(initialOrderParam, resolvedToken);
    }
  }, [initialOrderParam, initialTrackingTokenParam, performTrack]);

  const handleTrack = async (e) => {
    e.preventDefault();
    performTrack(trackingNumber, trackingToken);
  };

  const handleContactSubmit = async (e) => {
    e.preventDefault();
    setContactError("");
    await runWithLock("contact_submit", async () => {
      try {
        await apiRequest("/contact", {
          method: "POST",
          body: JSON.stringify(formData)
        });
        setSubmitted(true);
        setFormData({ name: "", email: "", phone: "", message: "" });
        setTimeout(() => {
          setSubmitted(false);
        }, 4500);
      } catch (err) {
        setContactError(err.message || "Failed to send inquiry. Please verify your connection and retry.");
      }
    });
  };

  return (
    <div className="min-h-screen bg-white">
      {/* Header */}
      <div className="bg-[#111111] text-white py-12 sm:py-16 text-center space-y-2 border-b border-neutral-800">
        <p className="text-[11px] font-bold tracking-widest uppercase text-[#11716c]">
          HELP &amp; CUSTOMER CARE
        </p>
        <h1 className="text-3xl sm:text-4xl font-extrabold uppercase tracking-tight">
          Contact &bull; Track Your Order
        </h1>
        <p className="text-xs sm:text-sm text-neutral-400 max-w-lg mx-auto">
          Need size advice, order tracking, or exchange assistance? Our support team is here to assist.
        </p>
      </div>

      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-12 sm:py-16">
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-12">

          {/* Order Tracking & Policies */}
          <div className="space-y-8">
            {/* Order Tracker Box */}
            <div className="p-6 bg-neutral-50 rounded-lg border border-neutral-200 space-y-4 shadow-xs">
              <div className="flex items-center gap-2">
                <Truck className="w-5 h-5 text-[#11716c]" />
                <h2 className="text-sm font-bold uppercase tracking-wider text-neutral-900">
                  Track Your Shipment
                </h2>
              </div>
              <p className="text-xs text-neutral-600 leading-relaxed">
                Enter your order number or AWB tracking ID received via SMS or email.
              </p>
              <form onSubmit={handleTrack} className="flex gap-2">
                <input
                  type="text"
                  required
                  placeholder="e.g. VM-84920 or AWB"
                  value={trackingNumber}
                  onChange={(e) => {
                    setTrackingNumber(e.target.value);
                    setTrackingToken("");
                  }}
                  className="flex-1 px-3 py-2 text-xs border border-neutral-300 rounded focus:outline-hidden focus:border-[#11716c] uppercase"
                />
                <LoadingButton
                  type="submit"
                  loading={isLoading("track")}
                  loadingText="Tracking..."
                  className="firvt-pill-btn bg-[#11716c] hover:bg-[#0c5652] text-white px-5 py-2 text-xs font-bold"
                >
                  Track
                </LoadingButton>
              </form>

              {isLoading("track") && (
                <SectionLoader label="Checking live courier status..." minHeight="90px" />
              )}

              {trackingError && (
                <div className="p-3 bg-rose-50 border border-rose-200 rounded text-xs text-rose-700 font-semibold">
                  {trackingError}
                </div>
              )}

              {trackingStatus && (
                <div className="p-4 bg-white border border-[#11716c]/30 rounded-md space-y-2 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="font-bold text-[#11716c]">Order #{trackingStatus.id}</p>
                    {trackingStatus.paymentStatus && (
                      <span className="text-[10px] font-bold uppercase px-2 py-0.5 rounded-full bg-neutral-100 text-neutral-700">
                        Payment: {trackingStatus.paymentStatus}
                      </span>
                    )}
                  </div>

                  <p className="text-neutral-800">
                    Shipment Status:{" "}
                    <span className="font-semibold">
                      {trackingStatus.shipmentStatus || trackingStatus.status}
                    </span>
                    {trackingStatus.courierName ? ` (${trackingStatus.courierName})` : ""}
                  </p>

                  {trackingStatus.awb ? (
                    <p className="text-neutral-500">
                      AWB: <span className="font-mono font-semibold text-neutral-800">{trackingStatus.awb}</span>
                    </p>
                  ) : (
                    <p className="text-neutral-500">
                      AWB: <span className="italic">Not assigned yet (awaiting courier dispatch)</span>
                    </p>
                  )}

                  {trackingStatus.origin && (
                    <p className="text-neutral-500">Origin: {trackingStatus.origin}</p>
                  )}
                  {trackingStatus.destination && (
                    <p className="text-neutral-500">Destination: {trackingStatus.destination}</p>
                  )}
                  {trackingStatus.estimatedDelivery && (
                    <p className="text-neutral-500">
                      Estimated Delivery: <span className="font-semibold text-neutral-800">{trackingStatus.estimatedDelivery}</span>
                    </p>
                  )}

                  {trackingStatus.rawStatus === "Cancelled" || trackingStatus.shipmentStatus === "Cancelled" ? (
                    <div className="ec-timeline">
                      <div className="ec-step cancelled" style={{ gridColumn: "1 / -1" }}>
                        <div className="ec-step-bar" />
                        <span>Shipment Cancelled</span>
                      </div>
                    </div>
                  ) : trackingStatus.shipmentStatus === "Delivery Exception" ? (
                    <div className="p-2.5 bg-amber-50 border border-amber-200 rounded text-[11px] font-semibold text-amber-800">
                      Courier reported a delivery exception / delay. Our support team will coordinate re-attempt.
                    </div>
                  ) : (
                    <div className="ec-timeline">
                      {[
                        { label: "Confirmed", active: true },
                        {
                          label: "AWB Assigned",
                          active: Boolean(trackingStatus.awb) ||
                            ["AWB Assigned", "Pickup Scheduled", "In Transit", "Out for Delivery", "Delivered"].includes(
                              trackingStatus.shipmentStatus
                            )
                        },
                        {
                          label: "In Transit",
                          active:
                            trackingStatus.rawStatus === "Shipped" ||
                            trackingStatus.rawStatus === "Delivered" ||
                            ["In Transit", "Out for Delivery", "Delivered"].includes(trackingStatus.shipmentStatus)
                        },
                        {
                          label: "Delivered",
                          active:
                            trackingStatus.rawStatus === "Delivered" ||
                            trackingStatus.shipmentStatus === "Delivered"
                        }
                      ].map((stage) => (
                        <div key={stage.label} className={`ec-step ${stage.active ? "done" : ""}`}>
                          <div className="ec-step-bar" />
                          <span>{stage.label}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  {Array.isArray(trackingStatus.trackingEvents) && trackingStatus.trackingEvents.length > 0 && (
                    <div className="pt-2 border-t border-neutral-100 space-y-1.5">
                      <p className="text-[10px] font-bold uppercase tracking-wider text-neutral-500">
                        Courier Scan History
                      </p>
                      <div className="space-y-1.5 max-h-48 overflow-y-auto">
                        {trackingStatus.trackingEvents.map((ev, idx) => (
                          <div key={idx} className="p-2 bg-neutral-50 rounded border border-neutral-100 text-[11px]">
                            <div className="flex justify-between gap-2 font-semibold text-neutral-800">
                              <span>{ev.activity || ev.status}</span>
                              {ev.date && <span className="text-[10px] text-neutral-500">{ev.date}</span>}
                            </div>
                            {ev.location && <div className="text-[10px] text-neutral-500">{ev.location}</div>}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Core Policies */}
            <div className="space-y-4">
              <h3 className="text-sm font-bold uppercase tracking-wider text-neutral-900">
                Customer Policies
              </h3>

              <div className="p-4 border border-neutral-200 rounded-lg space-y-2 text-xs text-neutral-600">
                <div className="flex items-center gap-2 font-bold text-neutral-900 uppercase">
                  <RotateCcw className="w-4 h-4 text-[#11716c]" />
                  <span>4-Day Hassle-Free Exchange</span>
                </div>
                <p>
                  If you need a different size or fit, we happily exchange any unworn, unwashed item with tags attached within 4 days of delivery.
                </p>
              </div>

              <div className="p-4 border border-neutral-200 rounded-lg space-y-2 text-xs text-neutral-600">
                <div className="flex items-center gap-2 font-bold text-neutral-900 uppercase">
                  <Truck className="w-4 h-4 text-[#11716c]" />
                  <span>Free Pan-India Delivery</span>
                </div>
                <p>
                  Prepaid orders enjoy free express shipping across all pin codes in India. Dispatches within 24-48 business hours from our Jaipur studio.
                </p>
              </div>
            </div>
          </div>

          {/* Contact Message Form */}
          <div className="p-6 sm:p-8 bg-white border border-neutral-200 rounded-lg shadow-sm space-y-6">
            <div>
              <h2 className="text-xl font-bold uppercase tracking-tight text-neutral-900">
                Send Us A Message
              </h2>
              <p className="text-xs text-neutral-500 mt-1">
                Fill in the form below and we will get back to you within 24 hours.
              </p>
            </div>

            {submitted ? (
              <div className="p-6 bg-emerald-50 border border-emerald-200 rounded text-center space-y-2">
                <Check className="w-8 h-8 text-emerald-600 mx-auto" />
                <h4 className="text-sm font-bold uppercase text-emerald-900">
                  Message Sent Successfully!
                </h4>
                <p className="text-xs text-emerald-700">
                  Thank you for reaching out. Our support representative will respond via email shortly.
                </p>
              </div>
            ) : (
              <form onSubmit={handleContactSubmit} className="space-y-4 text-xs">
                <div>
                  <label className="block font-bold uppercase text-neutral-700 mb-1">
                    Your Full Name
                  </label>
                  <input
                    type="text"
                    required
                    placeholder="e.g. Aryan Sharma"
                    value={formData.name}
                    onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                    className="w-full px-3 py-2.5 border border-neutral-300 rounded focus:outline-hidden focus:border-[#11716c]"
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div>
                    <label className="block font-bold uppercase text-neutral-700 mb-1">
                      Email Address
                    </label>
                    <input
                      type="email"
                      required
                      placeholder="e.g. aryan@example.com"
                      value={formData.email}
                      onChange={(e) => setFormData({ ...formData, email: e.target.value })}
                      className="w-full px-3 py-2.5 border border-neutral-300 rounded focus:outline-hidden focus:border-[#11716c]"
                    />
                  </div>
                  <div>
                    <label className="block font-bold uppercase text-neutral-700 mb-1">
                      Phone Number (Optional)
                    </label>
                    <input
                      type="tel"
                      placeholder="e.g. +91 98765 43210"
                      value={formData.phone}
                      onChange={(e) => setFormData({ ...formData, phone: e.target.value })}
                      className="w-full px-3 py-2.5 border border-neutral-300 rounded focus:outline-hidden focus:border-[#11716c]"
                    />
                  </div>
                </div>

                <div>
                  <label className="block font-bold uppercase text-neutral-700 mb-1">
                    Message / Inquiry
                  </label>
                  <textarea
                    rows={4}
                    required
                    placeholder="How can we assist you with your order, sizing, or styling?"
                    value={formData.message}
                    onChange={(e) => setFormData({ ...formData, message: e.target.value })}
                    className="w-full px-3 py-2.5 border border-neutral-300 rounded focus:outline-hidden focus:border-[#11716c]"
                  />
                </div>

                {contactError && (
                  <div className="p-3 bg-rose-50 border border-rose-200 rounded text-xs font-semibold text-rose-700">
                    {contactError}
                  </div>
                )}

                <LoadingButton
                  type="submit"
                  loading={isLoading("contact_submit")}
                  loadingText="Sending Inquiry..."
                  className="firvt-pill-btn w-full bg-[#11716c] hover:bg-[#0c5652] text-white py-3.5 text-xs font-bold tracking-widest shadow-md transition-all"
                >
                  Submit Inquiry
                </LoadingButton>
              </form>
            )}
          </div>

        </div>
      </div>
    </div>
  );
}

export default function ContactPage() {
  return (
    <Suspense fallback={<div className="min-h-screen p-12 text-center text-xs uppercase font-bold text-neutral-500">Loading support &amp; tracking...</div>}>
      <ContactContent />
    </Suspense>
  );
}
