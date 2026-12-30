"use client";

import React, { useState, useEffect, useMemo } from "react";
import Link from "next/link";
import {
  apiRequest,
  getAuthToken,
  setAuthToken,
  setUserSession,
  getUserSession,
  clearAuthSession
} from "@/utils/api";
import "./login.css";
import { useLoading } from "@/hooks/useAsyncAction";
import { LoadingButton, InlineLoader, PageLoader } from "@/components/LoadingUI";
import {
  User,
  Mail,
  Lock,
  Phone,
  Eye,
  EyeOff,
  ArrowRight,
  CheckCircle2,
  Package,
  ShieldCheck,
  LogOut,
  ShoppingBag,
  RotateCcw,
  Truck,
  Sparkles,
  ExternalLink,
  ChevronRight,
  KeyRound,
  X,
  Plus,
  MapPin,
  Heart,
  Trash2
} from "lucide-react";

export default function LoginPage() {
  const [mode, setMode] = useState("login"); // 'login' | 'register'
  const [memberTab, setMemberTab] = useState("orders"); // 'orders' | 'addresses' | 'security'
  const [currentUser, setCurrentUser] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  const [isHydrating, setIsHydrating] = useState(true);
  const [feedback, setFeedback] = useState(null);
  const { isLoading: isAuthActionLoading, runWithLock: runAuthLock } = useLoading();
  const [cancellingOrderId, setCancellingOrderId] = useState("");
  const [addressForm, setAddressForm] = useState({
    label: "Home",
    firstName: "",
    lastName: "",
    phone: "",
    address: "",
    apartment: "",
    city: "",
    state: "Rajasthan",
    pincode: ""
  });
  const [isSavingAddress, setIsSavingAddress] = useState(false);

  // Login form state
  const [loginEmail, setLoginEmail] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [showLoginPassword, setShowLoginPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(true);

  // Register form state
  const [regName, setRegName] = useState("");
  const [regEmail, setRegEmail] = useState("");
  const [regPhone, setRegPhone] = useState("");
  const [regPassword, setRegPassword] = useState("");
  const [regConfirmPassword, setRegConfirmPassword] = useState("");
  const [showRegPassword, setShowRegPassword] = useState(false);
  const [agreeTerms, setAgreeTerms] = useState(true);

  // Member Profile & Password change state
  const [profileForm, setProfileForm] = useState({ name: "", phone: "" });
  const [passwordForm, setPasswordForm] = useState({
    currentPassword: "",
    newPassword: "",
    confirmPassword: ""
  });
  const [isSavingSecurity, setIsSavingSecurity] = useState(false);

  // Password strength calculation for registration
  const passwordStrength = useMemo(() => {
    if (!regPassword) return { level: 0, label: "", color: "#e4e4e7" };
    let score = 0;
    if (regPassword.length >= 6) score += 1;
    if (regPassword.length >= 8 && /[A-Z]/.test(regPassword) && /[0-9]/.test(regPassword)) {
      score += 1;
    }
    if (regPassword.length >= 10 && /[^A-Za-z0-9]/.test(regPassword)) {
      score += 1;
    }
    if (score <= 1) return { level: 1, label: "Weak", color: "#ef4444" };
    if (score === 2) return { level: 2, label: "Fair", color: "#f59e0b" };
    return { level: 3, label: "Strong", color: "#11716c" };
  }, [regPassword]);

  // Verify existing JWT token with Express + MongoDB on mount
  useEffect(() => {
    const hydrateSession = async () => {
      const token = getAuthToken();
      if (token) {
        try {
          const res = await apiRequest("/auth/me");
          if (res?.success && res.user) {
            setCurrentUser(res.user);
            setProfileForm({
              name: res.user.name || "",
              phone: res.user.phone || ""
            });
            setUserSession(res.user, true);
            setIsHydrating(false);
            return;
          }
        } catch (err) {
          if (err.status === 401) {
            clearAuthSession();
          }
        }
      }

      const cached = getUserSession();
      if (cached && token) {
        setCurrentUser(cached);
        setProfileForm({
          name: cached.name || "",
          phone: cached.phone || ""
        });
      }
      setIsHydrating(false);
    };

    hydrateSession();
  }, []);

  const handleLoginSubmit = async (e) => {
    e.preventDefault();
    setFeedback(null);

    if (!loginEmail.trim() || !loginPassword) {
      setFeedback({ type: "error", text: "Please enter your email and password." });
      return;
    }
    if (loginPassword.length < 6) {
      setFeedback({ type: "error", text: "Password must be at least 6 characters long." });
      return;
    }

    await runAuthLock("auth_login", async () => {
      setIsLoading(true);
      try {
        const res = await apiRequest("/auth/login", {
          method: "POST",
          body: JSON.stringify({
            email: loginEmail.trim(),
            password: loginPassword,
            rememberMe
          })
        });

        if (res?.success && res.token && res.user) {
          setAuthToken(res.token, rememberMe);
          setUserSession(res.user, rememberMe);
          window.dispatchEvent(new Event("vmind_auth_changed"));
          setCurrentUser(res.user);
          setProfileForm({
            name: res.user.name || "",
            phone: res.user.phone || ""
          });
          setFeedback({
            type: "success",
            text: `Welcome back, ${res.user.name}! Signed in securely with JWT.`
          });
        }
      } catch (err) {
        if (err.status) {
          setFeedback({ type: "error", text: err.message || "Invalid email or password." });
        } else {
          setFeedback({
            type: "error",
            text: "Cannot connect to backend server (http://localhost:5000). Start Express + MongoDB to sign in."
          });
        }
      } finally {
        setIsLoading(false);
      }
    });
  };

  const handleRegisterSubmit = async (e) => {
    e.preventDefault();
    setFeedback(null);

    if (!regName.trim() || regName.trim().length < 2) {
      setFeedback({ type: "error", text: "Please enter your full name." });
      return;
    }
    if (!regEmail.trim() || !regEmail.includes("@")) {
      setFeedback({ type: "error", text: "Please provide a valid email address." });
      return;
    }
    if (!regPhone.trim() || regPhone.replace(/\D/g, "").length < 10) {
      setFeedback({ type: "error", text: "Please enter a valid 10-digit mobile number." });
      return;
    }
    if (regPassword.length < 6) {
      setFeedback({ type: "error", text: "Password must be at least 6 characters long." });
      return;
    }
    if (regPassword !== regConfirmPassword) {
      setFeedback({ type: "error", text: "Passwords do not match." });
      return;
    }
    if (!agreeTerms) {
      setFeedback({ type: "error", text: "Please accept the Terms & 4-Day Exchange policy." });
      return;
    }

    await runAuthLock("auth_register", async () => {
      setIsLoading(true);
      try {
        const res = await apiRequest("/auth/register", {
          method: "POST",
          body: JSON.stringify({
            name: regName.trim(),
            email: regEmail.trim(),
            phone: regPhone.trim(),
            password: regPassword
          })
        });

        if (res?.success && res.token && res.user) {
          setAuthToken(res.token, true);
          setUserSession(res.user, true);
          window.dispatchEvent(new Event("vmind_auth_changed"));
          setCurrentUser(res.user);
          setProfileForm({
            name: res.user.name || "",
            phone: res.user.phone || ""
          });
          setFeedback({
            type: "success",
            text: `Account created! Your password was hashed with bcrypt and JWT session issued.`
          });
        }
      } catch (err) {
        if (err.status) {
          setFeedback({ type: "error", text: err.message || "Failed to register account." });
        } else {
          setFeedback({
            type: "error",
            text: "Cannot connect to backend server (http://localhost:5000). Start Express + MongoDB to register."
          });
        }
      } finally {
        setIsLoading(false);
      }
    });
  };

  const handleUpdateProfile = async (e) => {
    e.preventDefault();
    setFeedback(null);
    await runAuthLock("auth_profile", async () => {
      setIsSavingSecurity(true);
      try {
        const res = await apiRequest("/auth/profile", {
          method: "PUT",
          body: JSON.stringify({
            name: profileForm.name,
            phone: profileForm.phone
          })
        });
        if (res?.success && res.user) {
          setCurrentUser(res.user);
          setUserSession(res.user, true);
          setFeedback({ type: "success", text: "Profile details updated in MongoDB." });
        }
      } catch (err) {
        setFeedback({ type: "error", text: err.message || "Failed to update profile." });
      } finally {
        setIsSavingSecurity(false);
      }
    });
  };

  const handleChangePassword = async (e) => {
    e.preventDefault();
    setFeedback(null);

    if (passwordForm.newPassword.length < 6) {
      setFeedback({ type: "error", text: "New password must be at least 6 characters." });
      return;
    }
    if (passwordForm.newPassword !== passwordForm.confirmPassword) {
      setFeedback({ type: "error", text: "New passwords do not match." });
      return;
    }

    await runAuthLock("auth_password", async () => {
      setIsSavingSecurity(true);
      try {
        const res = await apiRequest("/auth/password", {
          method: "PUT",
          body: JSON.stringify({
            currentPassword: passwordForm.currentPassword,
            newPassword: passwordForm.newPassword
          })
        });
        if (res?.success) {
          if (res.token) setAuthToken(res.token, true);
          setPasswordForm({ currentPassword: "", newPassword: "", confirmPassword: "" });
          setFeedback({ type: "success", text: "Password verified with bcrypt and updated cleanly." });
        }
      } catch (err) {
        setFeedback({ type: "error", text: err.message || "Failed to update password." });
      } finally {
        setIsSavingSecurity(false);
      }
    });
  };

  const handleSignOut = () => {
    clearAuthSession();
    window.dispatchEvent(new Event("vmind_auth_changed"));
    setCurrentUser(null);
    setFeedback({ type: "info", text: "You have signed out cleanly. JWT session cleared." });
  };

  const handleCancelOrder = async (orderId) => {
    await runAuthLock(`cancel_order:${orderId}`, async () => {
      setCancellingOrderId(orderId);
      setFeedback(null);
      try {
        const res = await apiRequest(`/orders/${encodeURIComponent(orderId)}/cancel`, {
          method: "PATCH",
          body: JSON.stringify({ reason: "Cancelled from Member Portal" })
        });
        if (res?.success) {
          const meRes = await apiRequest("/auth/me");
          if (meRes?.success && meRes.user) {
            setCurrentUser(meRes.user);
            setUserSession(meRes.user, true);
          }
          window.dispatchEvent(new Event("vmind_products_updated"));
          setFeedback({ type: "info", text: `Order ${orderId} cancelled and inventory restored.` });
        }
      } catch (err) {
        setFeedback({ type: "error", text: err.message || "Failed to cancel order." });
      } finally {
        setCancellingOrderId("");
      }
    });
  };

  const handleSaveAddress = async (e) => {
    e.preventDefault();
    await runAuthLock("addr_save", async () => {
      setIsSavingAddress(true);
      setFeedback(null);
      try {
        const res = await apiRequest("/auth/addresses", {
          method: "POST",
          body: JSON.stringify(addressForm)
        });
        if (res?.success) {
          const updatedUser = { ...currentUser, addresses: res.addresses };
          setCurrentUser(updatedUser);
          setUserSession(updatedUser, true);
          setAddressForm({
            label: "Home",
            firstName: "",
            lastName: "",
            phone: "",
            address: "",
            apartment: "",
            city: "",
            state: "Rajasthan",
            pincode: ""
          });
          setFeedback({ type: "success", text: "Shipping address saved to your account." });
        }
      } catch (err) {
        setFeedback({ type: "error", text: err.message || "Failed to save address." });
      } finally {
        setIsSavingAddress(false);
      }
    });
  };

  const handleDeleteAddress = async (addressId) => {
    await runAuthLock(`addr_del:${addressId}`, async () => {
      setFeedback(null);
      try {
        const res = await apiRequest(`/auth/addresses/${encodeURIComponent(addressId)}`, {
          method: "DELETE"
        });
        if (res?.success) {
          const updatedUser = { ...currentUser, addresses: res.addresses };
          setCurrentUser(updatedUser);
          setUserSession(updatedUser, true);
          setFeedback({ type: "info", text: "Shipping address removed." });
        }
      } catch (err) {
        setFeedback({ type: "error", text: err.message || "Failed to delete address." });
      }
    });
  };

  const handleSetDefaultAddress = async (addressId) => {
    await runAuthLock(`addr_def:${addressId}`, async () => {
      setFeedback(null);
      try {
        const res = await apiRequest(`/auth/addresses/${encodeURIComponent(addressId)}/default`, {
          method: "PATCH"
        });
        if (res?.success) {
          const updatedUser = { ...currentUser, addresses: res.addresses };
          setCurrentUser(updatedUser);
          setUserSession(updatedUser, true);
        }
      } catch (err) {
        setFeedback({ type: "error", text: err.message || "Failed to update default address." });
      }
    });
  };

  return (
    <div className="login-page-root">
      {/* Website Signature Header Banner */}
      <div className="login-hero">
        <div className="login-hero-inner">
          <p className="login-hero-eyebrow">
            {currentUser ? "MEMBER PORTAL" : "ACCOUNT & AUTHENTICATION"}
          </p>
          <h1 className="login-hero-title">
            {currentUser
              ? "My Account & Orders"
              : mode === "login"
              ? "Customer Sign In"
              : "Create V-Mind Account"}
          </h1>
          <p className="login-hero-sub">
            {currentUser
              ? "Track your heavyweight streetwear orders, manage your 4-day doorstep exchange, and update security."
              : "Sign in for instant order tracking, faster checkout, and early seasonal drop access."}
          </p>
        </div>
      </div>

      {/* Main Content Container */}
      <div className="login-main">
        {/* Global Feedback Alert */}
        {feedback && (
          <div className={`login-alert ${feedback.type}`}>
            <span>{feedback.text}</span>
            <button
              type="button"
              onClick={() => setFeedback(null)}
              className="login-alert-close"
              aria-label="Dismiss notification"
            >
              ✕
            </button>
          </div>
        )}

        {isHydrating ? (
          <PageLoader label="Verifying your V-MIND session..." />
        ) : currentUser ? (
          /* LOGGED-IN MEMBER DASHBOARD */
          <div className="member-shell">
            {/* Profile Summary Card */}
            <div className="login-card">
              <div className="member-header-row">
                <div className="member-identity">
                  <div className="member-avatar">
                    {currentUser.name ? currentUser.name.charAt(0).toUpperCase() : "V"}
                  </div>
                  <div>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                      <h2 style={{ fontSize: "18px", fontWeight: 800, color: "#171717", margin: 0 }}>
                        {currentUser.name}
                      </h2>
                      <span className="member-tier-pill">
                        {currentUser.memberTier || "ARCHIVE MEMBER"}
                      </span>
                    </div>
                    <p style={{ fontSize: "12px", color: "#737373", margin: "3px 0 0" }}>
                      {currentUser.email}
                    </p>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={handleSignOut}
                  className="member-signout-btn"
                >
                  <LogOut style={{ width: "14px", height: "14px" }} />
                  <span>Sign Out</span>
                </button>
              </div>

              <div className="member-stats-grid">
                <div className="member-stat-box">
                  <span className="member-stat-label">Registered Mobile</span>
                  <span className="member-stat-val">{currentUser.phone || "Not provided"}</span>
                </div>
                <div className="member-stat-box">
                  <span className="member-stat-label">Authentication</span>
                  <span className="member-stat-val" style={{ color: "#11716c" }}>
                    <ShieldCheck style={{ width: "14px", height: "14px" }} />
                    <span>JWT Session Active</span>
                  </span>
                </div>
                <div className="member-stat-box">
                  <span className="member-stat-label">Exchange Eligibility</span>
                  <span className="member-stat-val">4-Day Doorstep Exchange</span>
                </div>
              </div>
            </div>

            {/* Member View Tabs + Content */}
            <div className="login-card">
              <div className="login-tabs" style={{ maxWidth: "520px", gridTemplateColumns: "repeat(3, 1fr)" }}>
                <button
                  type="button"
                  onClick={() => setMemberTab("orders")}
                  className={`login-tab-btn ${memberTab === "orders" ? "active" : ""}`}
                >
                  Orders ({currentUser.recentOrders?.length || 0})
                </button>
                <button
                  type="button"
                  onClick={() => setMemberTab("addresses")}
                  className={`login-tab-btn ${memberTab === "addresses" ? "active" : ""}`}
                >
                  Addresses ({currentUser.addresses?.length || 0})
                </button>
                <button
                  type="button"
                  onClick={() => setMemberTab("security")}
                  className={`login-tab-btn ${memberTab === "security" ? "active" : ""}`}
                >
                  Profile &amp; Security
                </button>
              </div>

              {memberTab === "orders" ? (
                <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
                  {currentUser.recentOrders && currentUser.recentOrders.length > 0 ? (
                    currentUser.recentOrders.map((ord) => (
                      <div key={ord.id} className="member-order-card">
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: "12px", flexWrap: "wrap", gap: "8px" }}>
                          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                            <span style={{ fontFamily: "monospace", fontWeight: 800, color: "#171717" }}>
                              {ord.id}
                            </span>
                            {ord.paymentStatus && (
                              <span
                                style={{
                                  fontSize: "10px",
                                  fontWeight: 800,
                                  textTransform: "uppercase",
                                  padding: "2px 8px",
                                  borderRadius: "9999px",
                                  background: ord.paymentStatus === "Paid" ? "rgba(16,185,129,0.12)" : "rgba(245,158,11,0.12)",
                                  color: ord.paymentStatus === "Paid" ? "#047857" : "#b45309"
                                }}
                              >
                                {ord.payment || "Prepaid"} &bull; {ord.paymentStatus}
                              </span>
                            )}
                            {ord.shipmentStatus && ord.shipmentStatus !== "Not Created" && (
                              <span
                                style={{
                                  fontSize: "10px",
                                  fontWeight: 700,
                                  textTransform: "uppercase",
                                  padding: "2px 8px",
                                  borderRadius: "9999px",
                                  background: "rgba(59,130,246,0.12)",
                                  color: "#1d4ed8"
                                }}
                              >
                                {ord.shipmentStatus}{ord.awb ? ` (${ord.awb})` : ""}
                              </span>
                            )}
                          </div>
                          <span style={{ fontWeight: 800, color: "#11716c" }}>{ord.total}</span>
                        </div>
                        <p style={{ fontSize: "12px", color: "#404040", fontWeight: 600, margin: 0 }}>
                          {ord.items}
                        </p>
                        {ord.address && (
                          <p style={{ fontSize: "11px", color: "#737373", margin: 0 }}>
                            Ship to: {ord.address}
                          </p>
                        )}
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", paddingTop: "8px", borderTop: "1px solid #e5e5e5", fontSize: "11px", flexWrap: "wrap", gap: "8px" }}>
                          <span
                            style={{
                              color: ord.rawStatus === "Cancelled" ? "#dc2626" : "#11716c",
                              fontWeight: 700,
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "5px"
                            }}
                          >
                            <Truck style={{ width: "13px", height: "13px" }} />
                            <span>{ord.status}</span>
                          </span>
                          <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                            <span style={{ color: "#737373" }}>{ord.date}</span>
                            <Link
                              href={`/contact?order=${encodeURIComponent(ord.id)}`}
                              style={{ fontSize: "11px", fontWeight: 700, color: "#11716c", textDecoration: "none", textTransform: "uppercase" }}
                            >
                              Track &rarr;
                            </Link>
                            {ord.rawStatus === "Processing" &&
                              !["In Transit", "Out for Delivery", "Delivered"].includes(ord.shipmentStatus) && (
                              <LoadingButton
                                type="button"
                                loading={cancellingOrderId === ord.id || isAuthActionLoading(`cancel_order:${ord.id}`)}
                                loadingText="Cancelling..."
                                spinnerSize={11}
                                onClick={() => handleCancelOrder(ord.id)}
                                style={{
                                  background: "none",
                                  border: "1px solid #fecaca",
                                  borderRadius: "9999px",
                                  color: "#dc2626",
                                  padding: "2px 10px",
                                  fontSize: "10px",
                                  fontWeight: 700,
                                  textTransform: "uppercase"
                                }}
                              >
                                Cancel Order
                              </LoadingButton>
                            )}
                          </div>
                        </div>
                      </div>
                    ))
                  ) : (
                    <div style={{ padding: "28px 16px", textAlign: "center", color: "#737373", fontSize: "12px" }}>
                      No orders placed under this account yet. Explore our latest heavyweight drop!
                    </div>
                  )}
                </div>
              ) : memberTab === "addresses" ? (
                <div className="login-row-2" style={{ gap: "24px", alignItems: "start" }}>
                  {/* Saved Address Cards */}
                  <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
                    <h3 style={{ fontSize: "12px", fontWeight: 800, textTransform: "uppercase", margin: 0 }}>
                      Saved Shipping Addresses
                    </h3>
                    {currentUser.addresses && currentUser.addresses.length > 0 ? (
                      currentUser.addresses.map((addr) => (
                        <div key={addr._id} className="member-order-card">
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                            <span style={{ fontSize: "11px", fontWeight: 800, textTransform: "uppercase", color: "#11716c" }}>
                              {addr.label || "Home"} {addr.isDefault ? "• Default" : ""}
                            </span>
                            <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
                              {!addr.isDefault && (
                                <button
                                  type="button"
                                  disabled={isAuthActionLoading(`addr_def:${addr._id}`) || isAuthActionLoading(`addr_del:${addr._id}`)}
                                  onClick={() => handleSetDefaultAddress(addr._id)}
                                  style={{ background: "none", border: "none", color: "#11716c", fontSize: "10px", fontWeight: 700, textTransform: "uppercase", cursor: "pointer" }}
                                >
                                  {isAuthActionLoading(`addr_def:${addr._id}`) ? <InlineLoader size={12} label="Setting..." /> : "Make Default"}
                                </button>
                              )}
                              <button
                                type="button"
                                disabled={isAuthActionLoading(`addr_del:${addr._id}`) || isAuthActionLoading(`addr_def:${addr._id}`)}
                                onClick={() => handleDeleteAddress(addr._id)}
                                style={{ background: "none", border: "none", color: "#dc2626", cursor: "pointer", padding: "2px" }}
                                title="Delete address"
                              >
                                {isAuthActionLoading(`addr_del:${addr._id}`) ? <InlineLoader size={13} /> : <Trash2 style={{ width: "14px", height: "14px" }} />}
                              </button>
                            </div>
                          </div>
                          <p style={{ fontSize: "12px", fontWeight: 700, color: "#171717", margin: 0 }}>
                            {addr.firstName} {addr.lastName}
                          </p>
                          <p style={{ fontSize: "11px", color: "#525252", margin: 0 }}>
                            {addr.address}{addr.apartment ? `, ${addr.apartment}` : ""}, {addr.city}, {addr.state} - {addr.pincode}
                          </p>
                          {addr.phone && (
                            <p style={{ fontSize: "11px", color: "#737373", margin: 0 }}>{addr.phone}</p>
                          )}
                        </div>
                      ))
                    ) : (
                      <p style={{ fontSize: "12px", color: "#737373", margin: 0 }}>
                        No saved addresses yet. Add one on the right for 1-click checkout.
                      </p>
                    )}
                  </div>

                  {/* Add New Address Form */}
                  <form onSubmit={handleSaveAddress} className="login-form">
                    <h3 style={{ fontSize: "12px", fontWeight: 800, textTransform: "uppercase", margin: 0 }}>
                      Add New Address
                    </h3>
                    <div className="login-row-2">
                      <input
                        type="text"
                        placeholder="Label (Home / Studio)"
                        value={addressForm.label}
                        onChange={(e) => setAddressForm({ ...addressForm, label: e.target.value })}
                        className="login-input"
                        style={{ paddingLeft: "12px" }}
                      />
                      <input
                        type="tel"
                        placeholder="Mobile Number"
                        value={addressForm.phone}
                        onChange={(e) => setAddressForm({ ...addressForm, phone: e.target.value })}
                        className="login-input"
                        style={{ paddingLeft: "12px" }}
                      />
                    </div>
                    <div className="login-row-2">
                      <input
                        type="text"
                        required
                        placeholder="First Name"
                        value={addressForm.firstName}
                        onChange={(e) => setAddressForm({ ...addressForm, firstName: e.target.value })}
                        className="login-input"
                        style={{ paddingLeft: "12px" }}
                      />
                      <input
                        type="text"
                        required
                        placeholder="Last Name"
                        value={addressForm.lastName}
                        onChange={(e) => setAddressForm({ ...addressForm, lastName: e.target.value })}
                        className="login-input"
                        style={{ paddingLeft: "12px" }}
                      />
                    </div>
                    <input
                      type="text"
                      required
                      placeholder="Street Address & Landmark"
                      value={addressForm.address}
                      onChange={(e) => setAddressForm({ ...addressForm, address: e.target.value })}
                      className="login-input"
                      style={{ paddingLeft: "12px" }}
                    />
                    <div className="login-row-2">
                      <input
                        type="text"
                        required
                        placeholder="City"
                        value={addressForm.city}
                        onChange={(e) => setAddressForm({ ...addressForm, city: e.target.value })}
                        className="login-input"
                        style={{ paddingLeft: "12px" }}
                      />
                      <input
                        type="text"
                        required
                        placeholder="PIN Code"
                        value={addressForm.pincode}
                        onChange={(e) => setAddressForm({ ...addressForm, pincode: e.target.value })}
                        className="login-input"
                        style={{ paddingLeft: "12px" }}
                      />
                    </div>
                    <LoadingButton
                      type="submit"
                      loading={isSavingAddress || isAuthActionLoading("addr_save")}
                      loadingText="Saving Address..."
                      className="login-submit-btn"
                    >
                      <Plus style={{ width: "15px", height: "15px" }} />
                      <span>Save Shipping Address</span>
                    </LoadingButton>
                  </form>
                </div>
              ) : (
                <div className="login-row-2" style={{ gap: "24px" }}>
                  {/* Update Profile */}
                  <form onSubmit={handleUpdateProfile} className="login-form">
                    <h3 style={{ fontSize: "12px", fontWeight: 800, textTransform: "uppercase", margin: 0 }}>
                      Account Details
                    </h3>
                    <div className="login-field">
                      <label className="login-label">Full Name</label>
                      <div className="login-input-wrap">
                        <span className="login-input-icon">
                          <User style={{ width: "15px", height: "15px" }} />
                        </span>
                        <input
                          type="text"
                          required
                          value={profileForm.name}
                          onChange={(e) => setProfileForm({ ...profileForm, name: e.target.value })}
                          className="login-input"
                        />
                      </div>
                    </div>
                    <div className="login-field">
                      <label className="login-label">Mobile Number</label>
                      <div className="login-input-wrap">
                        <span className="login-input-icon">
                          <Phone style={{ width: "15px", height: "15px" }} />
                        </span>
                        <input
                          type="tel"
                          value={profileForm.phone}
                          onChange={(e) => setProfileForm({ ...profileForm, phone: e.target.value })}
                          className="login-input"
                        />
                      </div>
                    </div>
                    <LoadingButton
                      type="submit"
                      loading={isAuthActionLoading("auth_profile")}
                      loadingText="Saving Profile..."
                      className="login-submit-btn"
                    >
                      <span>Save Profile</span>
                    </LoadingButton>
                  </form>

                  {/* Change Password */}
                  <form onSubmit={handleChangePassword} className="login-form">
                    <h3 style={{ fontSize: "12px", fontWeight: 800, textTransform: "uppercase", margin: 0 }}>
                      Change Password (Bcrypt)
                    </h3>
                    <div className="login-field">
                      <label className="login-label">Current Password</label>
                      <div className="login-input-wrap">
                        <span className="login-input-icon">
                          <KeyRound style={{ width: "15px", height: "15px" }} />
                        </span>
                        <input
                          type="password"
                          required
                          placeholder="••••••••"
                          value={passwordForm.currentPassword}
                          onChange={(e) =>
                            setPasswordForm({ ...passwordForm, currentPassword: e.target.value })
                          }
                          className="login-input"
                        />
                      </div>
                    </div>
                    <div className="login-field">
                      <label className="login-label">New Password</label>
                      <div className="login-input-wrap">
                        <span className="login-input-icon">
                          <Lock style={{ width: "15px", height: "15px" }} />
                        </span>
                        <input
                          type="password"
                          required
                          placeholder="Min 6 characters"
                          value={passwordForm.newPassword}
                          onChange={(e) =>
                            setPasswordForm({ ...passwordForm, newPassword: e.target.value })
                          }
                          className="login-input"
                        />
                      </div>
                    </div>
                    <div className="login-field">
                      <label className="login-label">Confirm New Password</label>
                      <div className="login-input-wrap">
                        <span className="login-input-icon">
                          <Lock style={{ width: "15px", height: "15px" }} />
                        </span>
                        <input
                          type="password"
                          required
                          placeholder="Repeat new password"
                          value={passwordForm.confirmPassword}
                          onChange={(e) =>
                            setPasswordForm({ ...passwordForm, confirmPassword: e.target.value })
                          }
                          className="login-input"
                        />
                      </div>
                    </div>
                    <LoadingButton
                      type="submit"
                      loading={isAuthActionLoading("auth_password")}
                      loadingText="Updating Password..."
                      className="login-submit-btn"
                    >
                      <span>Update Password</span>
                    </LoadingButton>
                  </form>
                </div>
              )}
            </div>

            {/* Bottom Actions */}
            <div className="member-cta-row">
              <Link href="/shop" className="login-submit-btn" style={{ flex: 1, marginTop: 0, textDecoration: "none" }}>
                <ShoppingBag style={{ width: "16px", height: "16px" }} />
                <span>Shop New Collection</span>
              </Link>
              <Link href="/wishlist" className="member-secondary-btn">
                <Heart style={{ width: "14px", height: "14px", color: "#dc2626" }} />
                <span>Saved Wishlist</span>
              </Link>
              <Link href="/contact" className="member-secondary-btn">
                <span>Track Order</span>
              </Link>
              <Link href="/admin" className="member-secondary-btn">
                <span>Admin Console</span>
                <ExternalLink style={{ width: "14px", height: "14px", color: "#737373" }} />
              </Link>
            </div>
          </div>
        ) : (
          /* LOGIN & REGISTER TWO-COLUMN AUTH VIEW */
          <div className="login-grid">
            {/* Left Column: Auth Card */}
            <div className="login-card">
              {/* Pill Tab Switcher */}
              <div className="login-tabs" role="tablist">
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === "login"}
                  onClick={() => {
                    setMode("login");
                    setFeedback(null);
                  }}
                  className={`login-tab-btn ${mode === "login" ? "active" : ""}`}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === "register"}
                  onClick={() => {
                    setMode("register");
                    setFeedback(null);
                  }}
                  className={`login-tab-btn ${mode === "register" ? "active" : ""}`}
                >
                  Create Account
                </button>
              </div>

              {/* SIGN IN FORM */}
              {mode === "login" && (
                <form onSubmit={handleLoginSubmit} className="login-form">
                  <div className="login-field">
                    <label htmlFor="login-email" className="login-label">
                      Email Address
                    </label>
                    <div className="login-input-wrap">
                      <span className="login-input-icon">
                        <Mail style={{ width: "16px", height: "16px" }} />
                      </span>
                      <input
                        id="login-email"
                        type="email"
                        autoComplete="email"
                        required
                        value={loginEmail}
                        onChange={(e) => setLoginEmail(e.target.value)}
                        placeholder="you@example.com"
                        className="login-input"
                      />
                    </div>
                  </div>

                  <div className="login-field">
                    <div className="login-label-row">
                      <label htmlFor="login-password" className="login-label">
                        Password
                      </label>
                      <button
                        type="button"
                        onClick={() =>
                          setFeedback({
                            type: "info",
                            text: "To reset a forgotten password, submit a request via the Contact page or create a new account."
                          })
                        }
                        className="login-link-btn"
                      >
                        Forgot Password?
                      </button>
                    </div>
                    <div className="login-input-wrap">
                      <span className="login-input-icon">
                        <Lock style={{ width: "16px", height: "16px" }} />
                      </span>
                      <input
                        id="login-password"
                        type={showLoginPassword ? "text" : "password"}
                        autoComplete="current-password"
                        required
                        value={loginPassword}
                        onChange={(e) => setLoginPassword(e.target.value)}
                        placeholder="Enter your password"
                        className="login-input has-right-btn"
                      />
                      <button
                        type="button"
                        onClick={() => setShowLoginPassword(!showLoginPassword)}
                        className="login-eye-btn"
                        aria-label={showLoginPassword ? "Hide password" : "Show password"}
                      >
                        {showLoginPassword ? (
                          <EyeOff style={{ width: "16px", height: "16px" }} />
                        ) : (
                          <Eye style={{ width: "16px", height: "16px" }} />
                        )}
                      </button>
                    </div>
                  </div>

                  <div className="login-options-row">
                    <label className="login-checkbox-label">
                      <input
                        type="checkbox"
                        checked={rememberMe}
                        onChange={(e) => setRememberMe(e.target.checked)}
                      />
                      <span>Keep me signed in (30 days)</span>
                    </label>
                  </div>

                  <LoadingButton
                    type="submit"
                    loading={isLoading || isAuthActionLoading("auth_login")}
                    loadingText="Verifying Credentials..."
                    className="login-submit-btn"
                  >
                    <span>Sign In to Account</span>
                    <ArrowRight style={{ width: "16px", height: "16px" }} />
                  </LoadingButton>
                </form>
              )}

              {/* REGISTER FORM */}
              {mode === "register" && (
                <form onSubmit={handleRegisterSubmit} className="login-form">
                  <div className="login-field">
                    <label htmlFor="reg-name" className="login-label">
                      Full Name
                    </label>
                    <div className="login-input-wrap">
                      <span className="login-input-icon">
                        <User style={{ width: "16px", height: "16px" }} />
                      </span>
                      <input
                        id="reg-name"
                        type="text"
                        autoComplete="name"
                        required
                        value={regName}
                        onChange={(e) => setRegName(e.target.value)}
                        placeholder="Arjun Sharma"
                        className="login-input"
                      />
                    </div>
                  </div>

                  <div className="login-row-2">
                    <div className="login-field">
                      <label htmlFor="reg-email" className="login-label">
                        Email Address
                      </label>
                      <div className="login-input-wrap">
                        <span className="login-input-icon">
                          <Mail style={{ width: "16px", height: "16px" }} />
                        </span>
                        <input
                          id="reg-email"
                          type="email"
                          autoComplete="email"
                          required
                          value={regEmail}
                          onChange={(e) => setRegEmail(e.target.value)}
                          placeholder="you@example.com"
                          className="login-input"
                        />
                      </div>
                    </div>

                    <div className="login-field">
                      <label htmlFor="reg-phone" className="login-label">
                        Mobile Number
                      </label>
                      <div className="login-input-wrap">
                        <span className="login-input-icon">
                          <Phone style={{ width: "16px", height: "16px" }} />
                        </span>
                        <input
                          id="reg-phone"
                          type="tel"
                          autoComplete="tel"
                          required
                          value={regPhone}
                          onChange={(e) => setRegPhone(e.target.value)}
                          placeholder="+91 98290 12345"
                          className="login-input"
                        />
                      </div>
                    </div>
                  </div>

                  <div className="login-row-2">
                    <div className="login-field">
                      <label htmlFor="reg-password" className="login-label">
                        Password
                      </label>
                      <div className="login-input-wrap">
                        <span className="login-input-icon">
                          <Lock style={{ width: "16px", height: "16px" }} />
                        </span>
                        <input
                          id="reg-password"
                          type={showRegPassword ? "text" : "password"}
                          autoComplete="new-password"
                          required
                          value={regPassword}
                          onChange={(e) => setRegPassword(e.target.value)}
                          placeholder="Min 6 characters"
                          className="login-input has-right-btn"
                        />
                        <button
                          type="button"
                          onClick={() => setShowRegPassword(!showRegPassword)}
                          className="login-eye-btn"
                          aria-label={showRegPassword ? "Hide password" : "Show password"}
                        >
                          {showRegPassword ? (
                            <EyeOff style={{ width: "15px", height: "15px" }} />
                          ) : (
                            <Eye style={{ width: "15px", height: "15px" }} />
                          )}
                        </button>
                      </div>
                      {regPassword && (
                        <div className="pwd-strength-wrap">
                          <div className="pwd-strength-bars">
                            {[1, 2, 3].map((step) => (
                              <div
                                key={step}
                                className="pwd-strength-bar"
                                style={{
                                  backgroundColor:
                                    passwordStrength.level >= step
                                      ? passwordStrength.color
                                      : "#e4e4e7"
                                }}
                              />
                            ))}
                          </div>
                          <span
                            className="pwd-strength-text"
                            style={{ color: passwordStrength.color }}
                          >
                            {passwordStrength.label}
                          </span>
                        </div>
                      )}
                    </div>

                    <div className="login-field">
                      <label htmlFor="reg-confirm" className="login-label">
                        Confirm Password
                      </label>
                      <div className="login-input-wrap">
                        <span className="login-input-icon">
                          <Lock style={{ width: "16px", height: "16px" }} />
                        </span>
                        <input
                          id="reg-confirm"
                          type={showRegPassword ? "text" : "password"}
                          autoComplete="new-password"
                          required
                          value={regConfirmPassword}
                          onChange={(e) => setRegConfirmPassword(e.target.value)}
                          placeholder="Repeat password"
                          className="login-input"
                        />
                      </div>
                    </div>
                  </div>

                  <label className="login-checkbox-label" style={{ paddingTop: "4px" }}>
                    <input
                      type="checkbox"
                      checked={agreeTerms}
                      onChange={(e) => setAgreeTerms(e.target.checked)}
                    />
                    <span>
                      I agree to V-Mind Fashion Terms of Service and 4-Day Hassle-Free Exchange Policy.
                    </span>
                  </label>

                  <LoadingButton
                    type="submit"
                    loading={isLoading || isAuthActionLoading("auth_register")}
                    loadingText="Creating Account..."
                    className="login-submit-btn"
                  >
                    <span>Create V-Mind Account</span>
                    <ArrowRight style={{ width: "16px", height: "16px" }} />
                  </LoadingButton>
                </form>
              )}

              {/* Card Footer */}
              <div className="login-card-footer">
                <span className="login-sec-badge">
                  <ShieldCheck style={{ width: "14px", height: "14px", color: "#11716c" }} />
                  <span>JWT Auth &amp; Bcrypt Encrypted</span>
                </span>
                <Link href="/admin" className="login-admin-link">
                  <span>Admin Panel</span>
                  <ChevronRight style={{ width: "14px", height: "14px", color: "#11716c" }} />
                </Link>
              </div>
            </div>

            {/* Right Column: Privileges & Support */}
            <div className="login-side-col">
              <div className="login-card">
                <h3 className="login-perks-title">
                  <ShieldCheck style={{ width: "16px", height: "16px", color: "#11716c" }} />
                  <span>V-Mind Customer Privileges</span>
                </h3>

                <div className="login-perks-list">
                  <div className="login-perk-item">
                    <div className="login-perk-icon">
                      <RotateCcw style={{ width: "16px", height: "16px" }} />
                    </div>
                    <div>
                      <h4 className="login-perk-heading">4-Day Easy Exchange</h4>
                      <p className="login-perk-desc">
                        Hassle-free doorstep exchanges across India if the size or drop doesn&apos;t fit.
                      </p>
                    </div>
                  </div>

                  <div className="login-perk-item">
                    <div className="login-perk-icon">
                      <Truck style={{ width: "16px", height: "16px" }} />
                    </div>
                    <div>
                      <h4 className="login-perk-heading">Express Dispatch</h4>
                      <p className="login-perk-desc">
                        Dispatched within 24–48 hours via BlueDart Express from our Jaipur studio.
                      </p>
                    </div>
                  </div>

                  <div className="login-perk-item">
                    <div className="login-perk-icon">
                      <Package style={{ width: "16px", height: "16px" }} />
                    </div>
                    <div>
                      <h4 className="login-perk-heading">240+ GSM Heavyweight Cotton</h4>
                      <p className="login-perk-desc">
                        Bio-washed, pre-shrunk fabrics engineered for enduring boxy streetwear silhouettes.
                      </p>
                    </div>
                  </div>

                  <div className="login-perk-item">
                    <div className="login-perk-icon">
                      <CheckCircle2 style={{ width: "16px", height: "16px" }} />
                    </div>
                    <div>
                      <h4 className="login-perk-heading">100% Secure Prepaid Checkout</h4>
                      <p className="login-perk-desc">
                        Instant encrypted checkout via UPI QR, debit/credit cards, and NetBanking pan-India.
                      </p>
                    </div>
                  </div>
                </div>
              </div>

              <div className="login-support-card">
                <span className="login-support-eyebrow">CUSTOMER CARE</span>
                <h4 className="login-support-heading">Need Help With Your Account?</h4>
                <p className="login-support-copy">
                  Track orders or send an inquiry online through our customer care portal.
                </p>
                <Link href="/contact" className="login-support-link">
                  <span>Contact Support Team</span>
                  <ArrowRight style={{ width: "13px", height: "13px" }} />
                </Link>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
