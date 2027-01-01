const express = require("express");
const User = require("../models/User");
const Order = require("../models/Order");
const { signToken, protect } = require("../middleware/auth");
const { signOrderTrackingToken } = require("../utils/orderHelper");

const router = express.Router();

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

async function getUserRecentOrders(user) {
  if (!user?._id) return [];
  const orders = await Order.find({ user: user._id })
    .sort({ createdAt: -1 })
    .limit(20)
    .lean();

  return orders.map((ord) => {
    const shipmentStatus = ord.shipmentStatus || "Not Created";
    const courierName = ord.shiprocket?.courierName || "";
    let displayStatus;
    if (ord.status === "Cancelled") {
      displayStatus = "Order Cancelled";
    } else if (ord.status === "Delivered") {
      displayStatus =
        shipmentStatus === "Delivered"
          ? courierName
            ? `Delivered (${courierName})`
            : "Delivered"
          : "Delivered (Completed by Store)";
    } else if (shipmentStatus !== "Not Created") {
      displayStatus = `${shipmentStatus}${courierName ? ` (${courierName})` : ""}`;
    } else if (ord.status === "Shipped") {
      displayStatus = `In Transit${ord.awb ? ` (${ord.awb})` : ""}`;
    } else {
      displayStatus = ord.status;
    }

    return {
      id: ord.id,
      trackingToken: signOrderTrackingToken(ord),
      date: ord.date,
      items: ord.items
        .map((it) => `${it.name}${it.size ? ` (Size: ${it.size})` : ""}${it.qty > 1 ? ` x${it.qty}` : ""}`)
        .join(", "),
      itemLines: ord.items || [],
      subtotal: ord.subtotal || ord.total,
      discountCode: ord.discountCode || "",
      discountAmount: ord.discountAmount || 0,
      shipping: ord.shipping || 0,
      shippingMethod: ord.shippingMethod || "standard",
      total: `₹${Number(ord.total || 0).toLocaleString("en-IN")}`,
      rawTotal: ord.total,
      payment: ord.payment || "Prepaid Online",
      paymentStatus: ord.paymentStatus || "Paid",
      paymentId: ord.paymentId || "",
      address: ord.address || "",
      city: ord.city || "",
      status: displayStatus,
      rawStatus: ord.status,
      shipmentStatus,
      courierName,
      awb: ord.shiprocket?.awb || ord.awb || ""
    };
  });
}

function formatUserResponse(user, recentOrders = []) {
  return {
    id: user._id.toString(),
    name: user.name,
    email: user.email,
    phone: user.phone || "",
    role: user.role,
    memberTier: user.memberTier || (user.role === "admin" ? "STORE ADMIN" : "ARCHIVE MEMBER"),
    joinedDate: user.joinedDate || "November 2026",
    wishlist: Array.isArray(user.wishlist) ? user.wishlist : [],
    addresses: Array.isArray(user.addresses) ? user.addresses : [],
    recentOrders
  };
}

// POST /api/auth/register
router.post("/register", async (req, res) => {
  try {
    const { name, email, phone, password } = req.body;

    if (!name || !name.trim() || name.trim().length < 2) {
      return res.status(400).json({ success: false, message: "Please enter your full name." });
    }
    if (!email || !EMAIL_REGEX.test(email.trim())) {
      return res.status(400).json({ success: false, message: "Please enter a valid email address." });
    }
    if (!password || password.length < 6) {
      return res.status(400).json({ success: false, message: "Password must be at least 6 characters long." });
    }

    const cleanEmail = email.trim().toLowerCase();
    const existing = await User.findOne({ email: cleanEmail });
    if (existing) {
      return res.status(409).json({ success: false, message: "An account with this email already exists." });
    }

    const formattedPhone =
      phone && phone.trim()
        ? phone.trim().startsWith("+91")
          ? phone.trim()
          : `+91 ${phone.trim()}`
        : "";

    const user = await User.create({
      name: name.trim(),
      email: cleanEmail,
      phone: formattedPhone,
      password,
      role: "customer",
      memberTier: "ARCHIVE MEMBER"
    });

    const token = signToken(user, "7d");
    const recentOrders = await getUserRecentOrders(user);

    return res.status(201).json({
      success: true,
      token,
      user: formatUserResponse(user, recentOrders)
    });
  } catch (error) {
    if (error?.code === 11000) {
      return res.status(409).json({ success: false, message: "An account with this email already exists." });
    }
    console.error("Register error:", error);
    return res.status(500).json({ success: false, message: "Failed to register user." });
  }
});

// POST /api/auth/login
router.post("/login", async (req, res) => {
  try {
    const { email, password, rememberMe = true } = req.body;

    if (!email || !password) {
      return res.status(400).json({ success: false, message: "Email and password are required." });
    }

    const user = await User.findOne({ email: email.trim().toLowerCase() }).select("+password");
    if (!user) {
      return res.status(401).json({ success: false, message: "Invalid email or password." });
    }

    const isMatch = await user.comparePassword(password);
    if (!isMatch) {
      return res.status(401).json({ success: false, message: "Invalid email or password." });
    }

    const expiresIn = rememberMe ? "30d" : "1d";
    const token = signToken(user, expiresIn);
    const recentOrders = await getUserRecentOrders(user);

    return res.json({
      success: true,
      token,
      expiresIn,
      user: formatUserResponse(user, recentOrders)
    });
  } catch (error) {
    console.error("Login error:", error);
    return res.status(500).json({ success: false, message: "Failed to sign in." });
  }
});

// GET /api/auth/verify - Verify active JWT token
router.get("/verify", protect, (req, res) => {
  return res.json({
    success: true,
    valid: true,
    role: req.user.role,
    exp: req.tokenPayload?.exp || null
  });
});

// GET /api/auth/me
router.get("/me", protect, async (req, res) => {
  try {
    const recentOrders = await getUserRecentOrders(req.user);
    return res.json({
      success: true,
      user: formatUserResponse(req.user, recentOrders)
    });
  } catch (error) {
    console.error("Profile fetch error:", error);
    return res.status(500).json({ success: false, message: "Failed to load profile." });
  }
});

// PUT /api/auth/profile
router.put("/profile", protect, async (req, res) => {
  try {
    const { name, phone } = req.body;
    const updates = {};
    if (name && name.trim()) updates.name = name.trim();
    if (typeof phone === "string") updates.phone = phone.trim();

    const updated = await User.findByIdAndUpdate(req.user._id, updates, { new: true }).lean();
    const recentOrders = await getUserRecentOrders(updated);

    return res.json({
      success: true,
      user: formatUserResponse(updated, recentOrders)
    });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Failed to update profile." });
  }
});

// PUT /api/auth/password - Change password (verifies current hash via bcrypt, hashes new password via pre-save hook)
router.put("/password", protect, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;
    if (!currentPassword || !newPassword) {
      return res.status(400).json({ success: false, message: "Current and new password are required." });
    }
    if (newPassword.length < 6) {
      return res.status(400).json({ success: false, message: "New password must be at least 6 characters." });
    }

    const user = await User.findById(req.user._id).select("+password");
    if (!user) {
      return res.status(404).json({ success: false, message: "Account not found." });
    }

    const isMatch = await user.comparePassword(currentPassword);
    if (!isMatch) {
      return res.status(401).json({ success: false, message: "Current password is incorrect." });
    }

    user.password = newPassword;
    await user.save();

    const token = signToken(user);
    return res.json({
      success: true,
      message: "Password updated and re-hashed successfully.",
      token
    });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Failed to update password." });
  }
});

// GET /api/auth/wishlist
router.get("/wishlist", protect, async (req, res) => {
  try {
    const user = await User.findById(req.user._id).lean();
    return res.json({ success: true, wishlist: user?.wishlist || [] });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Failed to fetch wishlist." });
  }
});

// POST /api/auth/wishlist/toggle
router.post("/wishlist/toggle", protect, async (req, res) => {
  try {
    const { productId } = req.body;
    if (!productId || typeof productId !== "string") {
      return res.status(400).json({ success: false, message: "productId is required." });
    }

    const user = await User.findById(req.user._id);
    if (!user) {
      return res.status(404).json({ success: false, message: "User not found." });
    }

    const current = Array.isArray(user.wishlist) ? user.wishlist : [];
    const exists = current.includes(productId);
    if (exists) {
      user.wishlist = current.filter((id) => id !== productId);
    } else {
      user.wishlist = [...current, productId];
    }
    await user.save();

    return res.json({
      success: true,
      added: !exists,
      wishlist: user.wishlist
    });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Failed to update wishlist." });
  }
});

// GET /api/auth/addresses
router.get("/addresses", protect, async (req, res) => {
  try {
    const user = await User.findById(req.user._id).lean();
    return res.json({ success: true, addresses: user?.addresses || [] });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Failed to load addresses." });
  }
});

// POST /api/auth/addresses
router.post("/addresses", protect, async (req, res) => {
  try {
    const {
      label = "Home",
      firstName = "",
      lastName = "",
      phone = "",
      address,
      apartment = "",
      city,
      state = "Rajasthan",
      pincode,
      isDefault = false
    } = req.body;

    if (!address || !city || !pincode) {
      return res.status(400).json({
        success: false,
        message: "Address, city, and PIN code are required."
      });
    }

    const user = await User.findById(req.user._id);
    if (!user) {
      return res.status(404).json({ success: false, message: "User not found." });
    }

    const makeDefault = isDefault || user.addresses.length === 0;
    if (makeDefault) {
      user.addresses.forEach((a) => {
        a.isDefault = false;
      });
    }

    user.addresses.push({
      label: label.trim() || "Home",
      firstName: firstName.trim(),
      lastName: lastName.trim(),
      phone: phone.trim(),
      address: address.trim(),
      apartment: apartment.trim(),
      city: city.trim(),
      state: state.trim() || "Rajasthan",
      pincode: pincode.trim(),
      isDefault: makeDefault
    });

    await user.save();
    return res.status(201).json({ success: true, addresses: user.addresses });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Failed to save address." });
  }
});

// PATCH /api/auth/addresses/:addressId/default
router.patch("/addresses/:addressId/default", protect, async (req, res) => {
  try {
    const user = await User.findById(req.user._id);
    if (!user) {
      return res.status(404).json({ success: false, message: "User not found." });
    }

    let found = false;
    user.addresses.forEach((addr) => {
      if (addr._id.toString() === req.params.addressId) {
        addr.isDefault = true;
        found = true;
      } else {
        addr.isDefault = false;
      }
    });

    if (!found) {
      return res.status(404).json({ success: false, message: "Address not found." });
    }

    await user.save();
    return res.json({ success: true, addresses: user.addresses });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Failed to set default address." });
  }
});

// DELETE /api/auth/addresses/:addressId
router.delete("/addresses/:addressId", protect, async (req, res) => {
  try {
    const user = await User.findById(req.user._id);
    if (!user) {
      return res.status(404).json({ success: false, message: "User not found." });
    }

    user.addresses = user.addresses.filter(
      (addr) => addr._id.toString() !== req.params.addressId
    );
    if (user.addresses.length > 0 && !user.addresses.some((a) => a.isDefault)) {
      user.addresses[0].isDefault = true;
    }

    await user.save();
    return res.json({ success: true, addresses: user.addresses });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Failed to delete address." });
  }
});

module.exports = router;
