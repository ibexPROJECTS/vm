require("dotenv").config();
const express = require("express");
const cors = require("cors");
const mongoose = require("mongoose");
const connectDB = require("./config/db");
const { ensureDatabaseSeeded } = require("./seed");
const {
  securityHeaders,
  sanitizeInput,
  createRateLimiter
} = require("./middleware/security");

const authRoutes = require("./routes/authRoutes");
const productRoutes = require("./routes/productRoutes");
const orderRoutes = require("./routes/orderRoutes");
const paymentRoutes = require("./routes/paymentRoutes");
const couponRoutes = require("./routes/couponRoutes");
const configRoutes = require("./routes/configRoutes");
const contactRoutes = require("./routes/contactRoutes");
const adminRoutes = require("./routes/adminRoutes");

const app = express();
const isProduction = process.env.NODE_ENV === "production";

// Fail fast if critical secrets are missing in production
if (isProduction && (!process.env.JWT_SECRET || process.env.JWT_SECRET.trim().length < 16)) {
  console.error("FATAL: JWT_SECRET must be configured with at least 16 characters in production.");
  process.exit(1);
}

app.disable("x-powered-by");
app.set("trust proxy", 1);

// Core security headers & NoSQL operator sanitization
app.use(securityHeaders);

// CORS setup
const allowedOrigins = (process.env.CORS_ORIGIN || "http://localhost:3000")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

app.use(
  cors({
    origin: function (origin, callback) {
      if (!origin || allowedOrigins.includes("*") || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      if (!isProduction) {
        return callback(null, true);
      }
      const corsErr = new Error(`Origin ${origin} not allowed by CORS policy`);
      corsErr.status = 403;
      return callback(corsErr, false);
    },
    credentials: true
  })
);

app.use(
  express.json({
    limit: "2mb",
    verify: (req, _res, buf) => {
      if (req.originalUrl && req.originalUrl.startsWith("/api/payments/razorpay/webhook")) {
        req.rawBody = buf.toString("utf8");
      }
    }
  })
);
app.use(express.urlencoded({ extended: true, limit: "2mb" }));
app.use(sanitizeInput);

// Rate limiting
const apiLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 300,
  message: "Too many API requests from this IP. Please try again in a few minutes."
});
const authLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 25,
  message: "Too many authentication attempts. Please wait 15 minutes before retrying."
});

app.use("/api", apiLimiter);
app.use("/api/auth/login", authLimiter);
app.use("/api/auth/register", authLimiter);

// Production Health & Readiness endpoint
app.get("/api/health", (req, res) => {
  const dbReady = mongoose.connection.readyState === 1;
  const statusCode = dbReady ? 200 : 503;

  return res.status(statusCode).json({
    success: dbReady,
    service: "v-mind-fashion-backend",
    environment: process.env.NODE_ENV || "development",
    database: dbReady ? "connected" : "disconnected",
    uptimeSeconds: Math.round(process.uptime()),
    timestamp: new Date().toISOString()
  });
});

// Mount API routes
app.use("/api/auth", authRoutes);
app.use("/api/products", productRoutes);
app.use("/api/orders", orderRoutes);
app.use("/api/payments", paymentRoutes);
app.use("/api/coupons", couponRoutes);
app.use("/api/config", configRoutes);
app.use("/api/contact", contactRoutes);
app.use("/api/admin", adminRoutes);

// 404 handler
app.use((req, res) => {
  res.status(404).json({ success: false, message: `Route not found: ${req.originalUrl}` });
});

// Global error handler
app.use((err, req, res, _next) => {
  const status = err.status || 500;
  if (status >= 500) {
    console.error("Unhandled server error:", err);
  }
  res.status(status).json({
    success: false,
    message: isProduction && status >= 500 ? "Internal Server Error" : err.message || "Internal Server Error"
  });
});

const PORT = process.env.PORT || 5000;
let serverInstance = null;

async function startServer() {
  try {
    await connectDB();
    await ensureDatabaseSeeded();
    serverInstance = app.listen(PORT, () => {
      console.log(`V-MIND FASHION Express API listening on http://localhost:${PORT} (${process.env.NODE_ENV || "development"})`);
    });
  } catch (error) {
    console.error("Failed to start backend server:", error.message);
    process.exit(1);
  }
}

function gracefulShutdown(signal) {
  console.log(`${signal} received. Closing V-MIND backend cleanly...`);
  if (serverInstance) {
    serverInstance.close(async () => {
      try {
        await mongoose.connection.close(false);
      } finally {
        process.exit(0);
      }
    });
  } else {
    process.exit(0);
  }
}

process.on("SIGTERM", () => gracefulShutdown("SIGTERM"));
process.on("SIGINT", () => gracefulShutdown("SIGINT"));

if (require.main === module) {
  startServer();
}

module.exports = app;
