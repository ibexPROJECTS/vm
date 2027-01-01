require("dotenv").config();
const express = require("express");
const cors = require("cors");
const mongoose = require("mongoose");
const connectDB = require("./config/db");
const {
  isProductionRuntime,
  validateStartupEnvironment,
  ensureOrderIndexesInitialized,
  getOrderIndexStatus,
  sanitizeMongoErrorMessage
} = connectDB;
const Order = require("./models/Order");
const { ensureDatabaseSeeded } = require("./seed");
const {
  securityHeaders,
  sanitizeInput,
  createRateLimiter,
  resolveTrustProxySetting
} = require("./middleware/security");

const authRoutes = require("./routes/authRoutes");
const productRoutes = require("./routes/productRoutes");
const orderRoutes = require("./routes/orderRoutes");
const paymentRoutes = require("./routes/paymentRoutes");
const couponRoutes = require("./routes/couponRoutes");
const configRoutes = require("./routes/configRoutes");
const contactRoutes = require("./routes/contactRoutes");
const adminRoutes = require("./routes/adminRoutes");
const mediaRoutes = require("./routes/mediaRoutes");
const shippingRoutes = require("./routes/shippingRoutes");

const app = express();
const isProduction = isProductionRuntime();

// Fail fast if critical startup invariants are violated in production
if (isProduction && (!process.env.JWT_SECRET || process.env.JWT_SECRET.trim().length < 16)) {
  console.error("FATAL: JWT_SECRET must be configured with at least 16 characters in production.");
  process.exit(1);
}
if (String(process.env.DB_ENV || "").trim().toLowerCase() === "production" && String(process.env.NODE_ENV || "").trim().toLowerCase() !== "production") {
  console.error("FATAL: DB_ENV=production requires NODE_ENV=production.");
  process.exit(1);
}

app.disable("x-powered-by");
app.set("trust proxy", resolveTrustProxySetting(process.env));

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
  const orderIndexes = getOrderIndexStatus();
  const statusCode = dbReady ? 200 : 503;

  return res.status(statusCode).json({
    success: dbReady,
    service: "v-mind-fashion-backend",
    environment: process.env.NODE_ENV || "development",
    database: dbReady ? "connected" : "disconnected",
    orderIndexes: orderIndexes.status,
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
app.use("/api/media", mediaRoutes);
app.use("/api/shipping", shippingRoutes);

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

async function startServer({
  env = process.env,
  validateStartup = validateStartupEnvironment,
  connect = connectDB,
  ensureOrderIndexes = ensureOrderIndexesInitialized,
  seedDatabase = ensureDatabaseSeeded,
  orderModel = Order,
  listen = null,
  exitOnFailure = true,
  exitFn = (code) => process.exit(code)
} = {}) {
  try {
    validateStartup(env);
    await connect();
    await ensureOrderIndexes({
      OrderModel: orderModel,
      dbEnv: env?.DB_ENV || null
    });
    const resolvedDbEnv = String(env?.DB_ENV || "").trim().toLowerCase();
    if (resolvedDbEnv !== "production") {
      await seedDatabase();
    }
    if (typeof listen === "function") {
      serverInstance = await listen(PORT);
    } else {
      await new Promise((resolve, reject) => {
        serverInstance = app.listen(PORT, () => {
          console.log(
            `V-MIND FASHION Express API listening on http://localhost:${PORT} (${env?.NODE_ENV || "development"})`
          );
          resolve();
        });
        if (serverInstance && typeof serverInstance.once === "function") {
          serverInstance.once("error", reject);
        }
      });
    }
    return serverInstance;
  } catch (error) {
    console.error("Failed to start backend server:", sanitizeMongoErrorMessage(error?.message));
    if (exitOnFailure) {
      exitFn(1);
      return null;
    }
    throw error;
  }
}

app.startServer = startServer;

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
