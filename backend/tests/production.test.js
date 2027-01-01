const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const crypto = require("node:crypto");
const jwt = require("jsonwebtoken");

const {
  stripMongoOperators,
  createRateLimiter,
  securityHeaders
} = require("../middleware/security");
const { signToken } = require("../middleware/auth");
const {
  verifyRazorpaySignature,
  verifyRazorpayWebhookSignature
} = require("../routes/paymentRoutes");
const { resolveMongoConfig } = require("../config/db");
const app = require("../server");

/**
 * Shared MongoDB-compatible predicate evaluator for Map-backed CheckoutIntent mocks
 * so unit/mock tests enforce $or / $and / $lte / $gt / $exists / $in / $nin / $ne
 * semantics without relying on permissive status-only shortcuts.
 */
function matchesMongoFilter(doc, filter) {
  if (!doc || !filter || typeof filter !== "object") return Boolean(doc);
  const toComp = (v) => (v instanceof Date ? v.getTime() : typeof v === "string" && /^\d{4}-\d{2}-\d{2}T/.test(v) ? new Date(v).getTime() : v);

  for (const [key, cond] of Object.entries(filter)) {
    if (key === "$and") {
      if (!Array.isArray(cond) || !cond.every((sub) => matchesMongoFilter(doc, sub))) return false;
      continue;
    }
    if (key === "$or") {
      if (!Array.isArray(cond) || !cond.some((sub) => matchesMongoFilter(doc, sub))) return false;
      continue;
    }

    const val = key.includes(".")
      ? key.split(".").reduce((acc, part) => (acc !== null && acc !== undefined ? acc[part] : undefined), doc)
      : doc[key];
    if (cond === null) {
      if (val !== null && val !== undefined) return false;
      continue;
    }
    if (cond && typeof cond === "object" && !(cond instanceof Date) && !Array.isArray(cond)) {
      if ("$exists" in cond) {
        const exists = val !== undefined;
        if (Boolean(cond.$exists) !== exists) return false;
      }
      if ("$type" in cond) {
        const t = cond.$type;
        if (t === "string" && typeof val !== "string") return false;
        if (t === "null" && val !== null) return false;
        if (t === "number" && (typeof val !== "number" || Number.isNaN(val))) return false;
        if ((t === "bool" || t === "boolean") && typeof val !== "boolean") return false;
        if (t === "array" && !Array.isArray(val)) return false;
        if (t === "object" && (val === null || typeof val !== "object" || Array.isArray(val))) return false;
      }
      if ("$eq" in cond && val !== cond.$eq) return false;
      if ("$in" in cond && !cond.$in.includes(val)) return false;
      if ("$nin" in cond && cond.$nin.includes(val)) return false;
      if ("$ne" in cond) {
        if (Array.isArray(val)) {
          if (val.includes(cond.$ne)) return false;
        } else if (val === cond.$ne) {
          return false;
        }
      }
      if ("$gt" in cond) {
        if (val === null || val === undefined || toComp(val) <= toComp(cond.$gt)) return false;
      }
      if ("$lte" in cond) {
        if (val === null || val === undefined || toComp(val) > toComp(cond.$lte)) return false;
      }
      continue;
    }
    if (val !== cond) return false;
  }
  return true;
}

test("stripMongoOperators removes nested NoSQL injection operators and dotted keys", () => {
  const malicious = {
    email: "user@example.com",
    password: { $gt: "" },
    "profile.role": "admin",
    items: [{ productId: "sku-01", $where: "sleep(500)" }]
  };

  const sanitized = stripMongoOperators(malicious);
  assert.equal(sanitized.email, "user@example.com");
  assert.deepEqual(sanitized.password, {});
  assert.equal(sanitized["profile.role"], undefined);
  assert.equal(sanitized.items[0].productId, "sku-01");
  assert.equal(sanitized.items[0].$where, undefined);
});

test("createRateLimiter enforces request ceiling and returns 429 with Retry-After", () => {
  const limiter = createRateLimiter({ windowMs: 60000, max: 2, message: "Slow down" });

  const makeRes = () => {
    const headers = {};
    let statusCode = 200;
    let body = null;
    return {
      headers,
      get statusCode() {
        return statusCode;
      },
      get body() {
        return body;
      },
      setHeader(k, v) {
        headers[k] = v;
      },
      status(code) {
        statusCode = code;
        return this;
      },
      json(payload) {
        body = payload;
        return this;
      }
    };
  };

  const req = { ip: "127.0.0.99", headers: {}, socket: {} };
  let nextCount = 0;

  limiter(req, makeRes(), () => {
    nextCount += 1;
  });
  limiter(req, makeRes(), () => {
    nextCount += 1;
  });
  assert.equal(nextCount, 2);

  const blockedRes = makeRes();
  limiter(req, blockedRes, () => {
    nextCount += 1;
  });
  assert.equal(nextCount, 2);
  assert.equal(blockedRes.statusCode, 429);
  assert.equal(blockedRes.body.success, false);
  assert.ok(blockedRes.headers["Retry-After"]);
});

test("signToken creates verifiable JWT and production rejects weak/missing JWT_SECRET", () => {
  const fakeUser = {
    _id: { toString: () => "674000000000000000000001" },
    email: "admin@vmind.in",
    role: "admin"
  };

  const token = signToken(fakeUser, "1h");
  const decoded = jwt.verify(
    token,
    process.env.JWT_SECRET || "vmind_fashion_super_secret_key_2026"
  );
  assert.equal(decoded.userId, "674000000000000000000001");
  assert.equal(decoded.email, "admin@vmind.in");
  assert.equal(decoded.role, "admin");

  const prevEnv = process.env.NODE_ENV;
  const prevSecret = process.env.JWT_SECRET;
  try {
    process.env.NODE_ENV = "production";
    process.env.JWT_SECRET = "short";
    assert.throws(() => signToken(fakeUser), /FATAL: JWT_SECRET/);
  } finally {
    process.env.NODE_ENV = prevEnv;
    if (prevSecret === undefined) delete process.env.JWT_SECRET;
    else process.env.JWT_SECRET = prevSecret;
  }
});

test("Express app sets security headers and reports database readiness on /api/health", async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  try {
    const res = await new Promise((resolve, reject) => {
      http
        .get(`http://127.0.0.1:${port}/api/health`, (r) => {
          let raw = "";
          r.on("data", (chunk) => {
            raw += chunk;
          });
          r.on("end", () => {
            resolve({ status: r.statusCode, headers: r.headers, body: JSON.parse(raw) });
          });
        })
        .on("error", reject);
    });

    assert.equal(res.headers["x-content-type-options"], "nosniff");
    assert.equal(res.headers["x-frame-options"], "DENY");
    assert.equal(res.headers["x-powered-by"], undefined);
    assert.equal(res.body.service, "v-mind-fashion-backend");
    assert.ok(res.status === 200 || res.status === 503);

    const notFound = await new Promise((resolve, reject) => {
      http
        .get(`http://127.0.0.1:${port}/api/unknown-endpoint`, (r) => {
          let raw = "";
          r.on("data", (chunk) => {
            raw += chunk;
          });
          r.on("end", () => {
            resolve({ status: r.statusCode, body: JSON.parse(raw) });
          });
        })
        .on("error", reject);
    });

    assert.equal(notFound.status, 404);
    assert.equal(notFound.body.success, false);

    const payCfg = await new Promise((resolve, reject) => {
      http
        .get(`http://127.0.0.1:${port}/api/payments/config`, (r) => {
          let raw = "";
          r.on("data", (chunk) => {
            raw += chunk;
          });
          r.on("end", () => {
            resolve({ status: r.statusCode, body: JSON.parse(raw) });
          });
        })
        .on("error", reject);
    });

    assert.equal(payCfg.status, 200);
    assert.equal(payCfg.body.success, true);
    assert.equal(payCfg.body.provider, "razorpay");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Razorpay HMAC-SHA256 payment and webhook signature verification validates authentic payloads and rejects tampering", () => {
  const secret = "rzp_test_secret_key_123456";
  const orderId = "order_Q123456789";
  const paymentId = "pay_P987654321";
  const validSig = crypto
    .createHmac("sha256", secret)
    .update(`${orderId}|${paymentId}`)
    .digest("hex");

  assert.equal(verifyRazorpaySignature(orderId, paymentId, validSig, secret), true);
  assert.equal(verifyRazorpaySignature(orderId, paymentId, "0".repeat(validSig.length), secret), false);
  assert.equal(verifyRazorpaySignature(orderId, "pay_tampered", validSig, secret), false);

  const webhookSecret = "whsec_vmind_123";
  const rawBody = JSON.stringify({ event: "payment.captured" });
  const webhookSig = crypto
    .createHmac("sha256", webhookSecret)
    .update(rawBody)
    .digest("hex");

  assert.equal(verifyRazorpayWebhookSignature(rawBody, webhookSig, webhookSecret), true);
  assert.equal(verifyRazorpayWebhookSignature('{"event":"payment.failed"}', webhookSig, webhookSecret), false);
});

test("resolveMongoConfig strictly isolates staging and production URIs and fails clearly on missing env vars", () => {
  const stagingCfg = resolveMongoConfig({
    DB_ENV: "staging",
    MONGO_URI: "mongodb+srv://prod:pass@cluster.example.net/vmind_fashion",
    MONGO_URI_STAGING: "mongodb+srv://stg:pass@cluster.example.net/vmind_fashion_staging"
  });
  assert.equal(stagingCfg.dbEnv, "staging");
  assert.equal(stagingCfg.uriEnvVar, "MONGO_URI_STAGING");
  assert.equal(stagingCfg.configuredDbName, "vmind_fashion_staging");

  const prodCfg = resolveMongoConfig({
    DB_ENV: "production",
    MONGO_URI: "mongodb+srv://prod:pass@cluster.example.net/vmind_fashion",
    MONGO_URI_STAGING: "mongodb+srv://stg:pass@cluster.example.net/vmind_fashion_staging"
  });
  assert.equal(prodCfg.dbEnv, "production");
  assert.equal(prodCfg.uriEnvVar, "MONGO_URI");
  assert.equal(prodCfg.configuredDbName, "vmind_fashion");

  assert.throws(
    () =>
      resolveMongoConfig({
        MONGO_URI: "mongodb+srv://prod:pass@cluster.example.net/vmind_fashion"
      }),
    /Missing required DB_ENV/
  );

  assert.throws(
    () =>
      resolveMongoConfig({
        DB_ENV: "staging",
        MONGO_URI: "mongodb+srv://prod:pass@cluster.example.net/vmind_fashion"
      }),
    /Missing required MONGO_URI_STAGING/
  );

  assert.throws(
    () =>
      resolveMongoConfig({
        DB_ENV: "production",
        MONGO_URI_STAGING: "mongodb+srv://stg:pass@cluster.example.net/vmind_fashion_staging"
      }),
    /Missing required MONGO_URI/
  );

  assert.throws(
    () =>
      resolveMongoConfig({
        DB_ENV: "qa",
        MONGO_URI: "mongodb+srv://prod:pass@cluster.example.net/vmind_fashion"
      }),
    /Invalid DB_ENV/
  );

  assert.throws(
    () =>
      resolveMongoConfig({
        DB_ENV: "staging",
        MONGO_URI_STAGING: "mongodb+srv://prod:pass@cluster.example.net/vmind_fashion"
      }),
    /Safety check failed/
  );
});

test("Cloudinary media endpoints enforce admin auth, validate upload rules, and sign params cleanly", async () => {
  const User = require("../models/User");
  const {
    isOwnedCloudinaryPublicId,
    validateCloudinaryAssetMetadata,
    isCloudinaryAssetReferenced,
    safeDestroyCloudinaryAsset
  } = require("../config/cloudinary");

  const origFindById = User.findById;
  const origCloudName = process.env.CLOUDINARY_CLOUD_NAME;
  const origApiKey = process.env.CLOUDINARY_API_KEY;
  const origApiSecret = process.env.CLOUDINARY_API_SECRET;

  const customerId = "674000000000000000000010";
  const adminId = "674000000000000000000011";
  const usersById = {
    [customerId]: { _id: customerId, email: "customer@vmind.in", role: "customer" },
    [adminId]: { _id: adminId, email: "admin@vmind.in", role: "admin" }
  };

  User.findById = (id) => ({
    lean: async () => usersById[String(id)] || null
  });

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  const requestJson = (method, urlPath, body = null, token = null) =>
    new Promise((resolve, reject) => {
      const payload = body ? JSON.stringify(body) : null;
      const headers = {};
      if (payload) {
        headers["Content-Type"] = "application/json";
        headers["Content-Length"] = Buffer.byteLength(payload);
      }
      if (token) headers.Authorization = `Bearer ${token}`;

      const req = http.request(
        { hostname: "127.0.0.1", port, path: urlPath, method, headers },
        (res) => {
          let raw = "";
          res.on("data", (c) => {
            raw += c;
          });
          res.on("end", () => {
            resolve({ status: res.statusCode, body: JSON.parse(raw || "{}") });
          });
        }
      );
      req.on("error", reject);
      if (payload) req.write(payload);
      req.end();
    });

  try {
    const customerToken = signToken({ _id: customerId, email: "customer@vmind.in", role: "customer" }, "1h");
    const adminToken = signToken({ _id: adminId, email: "admin@vmind.in", role: "admin" }, "1h");

    // 1. Unauthenticated access rejected
    const unauthStatus = await requestJson("GET", "/api/media/status");
    assert.equal(unauthStatus.status, 401);
    const unauthSig = await requestJson("POST", "/api/media/signature", { resourceType: "image" });
    assert.equal(unauthSig.status, 401);

    // 2. Customer role rejected (403)
    const custStatus = await requestJson("GET", "/api/media/status", null, customerToken);
    assert.equal(custStatus.status, 403);
    const custSig = await requestJson("POST", "/api/media/signature", { resourceType: "image" }, customerToken);
    assert.equal(custSig.status, 403);

    // 3. Unconfigured Cloudinary returns safe status (no secrets) and 503 on signature request
    process.env.CLOUDINARY_CLOUD_NAME = "";
    process.env.CLOUDINARY_API_KEY = "";
    process.env.CLOUDINARY_API_SECRET = "";

    const adminStatusUnconfigured = await requestJson("GET", "/api/media/status", null, adminToken);
    assert.equal(adminStatusUnconfigured.status, 200);
    assert.equal(adminStatusUnconfigured.body.configured, false);
    assert.equal(adminStatusUnconfigured.body.apiKey, undefined);
    assert.equal(adminStatusUnconfigured.body.apiSecret, undefined);

    const sigUnconfigured = await requestJson(
      "POST",
      "/api/media/signature",
      { resourceType: "image", folder: "vmind/products" },
      adminToken
    );
    assert.equal(sigUnconfigured.status, 503);

    // 4. Configured Cloudinary signs valid image & video upload requests and validates rules
    process.env.CLOUDINARY_CLOUD_NAME = "demo_cloud";
    process.env.CLOUDINARY_API_KEY = "1234567890";
    process.env.CLOUDINARY_API_SECRET = "test_secret_not_real";

    const imgSig = await requestJson(
      "POST",
      "/api/media/signature",
      { resourceType: "image", folder: "vmind/products", mimeType: "image/webp", fileSize: 512000 },
      adminToken
    );
    assert.equal(imgSig.status, 200);
    assert.equal(imgSig.body.cloudName, "demo_cloud");
    assert.equal(imgSig.body.folder, "vmind/products");
    assert.ok(imgSig.body.signature);
    assert.equal(imgSig.body.apiSecret, undefined);

    const vidSig = await requestJson(
      "POST",
      "/api/media/signature",
      { resourceType: "video", folder: "vmind/videos", mimeType: "video/mp4", fileSize: 5 * 1024 * 1024 },
      adminToken
    );
    assert.equal(vidSig.status, 200);
    assert.equal(vidSig.body.resourceType, "video");
    assert.ok(vidSig.body.signature);

    // Invalid format / folder / oversized file rejected with 400
    const badFormat = await requestJson(
      "POST",
      "/api/media/signature",
      { resourceType: "image", folder: "vmind/products", mimeType: "image/svg+xml" },
      adminToken
    );
    assert.equal(badFormat.status, 400);

    const badFolder = await requestJson(
      "POST",
      "/api/media/signature",
      { resourceType: "image", folder: "evil/folder", mimeType: "image/png" },
      adminToken
    );
    assert.equal(badFolder.status, 400);

    const oversized = await requestJson(
      "POST",
      "/api/media/signature",
      { resourceType: "image", folder: "vmind/products", mimeType: "image/jpeg", fileSize: 20 * 1024 * 1024 },
      adminToken
    );
    assert.equal(oversized.status, 400);

    // 5. Asset metadata validation
    const validRes = await requestJson(
      "POST",
      "/api/media/validate",
      {
        secureUrl: "https://res.cloudinary.com/demo_cloud/image/upload/v1/vmind/products/tee.webp",
        publicId: "vmind/products/tee",
        resourceType: "image",
        format: "webp"
      },
      adminToken
    );
    assert.equal(validRes.status, 200);
    assert.equal(validRes.body.asset.publicId, "vmind/products/tee");

    const spoofedRes = await requestJson(
      "POST",
      "/api/media/validate",
      {
        secureUrl: "https://evil.example.com/tee.webp",
        publicId: "vmind/products/tee"
      },
      adminToken
    );
    assert.equal(spoofedRes.status, 400);

    // 6. Safety guards prevent deleting local assets, unowned IDs, or assets still referenced
    assert.equal(isOwnedCloudinaryPublicId("/products/sku-01/image_1.jpg"), false);
    assert.equal(isOwnedCloudinaryPublicId("vmind/products/tee_01"), true);
    assert.doesNotThrow(() =>
      validateCloudinaryAssetMetadata({ url: "/products/sku-01/image_1.jpg", publicId: "" })
    );

    const localSkip = await safeDestroyCloudinaryAsset("/products/sku-01/image_1.jpg");
    assert.equal(localSkip.skipped, true);
    assert.equal(localSkip.reason, "not_managed_cloudinary_asset");

    const mockProductModel = {
      findOne: () => ({ select: () => ({ lean: async () => ({ id: "sku-99" }) }) })
    };
    const mockStoreConfigModel = {
      find: () => ({ select: () => ({ lean: async () => [] }) })
    };
    const stillReferenced = await isCloudinaryAssetReferenced("vmind/products/shared_img", {
      ProductModel: mockProductModel,
      StoreConfigModel: mockStoreConfigModel
    });
    assert.equal(stillReferenced, true);

    const skipReferencedDelete = await safeDestroyCloudinaryAsset("vmind/products/shared_img", {
      ProductModel: mockProductModel,
      StoreConfigModel: mockStoreConfigModel
    });
    assert.equal(skipReferencedDelete.deleted, false);
    assert.equal(skipReferencedDelete.skipped, true);
    assert.equal(skipReferencedDelete.reason, "asset_still_referenced");
  } finally {
    User.findById = origFindById;
    if (origCloudName === undefined) delete process.env.CLOUDINARY_CLOUD_NAME;
    else process.env.CLOUDINARY_CLOUD_NAME = origCloudName;
    if (origApiKey === undefined) delete process.env.CLOUDINARY_API_KEY;
    else process.env.CLOUDINARY_API_KEY = origApiKey;
    if (origApiSecret === undefined) delete process.env.CLOUDINARY_API_SECRET;
    else process.env.CLOUDINARY_API_SECRET = origApiSecret;
    await new Promise((resolve) => server.close(resolve));
  }
});

test("optimizeMediaUrl injects f_auto,q_auto for Cloudinary URLs while leaving local assets untouched", async () => {
  const { optimizeMediaUrl } = await import("../../frontend/src/utils/media.js");

  assert.equal(
    optimizeMediaUrl("/products/sku-01/image_1.jpg"),
    "/products/sku-01/image_1.jpg"
  );
  assert.equal(
    optimizeMediaUrl("https://res.cloudinary.com/dclmrpuiq/image/upload/v1795/vmind/products/tee.jpg"),
    "https://res.cloudinary.com/dclmrpuiq/image/upload/f_auto,q_auto/v1795/vmind/products/tee.jpg"
  );
  assert.equal(
    optimizeMediaUrl("https://res.cloudinary.com/dclmrpuiq/image/upload/f_auto,q_auto/v1795/vmind/products/tee.jpg"),
    "https://res.cloudinary.com/dclmrpuiq/image/upload/f_auto,q_auto/v1795/vmind/products/tee.jpg"
  );
  assert.equal(
    optimizeMediaUrl("https://res.cloudinary.com/dclmrpuiq/image/upload/v1795/vmind/products/tee.jpg", { width: 800 }),
    "https://res.cloudinary.com/dclmrpuiq/image/upload/f_auto,q_auto,w_800/v1795/vmind/products/tee.jpg"
  );
});

test("Shiprocket integration: auth caching/401 refresh, serviceability, order booking guards, tracking, and idempotent webhooks", async () => {
  const User = require("../models/User");
  const Order = require("../models/Order");
  const Product = require("../models/Product");
  const StoreConfig = require("../models/StoreConfig");
  const { resetTokenCache, mapShiprocketStatus } = require("../config/shiprocket");

  const origFindUser = User.findById;
  const origFindConfig = StoreConfig.findOne;
  const origFindProducts = Product.find;
  const origFindOrder = Order.findOne;
  const origLockOrder = Order.findOneAndUpdate;
  const origFetch = globalThis.fetch;

  const savedEnv = {
    SHIPROCKET_ENABLED: process.env.SHIPROCKET_ENABLED,
    SHIPROCKET_EMAIL: process.env.SHIPROCKET_EMAIL,
    SHIPROCKET_PASSWORD: process.env.SHIPROCKET_PASSWORD,
    SHIPROCKET_PICKUP_LOCATION: process.env.SHIPROCKET_PICKUP_LOCATION,
    SHIPROCKET_PICKUP_PINCODE: process.env.SHIPROCKET_PICKUP_PINCODE,
    SHIPROCKET_WEBHOOK_TOKEN: process.env.SHIPROCKET_WEBHOOK_TOKEN
  };

  const customerId = "674000000000000000000020";
  const adminId = "674000000000000000000021";
  User.findById = (id) => ({
    lean: async () =>
      String(id) === adminId
        ? { _id: adminId, email: "admin@vmind.in", role: "admin" }
        : String(id) === customerId
        ? { _id: customerId, email: "customer@vmind.in", role: "customer" }
        : null
  });

  let mockStoreConfig = {
    pickupLocation: "Primary",
    pickupPincode: "302012",
    defaultParcelWeightKg: null,
    defaultLengthCm: null,
    defaultBreadthCm: null,
    defaultHeightCm: null
  };
  StoreConfig.findOne = () => ({
    lean: async () => ({ key: "store_settings", data: mockStoreConfig })
  });

  let mockProducts = [{ id: "sku-01", shippingWeightKg: null, packageLengthCm: null, packageBreadthCm: null, packageHeightCm: null }];
  Product.find = () => ({
    select: () => ({ lean: async () => mockProducts })
  });

  let mockOrder = null;
  const makeSaveableOrder = (data) => {
    const doc = {
      ...data,
      toObject() {
        const clone = { ...this };
        delete clone.toObject;
        delete clone.save;
        return clone;
      },
      async save() {
        mockOrder = doc;
        return doc;
      }
    };
    return doc;
  };
  Order.findOne = (query) => {
    const qStr = JSON.stringify(query || {});
    const matches =
      mockOrder &&
      (qStr.includes(mockOrder.id) ||
        (mockOrder.awb && qStr.includes(mockOrder.awb)) ||
        (mockOrder.shiprocket?.awb && qStr.includes(mockOrder.shiprocket.awb)) ||
        (mockOrder.shiprocket?.orderId && qStr.includes(String(mockOrder.shiprocket.orderId))));
    const resDoc = matches ? mockOrder : null;
    if (resDoc && typeof resDoc.toObject === "function") {
      resDoc.lean = async () => resDoc.toObject();
    }
    return Promise.resolve(resDoc);
  };
  Order.findOneAndUpdate = async (filter, update) => {
    if (!mockOrder || filter.id !== mockOrder.id) return null;
    mockOrder.shiprocket = mockOrder.shiprocket || {};
    if (filter["shiprocket.bookingLockKey"] !== undefined) {
      if (mockOrder.shiprocket.bookingLockKey !== filter["shiprocket.bookingLockKey"]) return null;
    } else if (mockOrder.shiprocket.bookingLockKey) {
      return null;
    }
    if (filter.$and) {
      const sr = mockOrder.shiprocket;
      if (sr.pendingOperation) return null;
      if (["in_progress", "ambiguous_timeout", "local_save_failed"].includes(sr.operationState)) return null;
    }
    for (const [k, v] of Object.entries(update?.$set || {})) {
      if (k.startsWith("shiprocket.")) {
        mockOrder.shiprocket[k.slice("shiprocket.".length)] = v;
      } else {
        mockOrder[k] = v;
      }
    }
    for (const [k, spec] of Object.entries(update?.$push || {})) {
      const each = Array.isArray(spec?.$each) ? spec.$each : [spec];
      if (k.startsWith("shiprocket.")) {
        const field = k.slice("shiprocket.".length);
        const cur = Array.isArray(mockOrder.shiprocket[field]) ? mockOrder.shiprocket[field] : [];
        let nextArr = [...cur, ...each];
        if (typeof spec?.$slice === "number" && spec.$slice < 0) nextArr = nextArr.slice(spec.$slice);
        mockOrder.shiprocket[field] = nextArr;
      }
    }
    return mockOrder;
  };

  let srAuthCount = 0;
  let srCreateCount = 0;
  let forceNextAuth401 = false;
  let forceServiceabilityEmpty = false;
  let forceCreateTimeoutReconcile = false;

  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    if (!u.startsWith("https://apiv2.shiprocket.in/v1/external")) {
      return origFetch(url, init);
    }

    const mkJsonRes = (status, payload) => ({
      ok: status >= 200 && status < 300,
      status,
      json: async () => payload
    });

    if (u.endsWith("/auth/login")) {
      srAuthCount += 1;
      return mkJsonRes(200, { token: `sr_mock_token_${srAuthCount}` });
    }

    if (forceNextAuth401) {
      forceNextAuth401 = false;
      return mkJsonRes(401, { message: "Token expired" });
    }

    if (u.includes("/courier/serviceability/")) {
      if (forceServiceabilityEmpty) {
        return mkJsonRes(200, { data: { available_courier_companies: [] } });
      }
      const urlObj = new URL(u);
      const isCod = urlObj.searchParams.get("cod") === "1";
      return mkJsonRes(200, {
        data: {
          recommended_courier_company_id: 44,
          available_courier_companies: [
            {
              courier_company_id: 44,
              courier_name: "BlueDart Surface",
              rate: isCod ? 95 : 68,
              freight_charge: 68,
              cod_charges: isCod ? 27 : 0,
              etd: "2026-12-31",
              estimated_delivery_days: "3",
              cod: 1,
              rating: 4.7
            }
          ]
        }
      });
    }

    if (u.endsWith("/orders/create/adhoc")) {
      srCreateCount += 1;
      if (forceCreateTimeoutReconcile) {
        forceCreateTimeoutReconcile = false;
        const err = new Error("aborted");
        err.name = "AbortError";
        throw err;
      }
      return mkJsonRes(200, { order_id: 990011, shipment_id: 880022, status: "NEW" });
    }

    if (u.includes("/orders?search=")) {
      return mkJsonRes(200, {
        data: [
          {
            id: 990011,
            channel_order_id: mockOrder?.id || "VM-700001",
            status: "NEW",
            shipments: [{ id: 880022, awb: "" }]
          }
        ]
      });
    }

    if (u.endsWith("/courier/assign/awb")) {
      return mkJsonRes(200, {
        response: {
          data: {
            awb_code: "SRTESTAWB001",
            courier_company_id: 44,
            courier_name: "BlueDart Surface"
          }
        }
      });
    }

    if (u.endsWith("/courier/generate/pickup")) {
      return mkJsonRes(200, {
        pickup_status: 1,
        response: { pickup_token_number: "PK-5511", pickup_scheduled_date: "2026-12-29" }
      });
    }

    if (u.endsWith("/courier/generate/label")) {
      return mkJsonRes(200, { label_created: 1, label_url: "https://sr.mock/label.pdf" });
    }

    if (u.endsWith("/manifests/generate")) {
      return mkJsonRes(200, { status: 1, manifest_url: "https://sr.mock/manifest.pdf" });
    }

    if (u.includes("/courier/track/awb/")) {
      return mkJsonRes(200, {
        tracking_data: {
          shipment_status: 6,
          etd: "2026-12-31 18:00:00",
          shipment_track: [{ courier_name: "BlueDart Surface", current_status: "In Transit" }],
          shipment_track_activities: [
            { date: "2026-12-28 11:00", status: "In Transit", activity: "Dispatched from Jaipur Hub", location: "Jaipur, RJ", "sr-status": "6" }
          ]
        }
      });
    }

    if (u.endsWith("/orders/cancel")) {
      return mkJsonRes(200, { message: "Cancelled" });
    }

    return mkJsonRes(404, { message: "Unhandled mock Shiprocket route" });
  };

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  const callLocal = (method, urlPath, body = null, headers = {}) =>
    new Promise((resolve, reject) => {
      const payload = body !== null ? JSON.stringify(body) : null;
      const reqHeaders = { ...headers };
      if (payload !== null) {
        reqHeaders["Content-Type"] = "application/json";
        reqHeaders["Content-Length"] = Buffer.byteLength(payload);
      }
      const req = http.request({ hostname: "127.0.0.1", port, path: urlPath, method, headers: reqHeaders }, (res) => {
        let raw = "";
        res.on("data", (c) => (raw += c));
        res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw || "{}") }));
      });
      req.on("error", reject);
      if (payload !== null) req.write(payload);
      req.end();
    });

  try {
    resetTokenCache();
    process.env.SHIPROCKET_ENABLED = "true";
    process.env.SHIPROCKET_EMAIL = "api-test@vmind.in";
    process.env.SHIPROCKET_PASSWORD = "sr_test_password";
    process.env.SHIPROCKET_PICKUP_LOCATION = "Primary";
    process.env.SHIPROCKET_PICKUP_PINCODE = "302012";
    process.env.SHIPROCKET_WEBHOOK_TOKEN = "sr_webhook_secret_token";

    const adminToken = signToken({ _id: adminId, email: "admin@vmind.in", role: "admin" }, "1h");
    const customerToken = signToken({ _id: customerId, email: "customer@vmind.in", role: "customer" }, "1h");

    // Auth guards
    const unauthStatus = await callLocal("GET", "/api/shipping/status");
    assert.equal(unauthStatus.status, 401);
    const custStatus = await callLocal("GET", "/api/shipping/status", null, { Authorization: `Bearer ${customerToken}` });
    assert.equal(custStatus.status, 403);
    const adminStatus = await callLocal("GET", "/api/shipping/status", null, { Authorization: `Bearer ${adminToken}` });
    assert.equal(adminStatus.status, 200);
    assert.equal(adminStatus.body.active, true);
    assert.equal(adminStatus.body.password, undefined);
    assert.equal(adminStatus.body.email, undefined);

    // Invalid PIN rejected before calling Shiprocket
    const badPin = await callLocal("POST", "/api/shipping/serviceability", { deliveryPincode: "01234", items: [{ productId: "sku-01", qty: 1 }] });
    assert.equal(badPin.status, 400);

    // Missing product/parcel weight rejected cleanly (never invented)
    const missingWeight = await callLocal("POST", "/api/shipping/serviceability", {
      deliveryPincode: "110001",
      items: [{ productId: "sku-01", qty: 1 }]
    });
    assert.equal(missingWeight.status, 400);

    // Valid prepaid & COD serviceability check + token caching & 401 refresh
    mockProducts = [{ id: "sku-01", shippingWeightKg: 0.45, packageLengthCm: 30, packageBreadthCm: 24, packageHeightCm: 4 }];
    const srvPrepaid = await callLocal("POST", "/api/shipping/serviceability", {
      deliveryPincode: "110001",
      cod: 0,
      items: [{ productId: "sku-01", qty: 2 }]
    });
    assert.equal(srvPrepaid.status, 200);
    assert.equal(srvPrepaid.body.serviceable, true);
    assert.equal(srvPrepaid.body.actualBestCourierCharge, 68);
    assert.equal(srAuthCount, 1);

    forceNextAuth401 = true;
    const srvCod = await callLocal("POST", "/api/shipping/serviceability", {
      deliveryPincode: "110001",
      cod: 1,
      items: [{ productId: "sku-01", qty: 1 }]
    });
    assert.equal(srvCod.status, 200);
    assert.equal(srvCod.body.actualBestCourierCharge, 95);
    assert.equal(srAuthCount, 2); // Auto re-authenticated after 401

    forceServiceabilityEmpty = true;
    const srvUnserv = await callLocal("POST", "/api/shipping/serviceability", {
      deliveryPincode: "799999",
      cod: 0,
      items: [{ productId: "sku-01", qty: 1 }]
    });
    assert.equal(srvUnserv.status, 200);
    assert.equal(srvUnserv.body.serviceable, false);
    forceServiceabilityEmpty = false;

    // Booking validations: block unpaid prepaid, missing dims, and invalid PIN
    mockOrder = makeSaveableOrder({
      id: "VM-700001",
      customer: "Test Buyer",
      email: "buyer@example.com",
      phone: "9876543210",
      city: "Jaipur, Rajasthan",
      state: "Rajasthan",
      pincode: "302012",
      address: "12 MI Road",
      items: [{ productId: "sku-01", name: "Test Tee", size: "L", qty: 1, price: 1499 }],
      subtotal: 1499,
      shipping: 0,
      total: 1499,
      paymentMethod: "razorpay",
      paymentStatus: "Pending",
      status: "Processing",
      shipmentStatus: "Not Created",
      awb: "",
      shiprocket: { bookingLockKey: "" }
    });

    const unpaidCreate = await callLocal("POST", "/api/shipping/orders/VM-700001/create", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(unpaidCreate.status, 400);

    // Mark paid + remove dims temporarily to ensure missing dims fail 400
    mockOrder.paymentStatus = "Paid";
    mockProducts = [{ id: "sku-01", shippingWeightKg: null, packageLengthCm: null, packageBreadthCm: null, packageHeightCm: null }];
    const noDimsCreate = await callLocal("POST", "/api/shipping/orders/VM-700001/create", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(noDimsCreate.status, 400);
    assert.deepEqual(noDimsCreate.body.missingFields, ["weightKg", "lengthCm", "breadthCm", "heightCm"]);

    // Restore product metrics & simulate timeout reconciliation without creating duplicate orders
    mockProducts = [{ id: "sku-01", shippingWeightKg: 0.45, packageLengthCm: 30, packageBreadthCm: 24, packageHeightCm: 4 }];
    forceCreateTimeoutReconcile = true;
    const reconciledCreate = await callLocal("POST", "/api/shipping/orders/VM-700001/create", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(reconciledCreate.status, 201);
    assert.equal(reconciledCreate.body.reconciled, true);
    assert.equal(reconciledCreate.body.order.shiprocket.orderId, 990011);
    assert.equal(reconciledCreate.body.order.shipmentStatus, "Created");
    assert.equal(reconciledCreate.body.order.status, "Processing"); // Must not mark Shipped on creation
    assert.equal(reconciledCreate.body.order.paymentStatus, "Paid");

    // Duplicate create protection
    const prevCreateCount = srCreateCount;
    const dupCreate = await callLocal("POST", "/api/shipping/orders/VM-700001/create", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(dupCreate.status, 200);
    assert.equal(dupCreate.body.idempotent, true);
    assert.equal(srCreateCount, prevCreateCount);

    // Assign AWB -> Pickup -> Label -> Manifest -> Track
    const awbRes = await callLocal("POST", "/api/shipping/orders/VM-700001/assign-awb", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(awbRes.status, 200);
    assert.equal(awbRes.body.order.awb, "SRTESTAWB001");
    assert.equal(awbRes.body.order.shipmentStatus, "AWB Assigned");

    const pickupRes = await callLocal("POST", "/api/shipping/orders/VM-700001/pickup", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(pickupRes.status, 200);
    assert.equal(pickupRes.body.order.shipmentStatus, "Pickup Scheduled");

    const labelRes = await callLocal("POST", "/api/shipping/orders/VM-700001/label", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(labelRes.status, 200);
    assert.equal(labelRes.body.labelUrl, "https://sr.mock/label.pdf");

    const manifestRes = await callLocal("POST", "/api/shipping/orders/VM-700001/manifest", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(manifestRes.status, 200);
    assert.equal(manifestRes.body.manifestUrl, "https://sr.mock/manifest.pdf");

    // Public unauthenticated tracking returns permitted status without triggering external Shiprocket sync
    const prevTrackRes = await callLocal("GET", "/api/orders/track/VM-700001");
    assert.equal(prevTrackRes.status, 200);
    assert.equal(prevTrackRes.body.tracking.awb, "SRTESTAWB001");
    assert.equal(prevTrackRes.body.tracking.shipmentStatus, "Pickup Scheduled");
    assert.equal(prevTrackRes.body.tracking.detailsRestricted, true);

    // Authorized tracking (with signed trackingToken) syncs live AWB & events cleanly
    const { signOrderTrackingToken } = require("../utils/orderHelper");
    const pubTrack = await callLocal(
      "GET",
      "/api/orders/track/VM-700001",
      null,
      { "X-Tracking-Token": signOrderTrackingToken(mockOrder) }
    );
    assert.equal(pubTrack.status, 200);
    assert.equal(pubTrack.body.tracking.awb, "SRTESTAWB001");
    assert.equal(pubTrack.body.tracking.shipmentStatus, "In Transit");
    assert.equal(pubTrack.body.tracking.trackingEvents.length, 1);

    // Webhook security & deduplication
    const badWebhook = await callLocal("POST", "/api/shipping/webhook", { awb: "SRTESTAWB001", current_status: "Delivered" }, { "x-api-key": "wrong" });
    assert.equal(badWebhook.status, 401);

    const whPayload = {
      awb: "SRTESTAWB001",
      sr_order_id: 990011,
      order_id: "VM-700001",
      current_status: "Delivered",
      shipment_status_id: 7,
      current_timestamp: "2026-12-31 15:00:00",
      courier_name: "BlueDart Surface"
    };
    const whOk = await callLocal("POST", "/api/shipping/webhook", whPayload, { "x-api-key": "sr_webhook_secret_token" });
    assert.equal(whOk.status, 200);
    assert.equal(whOk.body.shipmentStatus, "Delivered");
    assert.equal(mockOrder.paymentStatus, "Paid"); // Payment status preserved

    const whDup = await callLocal("POST", "/api/shipping/webhook", whPayload, { "x-api-key": "sr_webhook_secret_token" });
    assert.equal(whDup.status, 200);
    assert.equal(whDup.body.duplicate, true);

    // Status mapping checks
    assert.equal(mapShiprocketStatus("Out For Delivery", 17), "Out for Delivery");
    assert.equal(mapShiprocketStatus("RTO Initiated", 9), "Delivery Exception");
    assert.equal(mapShiprocketStatus("Cancelled", 8), "Cancelled");
  } finally {
    User.findById = origFindUser;
    StoreConfig.findOne = origFindConfig;
    Product.find = origFindProducts;
    Order.findOne = origFindOrder;
    Order.findOneAndUpdate = origLockOrder;
    globalThis.fetch = origFetch;
    resetTokenCache();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((resolve) => server.close(resolve));
  }
});

test("idempotencyGuard blocks concurrent double-clicks (409), replays completed mutations, and releases lock on failures", async () => {
  const { idempotencyGuard, clearIdempotencyStore } = require("../middleware/idempotency");
  clearIdempotencyStore();

  const guard = idempotencyGuard({ scope: "test_checkout", ttlMs: 60000 });
  const otherScopeGuard = idempotencyGuard({ scope: "test_independent", ttlMs: 60000 });

  const makeMockRes = () => {
    let statusCode = 200;
    let payload = null;
    return {
      statusCode: 200,
      headersSent: false,
      on() {},
      status(code) {
        statusCode = code;
        this.statusCode = code;
        return this;
      },
      json(body) {
        payload = body;
        this.headersSent = true;
        return { statusCode, body };
      },
      get result() {
        return { statusCode, body: payload };
      }
    };
  };

  let executionCount = 0;
  let nextAllowed = true;
  const req1 = { method: "POST", ip: "127.0.0.1", headers: { "x-idempotency-key": "idem_order_1" }, body: {} };
  const res1 = makeMockRes();

  // Start first request (stays in-flight before calling res1.json)
  guard(req1, res1, () => {
    executionCount += 1;
  });
  assert.equal(executionCount, 1);

  // Concurrent duplicate click with same key rejected with 409 DUPLICATE_IN_FLIGHT
  const reqDupInFlight = { method: "POST", ip: "127.0.0.1", headers: { "x-idempotency-key": "idem_order_1" }, body: {} };
  const resDupInFlight = makeMockRes();
  guard(reqDupInFlight, resDupInFlight, () => {
    executionCount += 1;
  });
  assert.equal(executionCount, 1);
  assert.equal(resDupInFlight.result.statusCode, 409);
  assert.equal(resDupInFlight.result.body.code, "DUPLICATE_IN_FLIGHT");

  // Independent operation on another scope stays unblocked while first is in-flight
  const reqOther = { method: "POST", ip: "127.0.0.1", headers: { "x-idempotency-key": "idem_other_1" }, body: {} };
  const resOther = makeMockRes();
  otherScopeGuard(reqOther, resOther, () => {
    nextAllowed = true;
    resOther.status(200).json({ success: true });
  });
  assert.equal(nextAllowed, true);
  assert.equal(resOther.result.statusCode, 200);

  // Complete first request with 201
  res1.status(201).json({ success: true, orderId: "VM-999001" });

  // Retry after completion replays cached response without re-running handler
  const reqRetry = { method: "POST", ip: "127.0.0.1", headers: { "x-idempotency-key": "idem_order_1" }, body: {} };
  const resRetry = makeMockRes();
  guard(reqRetry, resRetry, () => {
    executionCount += 1;
  });
  assert.equal(executionCount, 1);
  assert.equal(resRetry.result.statusCode, 201);
  assert.equal(resRetry.result.body.idempotent, true);
  assert.equal(resRetry.result.body.orderId, "VM-999001");

  // Failed request (400/500) releases key so user can fix error and retry safely
  const reqFail = { method: "POST", ip: "127.0.0.1", headers: { "x-idempotency-key": "idem_fail_retry" }, body: {} };
  const resFail = makeMockRes();
  guard(reqFail, resFail, () => {
    resFail.status(400).json({ success: false, message: "Validation failed" });
  });

  let retriedAfterError = false;
  const reqRetryAfterError = { method: "POST", ip: "127.0.0.1", headers: { "x-idempotency-key": "idem_fail_retry" }, body: {} };
  const resRetryAfterError = makeMockRes();
  guard(reqRetryAfterError, resRetryAfterError, () => {
    retriedAfterError = true;
    resRetryAfterError.status(201).json({ success: true });
  });
  assert.equal(retriedAfterError, true);
  assert.equal(resRetryAfterError.result.statusCode, 201);
  clearIdempotencyStore();
});

test("MongoDB schema uniqueness & restart-safe DB idempotency prevent duplicate orders, products, and coupons", async () => {
  const Order = require("../models/Order");
  const Product = require("../models/Product");
  const Coupon = require("../models/Coupon");
  const User = require("../models/User");
  const { finalizeVerifiedOrder } = require("../utils/orderHelper");
  const { clearIdempotencyStore } = require("../middleware/idempotency");

  // 1. Verify partial unique index exists on Order.razorpayPaymentId and unique sparse on Order.idempotencyKey
  const orderIndexes = Order.schema.indexes();
  const hasPayUnique = orderIndexes.some(
    ([fields, opts]) => fields.razorpayPaymentId === 1 && opts.unique === true && Boolean(opts.partialFilterExpression)
  );
  assert.equal(hasPayUnique, true);

  const productPaths = Product.schema.path("idempotencyKey");
  assert.equal(productPaths.options.unique, true);
  assert.equal(productPaths.options.sparse, true);

  const couponPaths = Coupon.schema.path("idempotencyKey");
  assert.equal(couponPaths.options.unique, true);
  assert.equal(couponPaths.options.sparse, true);

  // 2. Verify finalizeVerifiedOrder rolls back atomic stock deduction and returns winner if E11000 occurs on race
  const origProdFindOne = Product.findOne;
  const origProdFindOneAndUpdate = Product.findOneAndUpdate;
  const origProdUpdateOne = Product.updateOne;
  const origCouponFindOne = Coupon.findOne;
  const origOrderFindOne = Order.findOne;
  const origOrderCreate = Order.create;

  const prodDoc = {
    id: "sku-race",
    name: "Race Tee",
    price: 1200,
    primaryImage: "/products/sku-01/image_1.jpg",
    stock: 5
  };

  let existingOrderReturn = null;
  Product.findOne = async () => prodDoc;
  Product.findOneAndUpdate = async (filter, update) => {
    if (filter.id === prodDoc.id && (!filter.stock || prodDoc.stock >= filter.stock.$gte)) {
      prodDoc.stock += update.$inc.stock;
      return { ...prodDoc };
    }
    return null;
  };
  Product.updateOne = async (filter, update) => {
    if (filter.id === prodDoc.id && update?.$inc?.stock !== undefined) {
      prodDoc.stock += update.$inc.stock;
    }
    return { modifiedCount: 1 };
  };
  Coupon.findOne = async () => null;
  Order.findOne = () => ({
    lean: async () => existingOrderReturn
  });
  Order.create = async () => {
    existingOrderReturn = { id: "VM-WINNER", razorpayPaymentId: "pay_race_123", idempotencyKey: "idem_race_1" };
    const dupErr = new Error("E11000 duplicate key");
    dupErr.code = 11000;
    throw dupErr;
  };

  try {
    const winner = await finalizeVerifiedOrder({
      customer: "Race Buyer",
      email: "race@example.com",
      address: "10 Road",
      city: "Jaipur",
      items: [{ productId: "sku-race", qty: 2, price: 1200 }],
      razorpayPaymentId: "pay_race_123",
      idempotencyKey: "idem_race_1"
    });
    assert.equal(winner.id, "VM-WINNER");
    assert.equal(prodDoc.stock, 5); // Stock rolled back cleanly after losing E11000 race
  } finally {
    Product.findOne = origProdFindOne;
    Product.findOneAndUpdate = origProdFindOneAndUpdate;
    Product.updateOne = origProdUpdateOne;
    Coupon.findOne = origCouponFindOne;
    Order.findOne = origOrderFindOne;
    Order.create = origOrderCreate;
  }

  // 3. Simulate server restart (clearIdempotencyStore) + retry on POST /api/products and POST /api/coupons
  const origUserFind = User.findById;
  const origProdCount = Product.countDocuments;
  const origProdCreate = Product.create;
  const origCouponCreate = Coupon.create;
  const adminId = "674000000000000000000099";
  User.findById = (id) => ({
    lean: async () => (String(id) === adminId ? { _id: adminId, email: "admin@vmind.in", role: "admin" } : null)
  });

  const savedProductsByIdem = new Map();
  let dbProductInsertCount = 0;
  Product.findOne = (q) => ({
    lean: async () => (q?.idempotencyKey ? savedProductsByIdem.get(q.idempotencyKey) || null : null)
  });
  Product.countDocuments = async () => 12;
  Product.create = async (doc) => {
    dbProductInsertCount += 1;
    const saved = { ...doc, _id: "p1" };
    if (doc.idempotencyKey) savedProductsByIdem.set(doc.idempotencyKey, saved);
    return { toObject: () => saved };
  };

  const savedCoupons = new Map();
  let dbCouponInsertCount = 0;
  Coupon.findOne = (q) => ({
    lean: async () => {
      if (q?.idempotencyKey) return savedCoupons.get(`k:${q.idempotencyKey}`) || null;
      if (q?.code) return savedCoupons.get(`c:${q.code}`) || null;
      return null;
    }
  });
  Coupon.create = async (doc) => {
    dbCouponInsertCount += 1;
    const saved = { ...doc, _id: "c1" };
    savedCoupons.set(`c:${doc.code}`, saved);
    if (doc.idempotencyKey) savedCoupons.set(`k:${doc.idempotencyKey}`, saved);
    return { toObject: () => saved };
  };

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const callJson = (urlPath, body, headers = {}) =>
    new Promise((resolve, reject) => {
      const payload = JSON.stringify(body);
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: urlPath,
          method: "POST",
          headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload), ...headers }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => (raw += c));
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw || "{}") }));
        }
      );
      req.on("error", reject);
      req.write(payload);
      req.end();
    });

  try {
    clearIdempotencyStore();
    const adminToken = signToken({ _id: adminId, email: "admin@vmind.in", role: "admin" }, "1h");

    // Product create -> simulated server restart (clearIdempotencyStore) -> retry with same key returns existing product
    const p1 = await callJson(
      "/api/products",
      { name: "Hardened Tee", price: 1499 },
      { Authorization: `Bearer ${adminToken}`, "X-Idempotency-Key": "prod_restart_key" }
    );
    assert.equal(p1.status, 201);
    assert.equal(dbProductInsertCount, 1);

    clearIdempotencyStore(); // Simulates server restart losing in-memory cache
    const pRetryAfterRestart = await callJson(
      "/api/products",
      { name: "Hardened Tee", price: 1499 },
      { Authorization: `Bearer ${adminToken}`, "X-Idempotency-Key": "prod_restart_key" }
    );
    assert.equal(pRetryAfterRestart.status, 200);
    assert.equal(pRetryAfterRestart.body.idempotent, true);
    assert.equal(dbProductInsertCount, 1);

    // Coupon create -> simulated server restart -> retry with same key returns existing coupon instead of 409/duplicate
    const c1 = await callJson(
      "/api/coupons",
      { code: "RESTART15", discount: 15 },
      { Authorization: `Bearer ${adminToken}`, "X-Idempotency-Key": "coupon_restart_key" }
    );
    assert.equal(c1.status, 201);
    assert.equal(dbCouponInsertCount, 1);

    clearIdempotencyStore();
    const cRetryAfterRestart = await callJson(
      "/api/coupons",
      { code: "RESTART15", discount: 15 },
      { Authorization: `Bearer ${adminToken}`, "X-Idempotency-Key": "coupon_restart_key" }
    );
    assert.equal(cRetryAfterRestart.status, 200);
    assert.equal(cRetryAfterRestart.body.idempotent, true);
    assert.equal(dbCouponInsertCount, 1);
  } finally {
    User.findById = origUserFind;
    Product.findOne = origProdFindOne;
    Product.countDocuments = origProdCount;
    Product.create = origProdCreate;
    Coupon.findOne = origCouponFindOne;
    Coupon.create = origCouponCreate;
    clearIdempotencyStore();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Security & Concurrency: rejects unverified Paid orders, blocks demo verify in production, enforces atomic stock/coupon limits & cancel restocking, and returns 409 on duplicate register", async () => {
  const User = require("../models/User");
  const Product = require("../models/Product");
  const Coupon = require("../models/Coupon");
  const Order = require("../models/Order");
  const CheckoutIntent = require("../models/CheckoutIntent");
  const RollbackFailure = require("../models/RollbackFailure");
  const paymentRouter = require("../routes/paymentRoutes");
  const { clearIdempotencyStore } = require("../middleware/idempotency");

  const orig = {
    userFindById: User.findById,
    userFindOne: User.findOne,
    userCreate: User.create,
    prodFindOne: Product.findOne,
    prodFindOneAndUpdate: Product.findOneAndUpdate,
    prodUpdateOne: Product.updateOne,
    couponFindOne: Coupon.findOne,
    couponFindOneAndUpdate: Coupon.findOneAndUpdate,
    couponUpdateOne: Coupon.updateOne,
    orderFindOne: Order.findOne,
    orderFindOneAndUpdate: Order.findOneAndUpdate,
    orderUpdateOne: Order.updateOne,
    orderCreate: Order.create,
    intentCreate: CheckoutIntent.create,
    intentFindOne: CheckoutIntent.findOne,
    intentUpdateOne: CheckoutIntent.updateOne,
    rollbackCreate: RollbackFailure.create
  };

  const savedEnv = {
    NODE_ENV: process.env.NODE_ENV,
    JWT_SECRET: process.env.JWT_SECRET,
    RAZORPAY_KEY_ID: process.env.RAZORPAY_KEY_ID,
    RAZORPAY_KEY_SECRET: process.env.RAZORPAY_KEY_SECRET
  };

  const custId = "674000000000000000000010";
  const adminId = "674000000000000000000011";
  const otherId = "674000000000000000000012";

  // Atomic in-memory DB state simulating MongoDB conditional findOneAndUpdate semantics
  const prodStore = new Map([
    ["sku-last", { id: "sku-last", name: "Limited Drop Hoodie", price: 2999, stock: 1 }],
    ["sku-multi-1", { id: "sku-multi-1", name: "Multi Item 1", price: 1499, stock: 3 }],
    ["sku-multi-2", { id: "sku-multi-2", name: "Multi Item 2", price: 1999, stock: 0 }],
    ["sku-cancel", { id: "sku-cancel", name: "Cancel Test Tee", price: 1499, stock: 5 }]
  ]);
  const couponStore = new Map([
    ["ONEUSE", { code: "ONEUSE", discount: 10, type: "percentage", uses: 0, maxUses: 1, status: "Active" }]
  ]);
  const orderStore = new Map();
  const intentStore = new Map();

  const usersById = new Map([
    [custId, { _id: custId, email: "buyer@vmind.in", role: "customer", name: "Buyer" }],
    [otherId, { _id: otherId, email: "other@vmind.in", role: "customer", name: "Other" }],
    [adminId, { _id: adminId, email: "admin@vmind.in", role: "admin", name: "Admin" }]
  ]);
  User.findById = (id) => ({
    lean: async () => usersById.get(String(id)) || null,
    select: async () => usersById.get(String(id)) || null
  });
  User.findOne = async () => null;
  User.create = async () => {
    const dupErr = new Error("E11000 duplicate key error collection: users index: email_1");
    dupErr.code = 11000;
    throw dupErr;
  };

  Product.findOne = async (q) => prodStore.get(q.id) || null;
  Product.findOneAndUpdate = async (filter, update) => {
    const p = prodStore.get(filter.id);
    if (!p) return null;
    if (filter.stock && typeof filter.stock.$gte === "number" && p.stock < filter.stock.$gte) {
      return null;
    }
    if (update?.$inc?.stock !== undefined) {
      p.stock += update.$inc.stock;
    }
    return { ...p };
  };
  Product.updateOne = async (filter, update) => {
    const p = prodStore.get(filter.id);
    if (p && update?.$inc?.stock !== undefined) {
      p.stock += update.$inc.stock;
    }
    return { matchedCount: p ? 1 : 0, modifiedCount: p ? 1 : 0 };
  };

  Coupon.findOne = async (q) => {
    const c = couponStore.get(q.code);
    if (!c) return null;
    if (q.status && c.status !== q.status) return null;
    return { ...c };
  };
  Coupon.findOneAndUpdate = async (filter, update) => {
    const c = couponStore.get(filter.code);
    if (!c || (filter.status && c.status !== filter.status)) return null;
    if (typeof c.maxUses === "number" && c.uses >= c.maxUses) return null;
    if (update?.$inc?.uses !== undefined) {
      c.uses += update.$inc.uses;
    }
    return { ...c };
  };
  Coupon.updateOne = async (filter, update) => {
    const c = couponStore.get(filter.code);
    if (c && update?.$inc?.uses !== undefined) {
      c.uses += update.$inc.uses;
    }
    return { matchedCount: c ? 1 : 0, modifiedCount: c ? 1 : 0 };
  };

  const matchOrList = (doc, orList) => orList.some((cond) => matchesMongoFilter(doc, cond));

  CheckoutIntent.create = async (doc) => {
    const saved = { ...doc, _id: `intent_${doc.razorpayOrderId}` };
    intentStore.set(doc.razorpayOrderId, saved);
    return saved;
  };
  CheckoutIntent.findOne = (q) => {
    const exec = async () => {
      if (q?.razorpayOrderId) return intentStore.get(q.razorpayOrderId) || null;
      if (Array.isArray(q?.$or)) {
        for (const it of intentStore.values()) {
          if (matchOrList(it, q.$or)) return it;
        }
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  CheckoutIntent.updateOne = async (filter, update) => {
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        Object.assign(it, update?.$set || {});
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };
  CheckoutIntent.findOneAndUpdate = async (filter, update) => {
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        Object.assign(it, update?.$set || {});
        return { ...it };
      }
    }
    return null;
  };

  RollbackFailure.create = async (doc) => doc;

  Order.findOne = (q) => {
    const exec = async () => {
      if (q.id) return orderStore.get(q.id) || null;
      for (const o of orderStore.values()) {
        if (matchesMongoFilter(o, q)) return o;
      }
      return null;
    };
    const p = exec();
    return {
      lean: () => p,
      then: (res, rej) => p.then(res, rej)
    };
  };
  Order.findOneAndUpdate = (filter, update) => {
    const exec = async () => {
      const o = orderStore.get(filter.id);
      if (!o) return null;
      if (filter.status && o.status !== filter.status) return null;
      if (filter.inventoryRestored && filter.inventoryRestored.$ne === true && o.inventoryRestored === true) {
        return null;
      }
      Object.assign(o, update?.$set || {});
      return o;
    };
    const p = exec();
    return {
      lean: () => p,
      then: (res, rej) => p.then(res, rej)
    };
  };
  Order.updateOne = async (filter, update) => {
    const o = orderStore.get(filter.id);
    if (!o) return { matchedCount: 0, modifiedCount: 0 };
    Object.assign(o, update?.$set || {});
    return { matchedCount: 1, modifiedCount: 1 };
  };
  Order.create = async (doc) => {
    for (const o of orderStore.values()) {
      if (doc.razorpayPaymentId && o.razorpayPaymentId === doc.razorpayPaymentId) {
        const err = new Error("E11000 duplicate razorpayPaymentId");
        err.code = 11000;
        err.keyPattern = { razorpayPaymentId: 1 };
        throw err;
      }
      if (doc.idempotencyKey && o.idempotencyKey === doc.idempotencyKey) {
        const err = new Error("E11000 duplicate idempotencyKey");
        err.code = 11000;
        err.keyPattern = { idempotencyKey: 1 };
        throw err;
      }
    }
    const stored = { ...doc };
    orderStore.set(stored.id, stored);
    return { toObject: () => stored };
  };

  let razorpayOrderSeq = 0;
  paymentRouter._setRazorpayFactory(() => ({
    orders: {
      create: async (opts) => {
        razorpayOrderSeq += 1;
        return {
          id: `order_live_00${razorpayOrderSeq}`,
          amount: opts.amount,
          currency: opts.currency,
          receipt: opts.receipt
        };
      }
    },
    payments: {
      fetch: async (paymentId) => {
        if (paymentId === "pay_live_multi") {
          return {
            id: paymentId,
            order_id: "order_live_multi",
            amount: 499700,
            currency: "INR",
            status: "captured"
          };
        }
        if (paymentId === "pay_live_002") {
          return {
            id: paymentId,
            order_id: "order_live_002",
            amount: 269900,
            currency: "INR",
            status: "captured"
          };
        }
        return {
          id: paymentId,
          order_id: "order_live_001",
          amount: 269900,
          currency: "INR",
          status: "captured"
        };
      }
    }
  }));

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const callApi = (method, urlPath, body, headers = {}) =>
    new Promise((resolve, reject) => {
      const payload = body ? JSON.stringify(body) : "";
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: urlPath,
          method,
          headers: {
            ...(body ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
            ...headers
          }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => (raw += c));
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw || "{}") }));
        }
      );
      req.on("error", reject);
      if (payload) req.write(payload);
      req.end();
    });

  try {
    clearIdempotencyStore();
    process.env.JWT_SECRET = "vmind_test_secret_min_32_characters_long_2026";
    const custToken = signToken({ _id: custId, email: "buyer@vmind.in", role: "customer" }, "1h");
    const otherToken = signToken({ _id: otherId, email: "other@vmind.in", role: "customer" }, "1h");
    const adminToken = signToken({ _id: adminId, email: "admin@vmind.in", role: "admin" }, "1h");

    // 1. Unverified Paid order rejection on POST /api/orders
    const unauthOrder = await callApi("POST", "/api/orders", {
      firstName: "Attacker",
      email: "a@b.com",
      address: "1 St",
      city: "Jaipur",
      items: [{ productId: "sku-last", qty: 1, price: 2999 }]
    });
    assert.equal(unauthOrder.status, 401);

    const custDirectOrder = await callApi(
      "POST",
      "/api/orders",
      {
        firstName: "Customer",
        email: "buyer@vmind.in",
        address: "1 St",
        city: "Jaipur",
        items: [{ productId: "sku-last", qty: 1, price: 2999 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(custDirectOrder.status, 403);
    assert.equal(prodStore.get("sku-last").stock, 1);

    // 2. Production blocks demo/unconfigured Razorpay order & verification unconditionally
    process.env.NODE_ENV = "production";
    delete process.env.RAZORPAY_KEY_ID;
    delete process.env.RAZORPAY_KEY_SECRET;

    const prodDemoOrder = await callApi("POST", "/api/payments/razorpay/order", {
      items: [{ productId: "sku-last", qty: 1 }],
      pincode: "302012"
    });
    assert.equal(prodDemoOrder.status, 503);

    const prodDemoVerify = await callApi("POST", "/api/payments/razorpay/verify", {
      razorpay_order_id: "order_demo_forged",
      razorpay_payment_id: "pay_demo_forged",
      razorpay_signature: "demo_test_signature",
      orderData: {
        firstName: "Buyer",
        email: "buyer@vmind.in",
        address: "1 St",
        city: "Jaipur",
        items: [{ productId: "sku-last", qty: 1 }]
      }
    });
    assert.equal(prodDemoVerify.status, 503);
    assert.equal(prodStore.get("sku-last").stock, 1);

    // 3. Configured Razorpay CheckoutIntent creation, signature check & provider verification
    process.env.RAZORPAY_KEY_ID = "rzp_test_key_id";
    process.env.RAZORPAY_KEY_SECRET = "rzp_test_secret_123456";
    const initRes = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        items: [{ productId: "sku-last", qty: 1 }],
        discountCode: "ONEUSE",
        pincode: "302012"
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(initRes.status, 200);
    const rzpOrderId = initRes.body.razorpayOrder.id;
    const reconcileToken = initRes.body.reconcileToken;
    assert.equal(initRes.body.pricing.amountPaise, 269900);
    assert.equal(Boolean(reconcileToken), true);

    const rzpPayId = "pay_live_001";
    const validSig = crypto
      .createHmac("sha256", process.env.RAZORPAY_KEY_SECRET)
      .update(`${rzpOrderId}|${rzpPayId}`)
      .digest("hex");

    const badSigRes = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: rzpOrderId,
        razorpay_payment_id: rzpPayId,
        razorpay_signature: "0".repeat(validSig.length),
        reconcileToken,
        orderData: {
          firstName: "Buyer",
          email: "buyer@vmind.in",
          address: "1 St",
          city: "Jaipur",
          items: [{ productId: "sku-last", qty: 1 }]
        }
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(badSigRes.status, 400);
    assert.equal(prodStore.get("sku-last").stock, 1);

    // 4. Concurrent stock & coupon maxUses race: 2 distinct checkout intents race for stock=1 & ONEUSE maxUses=1
    const initRes2 = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        items: [{ productId: "sku-last", qty: 1 }],
        discountCode: "ONEUSE",
        pincode: "302012"
      },
      { Authorization: `Bearer ${otherToken}` }
    );
    assert.equal(initRes2.status, 200);
    const rzpOrderId2 = initRes2.body.razorpayOrder.id;
    const reconcileToken2 = initRes2.body.reconcileToken;

    const rzpPayId2 = "pay_live_002";
    const validSig2 = crypto
      .createHmac("sha256", process.env.RAZORPAY_KEY_SECRET)
      .update(`${rzpOrderId2}|${rzpPayId2}`)
      .digest("hex");

    const [race1, race2] = await Promise.all([
      callApi(
        "POST",
        "/api/payments/razorpay/verify",
        {
          razorpay_order_id: rzpOrderId,
          razorpay_payment_id: rzpPayId,
          razorpay_signature: validSig,
          reconcileToken,
          orderData: {
            firstName: "Buyer1",
            email: "buyer@vmind.in",
            address: "1 St",
            city: "Jaipur"
          }
        },
        { Authorization: `Bearer ${custToken}`, "X-Idempotency-Key": "race_key_1" }
      ),
      callApi(
        "POST",
        "/api/payments/razorpay/verify",
        {
          razorpay_order_id: rzpOrderId2,
          razorpay_payment_id: rzpPayId2,
          razorpay_signature: validSig2,
          reconcileToken: reconcileToken2,
          orderData: {
            firstName: "Buyer2",
            email: "other@vmind.in",
            address: "2 St",
            city: "Jaipur"
          }
        },
        { Authorization: `Bearer ${otherToken}`, "X-Idempotency-Key": "race_key_2" }
      )
    ]);

    const statuses = [race1.status, race2.status].sort((a, b) => a - b);
    assert.deepEqual(statuses, [201, 400]);
    assert.equal(prodStore.get("sku-last").stock, 0); // Never negative
    assert.equal(couponStore.get("ONEUSE").uses, 1); // Never exceeded maxUses=1

    // Duplicate callback replay returns existing order without modifying stock
    const dupVerify = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: rzpOrderId,
        razorpay_payment_id: rzpPayId,
        razorpay_signature: validSig,
        reconcileToken,
        orderData: {
          firstName: "Buyer1",
          email: "buyer@vmind.in",
          address: "1 St",
          city: "Jaipur"
        }
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(dupVerify.status, 200);
    assert.equal(dupVerify.body.idempotent, true);
    assert.equal(prodStore.get("sku-last").stock, 0);

    // Reconciliation security: reject email-only unauthenticated lookup & reject another user's token
    const unauthReconcile = await callApi(
      "GET",
      `/api/payments/razorpay/reconcile?paymentId=${encodeURIComponent(rzpPayId)}&email=buyer@vmind.in`
    );
    assert.equal(unauthReconcile.status, 401);

    const crossUserReconcile = await callApi(
      "GET",
      `/api/payments/razorpay/reconcile?paymentId=${encodeURIComponent(rzpPayId)}`,
      null,
      { Authorization: `Bearer ${otherToken}` }
    );
    assert.equal(crossUserReconcile.status, 403);

    const tokenReconcile = await callApi(
      "GET",
      `/api/payments/razorpay/reconcile?paymentId=${encodeURIComponent(rzpPayId)}`,
      null,
      { "X-Reconcile-Token": reconcileToken }
    );
    assert.equal(tokenReconcile.status, 200);
    assert.equal(tokenReconcile.body.found, true);

    // Partial multi-item deduction compensation: simulate item 2 selling out concurrently AFTER /order precheck
    prodStore.set("sku-multi-2", { id: "sku-multi-2", name: "Multi Item 2", price: 1999, stock: 1 });
    intentStore.set("order_live_multi", {
      _id: "intent_order_live_multi",
      razorpayOrderId: "order_live_multi",
      mode: "live",
      user: custId,
      items: [
        { productId: "sku-multi-1", name: "Multi Item 1", size: "L", qty: 2, price: 1499, image: "" },
        { productId: "sku-multi-2", name: "Multi Item 2", size: "L", qty: 1, price: 1999, image: "" }
      ],
      pricing: {
        subtotal: 4997,
        discountCode: "",
        discountPercent: 0,
        discountAmount: 0,
        shippingFee: 0,
        shippingMethod: "standard",
        total: 4997,
        amountPaise: 499700
      },
      expectedAmountPaise: 499700,
      currency: "INR",
      status: "created",
      expiresAt: new Date(Date.now() + 3600 * 1000)
    });

    const origFindOneAndUpdateForPartial = Product.findOneAndUpdate;
    Product.findOneAndUpdate = async (filter, update) => {
      if (filter.id === "sku-multi-2") {
        prodStore.get("sku-multi-2").stock = 0;
        return null;
      }
      return origFindOneAndUpdateForPartial(filter, update);
    };
    const rzpPayMulti = "pay_live_multi";
    const sigMulti = crypto
      .createHmac("sha256", process.env.RAZORPAY_KEY_SECRET)
      .update(`order_live_multi|${rzpPayMulti}`)
      .digest("hex");
    const partialFail = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: "order_live_multi",
        razorpay_payment_id: rzpPayMulti,
        razorpay_signature: sigMulti,
        orderData: {
          firstName: "Buyer",
          email: "buyer@vmind.in",
          address: "1 St",
          city: "Jaipur"
        }
      },
      { Authorization: `Bearer ${custToken}` }
    );
    Product.findOneAndUpdate = origFindOneAndUpdateForPartial;
    assert.equal(partialFail.status, 400);
    assert.equal(prodStore.get("sku-multi-1").stock, 3); // Rolled back cleanly after item 1 deducted

    // 5. Concurrent order cancellation restores stock EXACTLY once + enforces customer ownership
    orderStore.set("VM-CANCEL1", {
      id: "VM-CANCEL1",
      user: custId,
      email: "buyer@vmind.in",
      status: "Processing",
      shipmentStatus: "Not Created",
      paymentStatus: "Paid",
      inventoryRestored: false,
      items: [{ productId: "sku-cancel", qty: 2 }]
    });

    const unauthCancel = await callApi(
      "PATCH",
      "/api/orders/VM-CANCEL1/cancel",
      { reason: "Hijack" },
      { Authorization: `Bearer ${otherToken}` }
    );
    assert.equal(unauthCancel.status, 403);
    assert.equal(prodStore.get("sku-cancel").stock, 5);

    const origOrderFindAndUpdate = Order.findOneAndUpdate;
    Order.findOneAndUpdate = (filter, update) => {
      const exec = async () => {
        await new Promise((r) => setTimeout(r, 15));
        return origOrderFindAndUpdate(filter, update);
      };
      const p = exec();
      return { lean: () => p, then: (res, rej) => p.then(res, rej) };
    };

    const [cancel1, cancel2] = await Promise.all([
      callApi("PATCH", "/api/orders/VM-CANCEL1/cancel", { reason: "Cancel 1" }, { Authorization: `Bearer ${custToken}` }),
      callApi("PATCH", "/api/orders/VM-CANCEL1/cancel", { reason: "Cancel 2" }, { Authorization: `Bearer ${custToken}` })
    ]);
    Order.findOneAndUpdate = origOrderFindAndUpdate;
    assert.deepEqual([cancel1.status, cancel2.status].sort((a, b) => a - b), [200, 409]);
    assert.equal(prodStore.get("sku-cancel").stock, 7); // Restored +2 ONCE only

    // Admin status transition guard blocks reverting Cancelled -> Processing
    const invalidRevert = await callApi(
      "PATCH",
      "/api/orders/VM-CANCEL1/status",
      { status: "Processing" },
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(invalidRevert.status, 400);

    // 6. Duplicate registration race returns clean HTTP 409 instead of 500
    const dupReg = await callApi("POST", "/api/auth/register", {
      name: "Race User",
      email: "race@vmind.in",
      password: "password123"
    });
    assert.equal(dupReg.status, 409);
  } finally {
    paymentRouter._resetRazorpayFactory();
    User.findById = orig.userFindById;
    User.findOne = orig.userFindOne;
    User.create = orig.userCreate;
    Product.findOne = orig.prodFindOne;
    Product.findOneAndUpdate = orig.prodFindOneAndUpdate;
    Product.updateOne = orig.prodUpdateOne;
    Coupon.findOne = orig.couponFindOne;
    Coupon.findOneAndUpdate = orig.couponFindOneAndUpdate;
    Coupon.updateOne = orig.couponUpdateOne;
    Order.findOne = orig.orderFindOne;
    Order.findOneAndUpdate = orig.orderFindOneAndUpdate;
    Order.updateOne = orig.orderUpdateOne;
    Order.create = orig.orderCreate;
    CheckoutIntent.create = orig.intentCreate;
    CheckoutIntent.findOne = orig.intentFindOne;
    CheckoutIntent.updateOne = orig.intentUpdateOne;
    RollbackFailure.create = orig.rollbackCreate;
    clearIdempotencyStore();

    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Negative Security — trusted catalog pricing, variant/quantity aggregation, Razorpay amount/currency/order/capture enforcement, and webhook recovery", async () => {
  const User = require("../models/User");
  const Product = require("../models/Product");
  const Coupon = require("../models/Coupon");
  const Order = require("../models/Order");
  const CheckoutIntent = require("../models/CheckoutIntent");
  const RollbackFailure = require("../models/RollbackFailure");
  const paymentRouter = require("../routes/paymentRoutes");
  const { clearIdempotencyStore } = require("../middleware/idempotency");

  const orig = {
    userFindById: User.findById,
    prodFindOne: Product.findOne,
    prodFindOneAndUpdate: Product.findOneAndUpdate,
    prodUpdateOne: Product.updateOne,
    couponFindOne: Coupon.findOne,
    orderFindOne: Order.findOne,
    orderUpdateOne: Order.updateOne,
    orderCreate: Order.create,
    intentCreate: CheckoutIntent.create,
    intentFindOne: CheckoutIntent.findOne,
    intentUpdateOne: CheckoutIntent.updateOne,
    rollbackCreate: RollbackFailure.create
  };

  const savedEnv = {
    NODE_ENV: process.env.NODE_ENV,
    JWT_SECRET: process.env.JWT_SECRET,
    RAZORPAY_KEY_ID: process.env.RAZORPAY_KEY_ID,
    RAZORPAY_KEY_SECRET: process.env.RAZORPAY_KEY_SECRET,
    RAZORPAY_WEBHOOK_SECRET: process.env.RAZORPAY_WEBHOOK_SECRET
  };

  const custId = "674000000000000000000031";
  const otherId = "674000000000000000000032";
  const usersById = new Map([
    [custId, { _id: custId, email: "neg-buyer@vmind.in", role: "customer", name: "Neg Buyer" }],
    [otherId, { _id: otherId, email: "neg-other@vmind.in", role: "customer", name: "Neg Other" }]
  ]);
  const prodStore = new Map([
    [
      "sku-trusted",
      {
        id: "sku-trusted",
        name: "Heavyweight Boxy Tee",
        price: 1499,
        stock: 4,
        sizes: ["S", "M", "L", "XL"]
      }
    ]
  ]);
  const orderStore = new Map();
  const intentStore = new Map();

  let mockFetchedPayment = null;

  User.findById = (id) => ({
    lean: async () => usersById.get(String(id)) || null
  });
  Product.findOne = async (q) => prodStore.get(q.id) || null;
  Product.findOneAndUpdate = async (filter, update) => {
    const p = prodStore.get(filter.id);
    if (!p) return null;
    if (filter.stock && typeof filter.stock.$gte === "number" && p.stock < filter.stock.$gte) return null;
    p.stock += update?.$inc?.stock || 0;
    return { ...p };
  };
  Product.updateOne = async (filter, update) => {
    const p = prodStore.get(filter.id);
    if (p && update?.$inc?.stock !== undefined) p.stock += update.$inc.stock;
    return { matchedCount: p ? 1 : 0, modifiedCount: p ? 1 : 0 };
  };
  Coupon.findOne = async () => null;
  CheckoutIntent.create = async (doc) => {
    const saved = { ...doc, _id: `ci_${doc.razorpayOrderId}` };
    intentStore.set(doc.razorpayOrderId, saved);
    return saved;
  };
  CheckoutIntent.findOne = (q) => {
    const exec = async () => {
      if (q?.razorpayOrderId) return intentStore.get(q.razorpayOrderId) || null;
      if (Array.isArray(q?.$or)) {
        for (const it of intentStore.values()) {
          if (q.$or.some((c) => Object.entries(c).every(([k, v]) => it[k] === v))) return it;
        }
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  CheckoutIntent.updateOne = async (filter, update) => {
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        Object.assign(it, update?.$set || {});
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };
  CheckoutIntent.findOneAndUpdate = async (filter, update) => {
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        Object.assign(it, update?.$set || {});
        return { ...it };
      }
    }
    return null;
  };
  RollbackFailure.create = async (doc) => doc;
  Order.findOne = (q) => {
    const exec = async () => {
      for (const o of orderStore.values()) {
        if (matchesMongoFilter(o, q)) return o;
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  Order.updateOne = async (filter, update) => {
    const o = orderStore.get(filter.id);
    if (o) Object.assign(o, update?.$set || {});
    return { matchedCount: o ? 1 : 0, modifiedCount: o ? 1 : 0 };
  };
  Order.create = async (doc) => {
    const stored = { ...doc };
    orderStore.set(stored.id, stored);
    return { toObject: () => stored };
  };

  let seq = 0;
  paymentRouter._setRazorpayFactory(() => ({
    orders: {
      create: async (opts) => {
        seq += 1;
        return { id: `order_sec_${seq}`, amount: opts.amount, currency: opts.currency, receipt: opts.receipt };
      }
    },
    payments: {
      fetch: async () => mockFetchedPayment
    }
  }));

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const callApi = (method, urlPath, body, headers = {}) =>
    new Promise((resolve, reject) => {
      const payload = body ? JSON.stringify(body) : "";
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: urlPath,
          method,
          headers: {
            ...(body ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
            ...headers
          }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => (raw += c));
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw || "{}") }));
        }
      );
      req.on("error", reject);
      if (payload) req.write(payload);
      req.end();
    });

  try {
    clearIdempotencyStore();
    process.env.NODE_ENV = "production";
    process.env.JWT_SECRET = "vmind_test_secret_min_32_characters_long_2026";
    process.env.RAZORPAY_KEY_ID = "rzp_test_key_id";
    process.env.RAZORPAY_KEY_SECRET = "rzp_sec_secret_123456";
    process.env.RAZORPAY_WEBHOOK_SECRET = "rzp_wh_secret_123456";

    const custToken = signToken({ _id: custId, email: "neg-buyer@vmind.in", role: "customer" }, "1h");
    const otherToken = signToken({ _id: otherId, email: "neg-other@vmind.in", role: "customer" }, "1h");

    // 1. Reject cart items without productId, unknown productId, or unavailable variant size
    const missingIdRes = await callApi("POST", "/api/payments/razorpay/order", {
      items: [{ name: "Forged Item", price: 1, qty: 1 }],
      pincode: "302012"
    });
    assert.equal(missingIdRes.status, 400);

    const unknownIdRes = await callApi("POST", "/api/payments/razorpay/order", {
      items: [{ productId: "sku-does-not-exist", price: 1, qty: 1 }],
      pincode: "302012"
    });
    assert.equal(unknownIdRes.status, 400);

    const badSizeRes = await callApi("POST", "/api/payments/razorpay/order", {
      items: [{ productId: "sku-trusted", size: "5XL", qty: 1 }],
      pincode: "302012"
    });
    assert.equal(badSizeRes.status, 400);

    // 2. Aggregate duplicate cart-line quantities across variants/rows (2 + 3 = 5 > stock 4)
    const splitExceedRes = await callApi("POST", "/api/payments/razorpay/order", {
      items: [
        { productId: "sku-trusted", size: "M", qty: 2 },
        { productId: "sku-trusted", size: "L", qty: 3 }
      ],
      pincode: "302012"
    });
    assert.equal(splitExceedRes.status, 400);

    // 3. Forged client price is completely ignored; authoritative DB price (1499 INR) governs intent
    const forgedPriceInit = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        firstName: "Neg",
        lastName: "Buyer",
        email: "neg-buyer@vmind.in",
        address: "10 MI Road",
        city: "Jaipur",
        pincode: "302012",
        items: [{ productId: "sku-trusted", size: "M", qty: 1, price: 1 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(forgedPriceInit.status, 200);
    assert.equal(forgedPriceInit.body.pricing.total, 1499);
    assert.equal(forgedPriceInit.body.pricing.amountPaise, 149900);

    const secOrderId = forgedPriceInit.body.razorpayOrder.id;
    const secRecToken = forgedPriceInit.body.reconcileToken;
    const mkSig = (oId, pId) =>
      crypto.createHmac("sha256", process.env.RAZORPAY_KEY_SECRET).update(`${oId}|${pId}`).digest("hex");

    // 4a. Reject another customer attempting to verify/reconcile buyer's intent
    mockFetchedPayment = {
      id: "pay_sec_1",
      order_id: secOrderId,
      amount: 149900,
      currency: "INR",
      status: "captured"
    };
    const hijackVerify = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: secOrderId,
        razorpay_payment_id: "pay_sec_1",
        razorpay_signature: mkSig(secOrderId, "pay_sec_1"),
        orderData: { firstName: "Other", email: "neg-other@vmind.in", address: "9 St", city: "Jaipur" }
      },
      { Authorization: `Bearer ${otherToken}` }
    );
    assert.equal(hijackVerify.status, 403);

    // 4b. Reject amount mismatch (paid 100 INR instead of 1499 INR)
    mockFetchedPayment = {
      id: "pay_sec_low_amt",
      order_id: secOrderId,
      amount: 10000,
      currency: "INR",
      status: "captured"
    };
    const amtMismatch = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: secOrderId,
        razorpay_payment_id: "pay_sec_low_amt",
        razorpay_signature: mkSig(secOrderId, "pay_sec_low_amt"),
        reconcileToken: secRecToken,
        orderData: { firstName: "Neg", email: "neg-buyer@vmind.in", address: "10 MI Road", city: "Jaipur" }
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(amtMismatch.status, 400);

    // 4c. Reject currency mismatch (USD instead of INR)
    mockFetchedPayment = {
      id: "pay_sec_usd",
      order_id: secOrderId,
      amount: 149900,
      currency: "USD",
      status: "captured"
    };
    const currMismatch = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: secOrderId,
        razorpay_payment_id: "pay_sec_usd",
        razorpay_signature: mkSig(secOrderId, "pay_sec_usd"),
        reconcileToken: secRecToken,
        orderData: { firstName: "Neg", email: "neg-buyer@vmind.in", address: "10 MI Road", city: "Jaipur" }
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(currMismatch.status, 400);

    // 4d. Reject payment belonging to a DIFFERENT Razorpay order
    mockFetchedPayment = {
      id: "pay_sec_other_ord",
      order_id: "order_unrelated_999",
      amount: 149900,
      currency: "INR",
      status: "captured"
    };
    const wrongOrderRes = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: secOrderId,
        razorpay_payment_id: "pay_sec_other_ord",
        razorpay_signature: mkSig(secOrderId, "pay_sec_other_ord"),
        reconcileToken: secRecToken,
        orderData: { firstName: "Neg", email: "neg-buyer@vmind.in", address: "10 MI Road", city: "Jaipur" }
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(wrongOrderRes.status, 400);

    // 4e. Reject uncaptured payment (status = "authorized")
    mockFetchedPayment = {
      id: "pay_sec_auth_only",
      order_id: secOrderId,
      amount: 149900,
      currency: "INR",
      status: "authorized"
    };
    const uncapturedRes = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: secOrderId,
        razorpay_payment_id: "pay_sec_auth_only",
        razorpay_signature: mkSig(secOrderId, "pay_sec_auth_only"),
        reconcileToken: secRecToken,
        orderData: { firstName: "Neg", email: "neg-buyer@vmind.in", address: "10 MI Road", city: "Jaipur" }
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(uncapturedRes.status, 400);
    assert.equal(prodStore.get("sku-trusted").stock, 4);

    // 5. Webhook recovery: mismatched amount rejected (400), valid captured webhook recovers missed order once, duplicate delivery is idempotent
    const badWhBody = {
      event: "payment.captured",
      payload: { payment: { entity: { id: "pay_wh_bad", order_id: secOrderId, amount: 100, currency: "INR", status: "captured" } } }
    };
    const badWhSig = crypto.createHmac("sha256", process.env.RAZORPAY_WEBHOOK_SECRET).update(JSON.stringify(badWhBody)).digest("hex");
    const badWhRes = await callApi("POST", "/api/payments/razorpay/webhook", badWhBody, { "x-razorpay-signature": badWhSig });
    assert.equal(badWhRes.status, 400);
    assert.equal(prodStore.get("sku-trusted").stock, 4);

    const okWhBody = {
      event: "payment.captured",
      payload: { payment: { entity: { id: "pay_wh_ok", order_id: secOrderId, amount: 149900, currency: "INR", status: "captured" } } }
    };
    const okWhSig = crypto.createHmac("sha256", process.env.RAZORPAY_WEBHOOK_SECRET).update(JSON.stringify(okWhBody)).digest("hex");
    const okWhRes1 = await callApi("POST", "/api/payments/razorpay/webhook", okWhBody, { "x-razorpay-signature": okWhSig });
    assert.equal(okWhRes1.status, 200);
    assert.equal(okWhRes1.body.recovered, true);
    assert.equal(prodStore.get("sku-trusted").stock, 3); // Deducted once

    const okWhRes2 = await callApi("POST", "/api/payments/razorpay/webhook", okWhBody, { "x-razorpay-signature": okWhSig });
    assert.equal(okWhRes2.status, 200);
    assert.equal(okWhRes2.body.idempotent, true);
    assert.equal(prodStore.get("sku-trusted").stock, 3); // Never deducted twice on repeat webhook
    assert.equal(orderStore.size, 1);
  } finally {
    paymentRouter._resetRazorpayFactory();
    User.findById = orig.userFindById;
    Product.findOne = orig.prodFindOne;
    Product.findOneAndUpdate = orig.prodFindOneAndUpdate;
    Product.updateOne = orig.prodUpdateOne;
    Coupon.findOne = orig.couponFindOne;
    Order.findOne = orig.orderFindOne;
    Order.updateOne = orig.orderUpdateOne;
    Order.create = orig.orderCreate;
    CheckoutIntent.create = orig.intentCreate;
    CheckoutIntent.findOne = orig.intentFindOne;
    CheckoutIntent.updateOne = orig.intentUpdateOne;
    RollbackFailure.create = orig.rollbackCreate;
    clearIdempotencyStore();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Negative Security — active Shiprocket cancellation consistency, durable lock lease & timeout reconciliation, and rollback failure persistence", async () => {
  const User = require("../models/User");
  const Product = require("../models/Product");
  const Order = require("../models/Order");
  const RollbackFailure = require("../models/RollbackFailure");
  const { resetTokenCache } = require("../config/shiprocket");
  const { clearIdempotencyStore } = require("../middleware/idempotency");

  const orig = {
    userFindById: User.findById,
    prodUpdateOne: Product.updateOne,
    orderFindOne: Order.findOne,
    orderFindOneAndUpdate: Order.findOneAndUpdate,
    orderUpdateOne: Order.updateOne,
    rollbackCreate: RollbackFailure.create,
    fetch: globalThis.fetch
  };

  const savedEnv = {
    JWT_SECRET: process.env.JWT_SECRET,
    SHIPROCKET_ENABLED: process.env.SHIPROCKET_ENABLED,
    SHIPROCKET_EMAIL: process.env.SHIPROCKET_EMAIL,
    SHIPROCKET_PASSWORD: process.env.SHIPROCKET_PASSWORD
  };

  const custId = "674000000000000000000041";
  const adminId = "674000000000000000000042";
  const usersById = new Map([
    [custId, { _id: custId, email: "sr-cust@vmind.in", role: "customer", name: "SR Cust" }],
    [adminId, { _id: adminId, email: "sr-admin@vmind.in", role: "admin", name: "SR Admin" }]
  ]);
  const prodStore = new Map([["sku-sr", { id: "sku-sr", name: "SR Hoodie", stock: 5 }]]);
  const orderStore = new Map();
  const rollbackLogStore = [];

  let srCancelShouldFail = false;
  let srAssignAwbCalls = 0;
  let srShowPayload = null;
  let failNextStockUpdate = false;

  const makeDoc = (raw) => ({
    ...raw,
    toObject() {
      const copy = { ...this };
      delete copy.toObject;
      delete copy.save;
      delete copy.lean;
      return copy;
    },
    async save() {
      orderStore.set(this.id, makeDoc(this.toObject()));
      return this;
    }
  });

  User.findById = (id) => ({ lean: async () => usersById.get(String(id)) || null });
  Product.updateOne = async (filter, update) => {
    if (failNextStockUpdate) {
      throw new Error("Simulated MongoDB write outage during restock");
    }
    const p = prodStore.get(filter.id);
    if (p && update?.$inc?.stock !== undefined) p.stock += update.$inc.stock;
    return { matchedCount: p ? 1 : 0, modifiedCount: p ? 1 : 0 };
  };
  RollbackFailure.create = async (doc) => {
    rollbackLogStore.push(doc);
    return doc;
  };
  Order.findOne = (q) => {
    const exec = async () => {
      if (q?.id) return orderStore.get(q.id) || null;
      return null;
    };
    const p = exec();
    return {
      lean: async () => {
        const d = await p;
        return d ? d.toObject() : null;
      },
      then: (res, rej) => p.then(res, rej)
    };
  };
  Order.findOneAndUpdate = (filter, update) => {
    const exec = async () => {
      const o = orderStore.get(filter.id);
      if (!o) return null;
      if (filter.status && !matchesMongoFilter(o.toObject(), { status: filter.status })) return null;
      if (filter.shipmentStatus && !matchesMongoFilter(o.toObject(), { shipmentStatus: filter.shipmentStatus })) return null;
      if (filter.inventoryRestored?.$ne === true && o.inventoryRestored === true) return null;
      const sr = o.shiprocket || {};
      if (filter["shiprocket.bookingLockKey"] !== undefined) {
        if (sr.bookingLockKey !== filter["shiprocket.bookingLockKey"]) return null;
      }
      const isFreeOrExpired =
        !sr.bookingLockKey ||
        !sr.lockExpiresAt ||
        new Date(sr.lockExpiresAt).getTime() <= Date.now();
      if (Array.isArray(filter.$and)) {
        if (!isFreeOrExpired) return null;
        if (sr.pendingOperation) return null;
        if (["in_progress", "ambiguous_timeout", "local_save_failed"].includes(sr.operationState)) {
          return null;
        }
      } else if (Array.isArray(filter.$or)) {
        if (!isFreeOrExpired) return null;
      }
      const next = o.toObject();
      for (const [k, v] of Object.entries(update?.$set || {})) {
        if (k.startsWith("shiprocket.")) {
          next.shiprocket = next.shiprocket || {};
          next.shiprocket[k.slice("shiprocket.".length)] = v;
        } else {
          next[k] = v;
        }
      }
      const saved = makeDoc(next);
      orderStore.set(next.id, saved);
      return saved;
    };
    const p = exec();
    return {
      lean: async () => {
        const d = await p;
        return d ? d.toObject() : null;
      },
      then: (res, rej) => p.then(res, rej)
    };
  };
  Order.updateOne = async (filter, update) => {
    const o = orderStore.get(filter.id);
    if (!o) return { matchedCount: 0, modifiedCount: 0 };
    if (
      filter["shiprocket.bookingLockKey"] !== undefined &&
      o.shiprocket?.bookingLockKey !== filter["shiprocket.bookingLockKey"]
    ) {
      return { matchedCount: 0, modifiedCount: 0 };
    }
    const next = o.toObject();
    for (const [k, v] of Object.entries(update?.$set || {})) {
      if (k.startsWith("shiprocket.")) {
        next.shiprocket = next.shiprocket || {};
        next.shiprocket[k.slice("shiprocket.".length)] = v;
      } else {
        next[k] = v;
      }
    }
    orderStore.set(next.id, makeDoc(next));
    return { matchedCount: 1, modifiedCount: 1 };
  };

  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    if (!u.startsWith("https://apiv2.shiprocket.in/v1/external")) {
      return orig.fetch(url, init);
    }
    const mk = (status, data) => ({ ok: status >= 200 && status < 300, status, json: async () => data });
    if (u.endsWith("/auth/login")) return mk(200, { token: "sr_sec_tok" });
    if (u.endsWith("/orders/cancel")) {
      if (srCancelShouldFail) return mk(502, { message: "Provider unavailable" });
      return mk(200, { message: "Cancelled at Shiprocket" });
    }
    if (u.includes("/orders/show/")) {
      if (srShowPayload) return mk(200, { data: srShowPayload });
      return mk(404, { message: "Not found" });
    }
    if (u.endsWith("/courier/assign/awb")) {
      srAssignAwbCalls += 1;
      const err = new Error("aborted");
      err.name = "AbortError";
      throw err;
    }
    return mk(404, { message: "Unhandled" });
  };

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const callApi = (method, urlPath, body, headers = {}) =>
    new Promise((resolve, reject) => {
      const payload = body ? JSON.stringify(body) : "";
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: urlPath,
          method,
          headers: {
            ...(body ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
            ...headers
          }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => (raw += c));
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw || "{}") }));
        }
      );
      req.on("error", reject);
      if (payload) req.write(payload);
      req.end();
    });

  try {
    clearIdempotencyStore();
    resetTokenCache();
    process.env.JWT_SECRET = "vmind_test_secret_min_32_characters_long_2026";
    process.env.SHIPROCKET_ENABLED = "true";
    process.env.SHIPROCKET_EMAIL = "sr-test@vmind.in";
    process.env.SHIPROCKET_PASSWORD = "sr-password";

    const custToken = signToken({ _id: custId, email: "sr-cust@vmind.in", role: "customer" }, "1h");
    const adminToken = signToken({ _id: adminId, email: "sr-admin@vmind.in", role: "admin" }, "1h");

    // 1. Prevent cancellation when Shiprocket cancellation cannot be confirmed (must NOT mark Cancelled or restore stock)
    orderStore.set(
      "VM-SRCAN1",
      makeDoc({
        id: "VM-SRCAN1",
        user: custId,
        email: "sr-cust@vmind.in",
        status: "Processing",
        shipmentStatus: "AWB Assigned",
        paymentStatus: "Paid",
        inventoryRestored: false,
        items: [{ productId: "sku-sr", qty: 2 }],
        shiprocket: { orderId: 7711, shipmentId: 8811, awb: "AWB7711", bookingLockKey: "" }
      })
    );

    srCancelShouldFail = true;
    srShowPayload = null;
    const failedCancelRes = await callApi(
      "PATCH",
      "/api/orders/VM-SRCAN1/cancel",
      { reason: "Cancel fail" },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(failedCancelRes.status, 502);
    assert.equal(orderStore.get("VM-SRCAN1").status, "Processing");
    assert.equal(orderStore.get("VM-SRCAN1").cancellationState, "cancel_pending_provider");
    assert.equal(prodStore.get("sku-sr").stock, 5); // Inventory untouched!

    // Succeeds cleanly once Shiprocket confirms cancellation, updating shipmentStatus=Cancelled & restocking once
    srCancelShouldFail = false;
    srShowPayload = {
      id: 7711,
      status: "READY TO SHIP",
      shipments: [{ id: 8811, awb: "AWB7711" }]
    };
    const okCancelRes = await callApi(
      "PATCH",
      "/api/orders/VM-SRCAN1/cancel",
      { reason: "Retry cancel" },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(okCancelRes.status, 200);
    assert.equal(orderStore.get("VM-SRCAN1").status, "Cancelled");
    assert.equal(orderStore.get("VM-SRCAN1").shipmentStatus, "Cancelled");
    assert.equal(prodStore.get("sku-sr").stock, 7);

    // 2. Stale lease lock recovery + ambiguous timeout reconciliation (does not blindly re-issue AWB POST)
    orderStore.set(
      "VM-STALE1",
      makeDoc({
        id: "VM-STALE1",
        status: "Processing",
        shipmentStatus: "Created",
        paymentStatus: "Paid",
        shiprocket: {
          orderId: 7722,
          shipmentId: 8822,
          awb: "",
          bookingLockKey: "crashed-worker-lock",
          lockExpiresAt: new Date(Date.now() - 60 * 1000), // Expired stale lease
          operationState: "in_progress",
          pendingOperation: "assign_awb"
        }
      })
    );

    // Shiprocket actually already assigned the AWB before worker crashed; reconciliation recovers it with 0 POST calls
    srAssignAwbCalls = 0;
    srShowPayload = {
      id: 7722,
      status: "AWB ASSIGNED",
      shipments: [{ id: 8822, awb: "RECONCILED_AWB_7722", courier: "Delhivery" }]
    };
    const recoveredAwbRes = await callApi(
      "POST",
      "/api/shipping/orders/VM-STALE1/assign-awb",
      {},
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(recoveredAwbRes.status, 200);
    assert.equal(recoveredAwbRes.body.reconciled, true);
    assert.equal(recoveredAwbRes.body.order.shiprocket.awb, "RECONCILED_AWB_7722");
    assert.equal(srAssignAwbCalls, 0);

    // Timeout during fresh assign-awb enters recoverable ambiguous_timeout, then reconciles on retry
    orderStore.set(
      "VM-TMO1",
      makeDoc({
        id: "VM-TMO1",
        status: "Processing",
        shipmentStatus: "Created",
        paymentStatus: "Paid",
        shiprocket: { orderId: 7733, shipmentId: 8833, awb: "", bookingLockKey: "" }
      })
    );
    srShowPayload = null;
    srAssignAwbCalls = 0;
    const timeoutRes = await callApi(
      "POST",
      "/api/shipping/orders/VM-TMO1/assign-awb",
      {},
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(timeoutRes.status, 504);
    assert.equal(timeoutRes.body.recoverable, true);
    assert.equal(orderStore.get("VM-TMO1").shiprocket.operationState, "ambiguous_timeout");
    assert.equal(srAssignAwbCalls, 1);

    srShowPayload = {
      id: 7733,
      status: "AWB ASSIGNED",
      shipments: [{ id: 8833, awb: "TMO_RECONCILED_7733", courier: "Xpressbees" }]
    };
    const retryReconcileRes = await callApi(
      "POST",
      "/api/shipping/orders/VM-TMO1/assign-awb",
      {},
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(retryReconcileRes.status, 200);
    assert.equal(retryReconcileRes.body.reconciled, true);
    assert.equal(srAssignAwbCalls, 1); // Did NOT blindly repeat POST /courier/assign/awb

    // 3. Rollback failure is logged & persisted (never returns false 200 success)
    orderStore.set(
      "VM-RBFAIL1",
      makeDoc({
        id: "VM-RBFAIL1",
        user: custId,
        email: "sr-cust@vmind.in",
        status: "Processing",
        shipmentStatus: "Not Created",
        paymentStatus: "Paid",
        inventoryRestored: false,
        items: [{ productId: "sku-sr", qty: 1 }],
        shiprocket: { bookingLockKey: "" }
      })
    );
    failNextStockUpdate = true;
    const rbFailRes = await callApi(
      "PATCH",
      "/api/orders/VM-RBFAIL1/cancel",
      { reason: "DB down" },
      { Authorization: `Bearer ${custToken}` }
    );
    failNextStockUpdate = false;
    assert.equal(rbFailRes.status, 500);
    assert.equal(rbFailRes.body.rollbackFailed, true);
    assert.equal(rollbackLogStore.length, 1);
    assert.equal(rollbackLogStore[0].orderId, "VM-RBFAIL1");
    assert.equal(orderStore.get("VM-RBFAIL1").rollbackStatus, "failed");
  } finally {
    resetTokenCache();
    User.findById = orig.userFindById;
    Product.updateOne = orig.prodUpdateOne;
    Order.findOne = orig.orderFindOne;
    Order.findOneAndUpdate = orig.orderFindOneAndUpdate;
    Order.updateOne = orig.orderUpdateOne;
    RollbackFailure.create = orig.rollbackCreate;
    globalThis.fetch = orig.fetch;
    clearIdempotencyStore();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Phase 5.1 Targeted Fixes — durable in_progress lock state, null-expiry & slow-worker ownership fence, verify/webhook finalized protection, and disabled-Shiprocket lock preservation", async () => {
  const User = require("../models/User");
  const Product = require("../models/Product");
  const Coupon = require("../models/Coupon");
  const Order = require("../models/Order");
  const CheckoutIntent = require("../models/CheckoutIntent");
  const RollbackFailure = require("../models/RollbackFailure");
  const paymentRouter = require("../routes/paymentRoutes");
  const { resetTokenCache } = require("../config/shiprocket");
  const { clearIdempotencyStore } = require("../middleware/idempotency");
  const { acquireShiprocketLock, assertAndRenewShiprocketLease } = require("../utils/shippingHelper");

  const orig = {
    userFindById: User.findById,
    prodFindOne: Product.findOne,
    prodFindOneAndUpdate: Product.findOneAndUpdate,
    prodUpdateOne: Product.updateOne,
    couponFindOne: Coupon.findOne,
    orderFindOne: Order.findOne,
    orderFindOneAndUpdate: Order.findOneAndUpdate,
    orderUpdateOne: Order.updateOne,
    orderCreate: Order.create,
    intentCreate: CheckoutIntent.create,
    intentFindOne: CheckoutIntent.findOne,
    intentFindOneAndUpdate: CheckoutIntent.findOneAndUpdate,
    intentUpdateOne: CheckoutIntent.updateOne,
    rollbackCreate: RollbackFailure.create,
    fetch: globalThis.fetch
  };

  const savedEnv = {
    NODE_ENV: process.env.NODE_ENV,
    JWT_SECRET: process.env.JWT_SECRET,
    RAZORPAY_KEY_ID: process.env.RAZORPAY_KEY_ID,
    RAZORPAY_KEY_SECRET: process.env.RAZORPAY_KEY_SECRET,
    RAZORPAY_WEBHOOK_SECRET: process.env.RAZORPAY_WEBHOOK_SECRET,
    SHIPROCKET_ENABLED: process.env.SHIPROCKET_ENABLED,
    SHIPROCKET_EMAIL: process.env.SHIPROCKET_EMAIL,
    SHIPROCKET_PASSWORD: process.env.SHIPROCKET_PASSWORD
  };

  const custId = "674000000000000000000051";
  const adminId = "674000000000000000000052";
  const usersById = new Map([
    [custId, { _id: custId, email: "p51-cust@vmind.in", role: "customer", name: "P51 Cust" }],
    [adminId, { _id: adminId, email: "p51-admin@vmind.in", role: "admin", name: "P51 Admin" }]
  ]);
  const prodStore = new Map([
    ["sku-p51", { id: "sku-p51", name: "Phase 5.1 Tee", price: 1999, stock: 5, sizes: ["M", "L"] }]
  ]);
  const orderStore = new Map();
  const intentStore = new Map();

  const matchesStatusCond = (cur, cond) => {
    if (!cond) return true;
    if (typeof cond === "string") return cur === cond;
    if (Array.isArray(cond.$in)) return cond.$in.includes(cur);
    if (cond.$ne !== undefined && cur === cond.$ne) return false;
    if (Array.isArray(cond.$nin) && cond.$nin.includes(cur)) return false;
    return true;
  };

  const makeOrderDoc = (raw) => ({
    ...raw,
    toObject() {
      const clone = { ...this };
      delete clone.toObject;
      delete clone.save;
      delete clone.lean;
      return clone;
    },
    async save() {
      orderStore.set(this.id, makeOrderDoc(this.toObject()));
      return this;
    }
  });

  User.findById = (id) => ({ lean: async () => usersById.get(String(id)) || null });
  Product.findOne = async (q) => prodStore.get(q.id) || null;
  Product.findOneAndUpdate = async (filter, update) => {
    const p = prodStore.get(filter.id);
    if (!p) return null;
    if (filter.stock && typeof filter.stock.$gte === "number" && p.stock < filter.stock.$gte) return null;
    p.stock += update?.$inc?.stock || 0;
    return { ...p };
  };
  Product.updateOne = async (filter, update) => {
    const p = prodStore.get(filter.id);
    if (p && update?.$inc?.stock !== undefined) p.stock += update.$inc.stock;
    return { matchedCount: p ? 1 : 0, modifiedCount: p ? 1 : 0 };
  };
  Coupon.findOne = async () => null;
  RollbackFailure.create = async (doc) => doc;

  CheckoutIntent.create = async (doc) => {
    const saved = { ...doc, _id: `p51_${doc.razorpayOrderId}` };
    intentStore.set(doc.razorpayOrderId, saved);
    return saved;
  };
  CheckoutIntent.findOne = (q) => {
    const exec = async () => {
      if (q?.razorpayOrderId) return intentStore.get(q.razorpayOrderId) || null;
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  CheckoutIntent.findOneAndUpdate = async (filter, update) => {
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        Object.assign(it, update?.$set || {});
        return { ...it };
      }
    }
    return null;
  };
  CheckoutIntent.updateOne = async (filter, update) => {
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        Object.assign(it, update?.$set || {});
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };

  Order.findOne = (q) => {
    const exec = async () => {
      if (q?.id) return orderStore.get(q.id) || null;
      for (const o of orderStore.values()) {
        if (matchesMongoFilter(o, q)) return o;
      }
      return null;
    };
    const p = exec();
    return {
      lean: async () => {
        const d = await p;
        return d ? (typeof d.toObject === "function" ? d.toObject() : d) : null;
      },
      then: (res, rej) => p.then(res, rej)
    };
  };

  Order.findOneAndUpdate = (filter, update) => {
    const exec = async () => {
      const o = orderStore.get(filter.id);
      if (!o) return null;
      if (filter.status && !matchesMongoFilter(o.toObject(), { status: filter.status })) return null;
      if (filter.shipmentStatus && !matchesMongoFilter(o.toObject(), { shipmentStatus: filter.shipmentStatus })) return null;
      if (filter.inventoryRestored?.$ne === true && o.inventoryRestored === true) return null;
      const sr = o.shiprocket || {};
      if (filter["shiprocket.bookingLockKey"] !== undefined) {
        if (sr.bookingLockKey !== filter["shiprocket.bookingLockKey"]) return null;
      }
      const isFreeOrExpired =
        !sr.bookingLockKey ||
        !sr.lockExpiresAt ||
        new Date(sr.lockExpiresAt).getTime() <= Date.now();
      if (Array.isArray(filter.$and)) {
        if (!isFreeOrExpired) return null;
        if (sr.pendingOperation) return null;
        if (["in_progress", "ambiguous_timeout", "local_save_failed"].includes(sr.operationState)) return null;
      } else if (Array.isArray(filter.$or)) {
        if (!isFreeOrExpired) return null;
      }
      const next = o.toObject();
      for (const [k, v] of Object.entries(update?.$set || {})) {
        if (k.startsWith("shiprocket.")) {
          next.shiprocket = next.shiprocket || {};
          next.shiprocket[k.slice("shiprocket.".length)] = v;
        } else {
          next[k] = v;
        }
      }
      const saved = makeOrderDoc(next);
      orderStore.set(next.id, saved);
      return saved;
    };
    const p = exec();
    return {
      lean: async () => {
        const d = await p;
        return d ? d.toObject() : null;
      },
      then: (res, rej) => p.then(res, rej)
    };
  };
  Order.updateOne = async (filter, update) => {
    const o = orderStore.get(filter.id);
    if (!o) return { matchedCount: 0, modifiedCount: 0 };
    if (filter["shiprocket.bookingLockKey"] !== undefined && o.shiprocket?.bookingLockKey !== filter["shiprocket.bookingLockKey"]) {
      return { matchedCount: 0, modifiedCount: 0 };
    }
    const next = o.toObject();
    for (const [k, v] of Object.entries(update?.$set || {})) {
      if (k.startsWith("shiprocket.")) {
        next.shiprocket = next.shiprocket || {};
        next.shiprocket[k.slice("shiprocket.".length)] = v;
      } else {
        next[k] = v;
      }
    }
    orderStore.set(next.id, makeOrderDoc(next));
    return { matchedCount: 1, modifiedCount: 1 };
  };
  Order.create = async (doc) => {
    for (const o of orderStore.values()) {
      if (doc.razorpayPaymentId && o.razorpayPaymentId === doc.razorpayPaymentId) {
        const err = new Error("E11000 duplicate razorpayPaymentId");
        err.code = 11000;
        err.keyPattern = { razorpayPaymentId: 1 };
        throw err;
      }
    }
    const stored = { ...doc };
    orderStore.set(stored.id, makeOrderDoc(stored));
    return { toObject: () => stored };
  };

  let srAssignCalls = 0;
  let srShowResponse = null;
  let onSlowAssignHook = null;

  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    if (!u.startsWith("https://apiv2.shiprocket.in/v1/external")) {
      return orig.fetch(url, init);
    }
    const mk = (status, data) => ({ ok: status >= 200 && status < 300, status, json: async () => data });
    if (u.endsWith("/auth/login")) return mk(200, { token: "sr_p51_tok" });
    if (u.includes("/orders/show/")) {
      return srShowResponse ? mk(200, { data: srShowResponse }) : mk(404, { message: "Not found" });
    }
    if (u.endsWith("/courier/assign/awb")) {
      srAssignCalls += 1;
      if (onSlowAssignHook) {
        const fn = onSlowAssignHook;
        onSlowAssignHook = null;
        await fn();
      }
      return mk(200, { response: { data: { awb_code: "P51AWB_NEW", courier_name: "Delhivery" } } });
    }
    return mk(404, { message: "Unhandled" });
  };

  let rzpSeq = 0;
  paymentRouter._setRazorpayFactory(() => ({
    orders: {
      create: async (opts) => {
        rzpSeq += 1;
        return { id: `order_p51_${rzpSeq}`, amount: opts.amount, currency: opts.currency, receipt: opts.receipt };
      }
    },
    payments: {
      fetch: async (paymentId) => ({
        id: paymentId,
        order_id: `order_p51_${rzpSeq}`,
        amount: 399800,
        currency: "INR",
        status: "captured"
      })
    }
  }));

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const callApi = (method, urlPath, body, headers = {}) =>
    new Promise((resolve, reject) => {
      const payload = body ? JSON.stringify(body) : "";
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: urlPath,
          method,
          headers: {
            ...(body ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
            ...headers
          }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => (raw += c));
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw || "{}") }));
        }
      );
      req.on("error", reject);
      if (payload) req.write(payload);
      req.end();
    });

  try {
    clearIdempotencyStore();
    resetTokenCache();
    process.env.NODE_ENV = "production";
    process.env.JWT_SECRET = "vmind_test_secret_min_32_characters_long_2026";
    process.env.RAZORPAY_KEY_ID = "rzp_test_p51";
    process.env.RAZORPAY_KEY_SECRET = "rzp_p51_secret_123456";
    process.env.RAZORPAY_WEBHOOK_SECRET = "rzp_p51_wh_secret_123456";
    process.env.SHIPROCKET_ENABLED = "true";
    process.env.SHIPROCKET_EMAIL = "p51@vmind.in";
    process.env.SHIPROCKET_PASSWORD = "p51-password";

    const custToken = signToken({ _id: custId, email: "p51-cust@vmind.in", role: "customer" }, "1h");
    const adminToken = signToken({ _id: adminId, email: "p51-admin@vmind.in", role: "admin" }, "1h");

    // 1. FIX 1: Crash immediately after lock acquisition -> MongoDB already holds in_progress + pendingOperation!
    orderStore.set(
      "VM-P51CRASH",
      makeOrderDoc({
        id: "VM-P51CRASH",
        status: "Processing",
        shipmentStatus: "Created",
        paymentStatus: "Paid",
        shiprocket: { orderId: 9101, shipmentId: 9201, awb: "", bookingLockKey: "" }
      })
    );
    const acquired = await acquireShiprocketLock("VM-P51CRASH", "assign_awb", { leaseMs: 1 });
    assert.equal(Boolean(acquired?.lockKey), true);
    const dbAfterAcquire = orderStore.get("VM-P51CRASH").toObject();
    assert.equal(dbAfterAcquire.shiprocket.operationState, "in_progress");
    assert.equal(dbAfterAcquire.shiprocket.pendingOperation, "assign_awb");
    assert.equal(dbAfterAcquire.shiprocket.lockOperation, "assign_awb");

    // Simulate process crash + lease expiry; next worker recovers & reconciles AWB with 0 duplicate POSTs!
    await new Promise((r) => setTimeout(r, 15));
    // First attempt to call Case 2 with a different operation ("cancel") preserves pendingOperation="assign_awb"
    const preserveLease = await acquireShiprocketLock("VM-P51CRASH", "cancel");
    assert.equal(preserveLease.hasPriorPending, true);
    assert.equal(orderStore.get("VM-P51CRASH").shiprocket.pendingOperation, "assign_awb");
    // Reset to crashed assign_awb expired state for route-level reconciliation verification
    await Order.updateOne(
      { id: "VM-P51CRASH" },
      { $set: { "shiprocket.lockExpiresAt": new Date(Date.now() - 5000), "shiprocket.operationState": "in_progress", "shiprocket.pendingOperation": "assign_awb" } }
    );
    srAssignCalls = 0;
    srShowResponse = { id: 9101, status: "AWB ASSIGNED", shipments: [{ id: 9201, awb: "CRASH_RECOVERED_9101", courier: "BlueDart" }] };
    const crashRecoverRes = await callApi("POST", "/api/shipping/orders/VM-P51CRASH/assign-awb", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(crashRecoverRes.status, 200);
    assert.equal(crashRecoverRes.body.reconciled, true);
    assert.equal(crashRecoverRes.body.order.shiprocket.awb, "CRASH_RECOVERED_9101");
    assert.equal(srAssignCalls, 0);

    // 2. FIX 2a: Historical lock with lockExpiresAt: null is recovered and reconciled first
    orderStore.set(
      "VM-LEGACY",
      makeOrderDoc({
        id: "VM-LEGACY",
        status: "Processing",
        shipmentStatus: "Created",
        paymentStatus: "Paid",
        shiprocket: {
          orderId: 9102,
          shipmentId: 9202,
          awb: "",
          bookingLockKey: "legacy-null-expiry-lock",
          lockOperation: "assign_awb",
          lockExpiresAt: null,
          operationState: "idle"
        }
      })
    );
    srAssignCalls = 0;
    srShowResponse = { id: 9102, status: "AWB ASSIGNED", shipments: [{ id: 9202, awb: "LEGACY_RECONCILED_9102", courier: "DTDC" }] };
    const legacyRes = await callApi("POST", "/api/shipping/orders/VM-LEGACY/assign-awb", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(legacyRes.status, 200);
    assert.equal(legacyRes.body.reconciled, true);
    assert.equal(srAssignCalls, 0);

    // 3. FIX 2b: Slow earlier worker loses lease mid-flight -> returns 409 & CANNOT clear/overwrite newer worker's lock
    orderStore.set(
      "VM-RACELOCK",
      makeOrderDoc({
        id: "VM-RACELOCK",
        status: "Processing",
        shipmentStatus: "Created",
        paymentStatus: "Paid",
        shiprocket: { orderId: 9103, shipmentId: 9203, awb: "", bookingLockKey: "" }
      })
    );
    srAssignCalls = 0;
    srShowResponse = null;
    onSlowAssignHook = async () => {
      // Simulate Worker A's lease expiring and Worker B stealing ownership mid-flight!
      await Order.updateOne(
        { id: "VM-RACELOCK" },
        {
          $set: {
            "shiprocket.bookingLockKey": "worker-B-active-lock",
            "shiprocket.lockOperation": "pickup",
            "shiprocket.lockExpiresAt": new Date(Date.now() + 60000)
          }
        }
      );
    };
    const staleWorkerRes = await callApi("POST", "/api/shipping/orders/VM-RACELOCK/assign-awb", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(staleWorkerRes.status, 409);
    // Worker B's lock MUST still be intact!
    assert.equal(orderStore.get("VM-RACELOCK").shiprocket.bookingLockKey, "worker-B-active-lock");

    // Pre-mutation ownership check also blocks external call cleanly on mismatch
    await assert.rejects(
      () => assertAndRenewShiprocketLease("VM-RACELOCK", "stale-worker-A-lock", "assign_awb"),
      (err) => err?.statusCode === 409 && err?.isLeaseLost === true
    );

    // 4. FIX 3: Verify finalizes CheckoutIntent -> concurrent/delayed webhook cannot overwrite finalized status or create duplicate order/stock deduction
    process.env.SHIPROCKET_ENABLED = "false";
    const initP51 = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        firstName: "P51",
        lastName: "Cust",
        email: "p51-cust@vmind.in",
        address: "10 Road",
        city: "Jaipur",
        pincode: "302012",
        items: [{ productId: "sku-p51", size: "M", qty: 2 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(initP51.status, 200);
    const p51OrderId = initP51.body.razorpayOrder.id;
    const p51Sig = crypto.createHmac("sha256", process.env.RAZORPAY_KEY_SECRET).update(`${p51OrderId}|pay_p51_1`).digest("hex");

    const verifyOk = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: p51OrderId,
        razorpay_payment_id: "pay_p51_1",
        razorpay_signature: p51Sig,
        reconcileToken: initP51.body.reconcileToken
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(verifyOk.status, 201, JSON.stringify(verifyOk.body));
    assert.equal(intentStore.get(p51OrderId).status, "finalized");
    assert.equal(prodStore.get("sku-p51").stock, 3); // 5 - 2 = 3

    // Trigger concurrent-style delayed payment.captured webhook & payment.failed webhook
    const whCaptured = {
      event: "payment.captured",
      payload: { payment: { entity: { id: "pay_p51_1", order_id: p51OrderId, amount: 399800, currency: "INR", status: "captured" } } }
    };
    const whCapSig = crypto.createHmac("sha256", process.env.RAZORPAY_WEBHOOK_SECRET).update(JSON.stringify(whCaptured)).digest("hex");
    const whCapRes = await callApi("POST", "/api/payments/razorpay/webhook", whCaptured, { "x-razorpay-signature": whCapSig });
    assert.equal(whCapRes.status, 200);
    assert.equal(whCapRes.body.idempotent, true);

    const whFailed = {
      event: "payment.failed",
      payload: { payment: { entity: { id: "pay_p51_other", order_id: p51OrderId, amount: 399800, currency: "INR", status: "failed" } } }
    };
    const whFailSig = crypto.createHmac("sha256", process.env.RAZORPAY_WEBHOOK_SECRET).update(JSON.stringify(whFailed)).digest("hex");
    const whFailRes = await callApi("POST", "/api/payments/razorpay/webhook", whFailed, { "x-razorpay-signature": whFailSig });
    assert.equal(whFailRes.status, 200);

    // Status remains finalized, stock unchanged (3), and single order exists for p51OrderId
    assert.equal(intentStore.get(p51OrderId).status, "finalized");
    assert.equal(prodStore.get("sku-p51").stock, 3);

    // Simulate /verify hitting error handler after webhook already finalized concurrently
    const badWhMismatchOnFinalized = {
      event: "payment.captured",
      payload: { payment: { entity: { id: "pay_p51_1", order_id: p51OrderId, amount: 100, currency: "INR", status: "captured" } } }
    };
    const badCapSig = crypto.createHmac("sha256", process.env.RAZORPAY_WEBHOOK_SECRET).update(JSON.stringify(badWhMismatchOnFinalized)).digest("hex");
    await callApi("POST", "/api/payments/razorpay/webhook", badWhMismatchOnFinalized, { "x-razorpay-signature": badCapSig });
    assert.equal(intentStore.get(p51OrderId).status, "finalized"); // Still never overwritten!

    // Also simulate concurrent verify + webhook race on a second order where one finalizes and the other races in
    const initRace3 = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        firstName: "P51",
        lastName: "Race",
        email: "p51-cust@vmind.in",
        address: "10 Road",
        city: "Jaipur",
        pincode: "302012",
        items: [{ productId: "sku-p51", size: "L", qty: 2 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(initRace3.status, 200);
    const raceOrderId = initRace3.body.razorpayOrder.id;
    const raceSig = crypto.createHmac("sha256", process.env.RAZORPAY_KEY_SECRET).update(`${raceOrderId}|pay_p51_race`).digest("hex");
    const whRaceBody = {
      event: "payment.captured",
      payload: { payment: { entity: { id: "pay_p51_race", order_id: raceOrderId, amount: 399800, currency: "INR", status: "captured" } } }
    };
    const whRaceSig = crypto.createHmac("sha256", process.env.RAZORPAY_WEBHOOK_SECRET).update(JSON.stringify(whRaceBody)).digest("hex");

    const [vRace, wRace] = await Promise.all([
      callApi(
        "POST",
        "/api/payments/razorpay/verify",
        {
          razorpay_order_id: raceOrderId,
          razorpay_payment_id: "pay_p51_race",
          razorpay_signature: raceSig,
          reconcileToken: initRace3.body.reconcileToken
        },
        { Authorization: `Bearer ${custToken}` }
      ),
      callApi("POST", "/api/payments/razorpay/webhook", whRaceBody, { "x-razorpay-signature": whRaceSig })
    ]);
    assert.equal([200, 201].includes(vRace.status), true);
    assert.equal(wRace.status, 200);
    assert.equal(intentStore.get(raceOrderId).status, "finalized");
    assert.equal(prodStore.get("sku-p51").stock, 1); // 3 - 2 = 1 deducted ONCE despite concurrent verify + webhook
    const ordersForRace = Array.from(orderStore.values()).filter((o) => o.razorpayOrderId === raceOrderId);
    assert.equal(ordersForRace.length, 1);

    // 5. FIX 4: Disabled-Shiprocket cancellation MUST NOT clear another worker's active lock
    orderStore.set(
      "VM-DISLOCK",
      makeOrderDoc({
        id: "VM-DISLOCK",
        user: custId,
        email: "p51-cust@vmind.in",
        status: "Processing",
        shipmentStatus: "AWB Assigned",
        paymentStatus: "Paid",
        inventoryRestored: false,
        items: [{ productId: "sku-p51", qty: 1 }],
        shiprocket: {
          orderId: 9104,
          shipmentId: 9204,
          awb: "AWB9104",
          bookingLockKey: "other-worker-active-lock",
          lockOperation: "pickup",
          lockExpiresAt: new Date(Date.now() + 60000)
        }
      })
    );
    process.env.SHIPROCKET_ENABLED = "false";
    const disCancelRes = await callApi(
      "PATCH",
      "/api/orders/VM-DISLOCK/cancel",
      { reason: "Disabled SR test" },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(disCancelRes.status, 503);
    assert.equal(orderStore.get("VM-DISLOCK").shiprocket.bookingLockKey, "other-worker-active-lock");
    assert.equal(orderStore.get("VM-DISLOCK").cancellationState, "cancel_pending_provider");
  } finally {
    paymentRouter._resetRazorpayFactory();
    resetTokenCache();
    User.findById = orig.userFindById;
    Product.findOne = orig.prodFindOne;
    Product.findOneAndUpdate = orig.prodFindOneAndUpdate;
    Product.updateOne = orig.prodUpdateOne;
    Coupon.findOne = orig.couponFindOne;
    Order.findOne = orig.orderFindOne;
    Order.findOneAndUpdate = orig.orderFindOneAndUpdate;
    Order.updateOne = orig.orderUpdateOne;
    Order.create = orig.orderCreate;
    CheckoutIntent.create = orig.intentCreate;
    CheckoutIntent.findOne = orig.intentFindOne;
    CheckoutIntent.findOneAndUpdate = orig.intentFindOneAndUpdate;
    CheckoutIntent.updateOne = orig.intentUpdateOne;
    RollbackFailure.create = orig.rollbackCreate;
    globalThis.fetch = orig.fetch;
    clearIdempotencyStore();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Phase 5.2 Fix 1 — atomic CheckoutIntent claim without mock detection, orphaned-intent guard, and interleaved concurrency", async () => {
  const User = require("../models/User");
  const Product = require("../models/Product");
  const Coupon = require("../models/Coupon");
  const Order = require("../models/Order");
  const CheckoutIntent = require("../models/CheckoutIntent");
  const RollbackFailure = require("../models/RollbackFailure");
  const paymentRouter = require("../routes/paymentRoutes");
  const { clearIdempotencyStore } = require("../middleware/idempotency");

  const orig = {
    userFindById: User.findById,
    prodFindOne: Product.findOne,
    prodFindOneAndUpdate: Product.findOneAndUpdate,
    prodUpdateOne: Product.updateOne,
    couponFindOne: Coupon.findOne,
    orderFindOne: Order.findOne,
    orderUpdateOne: Order.updateOne,
    orderCreate: Order.create,
    intentCreate: CheckoutIntent.create,
    intentFindOne: CheckoutIntent.findOne,
    intentFindOneAndUpdate: CheckoutIntent.findOneAndUpdate,
    intentUpdateOne: CheckoutIntent.updateOne,
    rollbackCreate: RollbackFailure.create
  };

  const savedEnv = {
    NODE_ENV: process.env.NODE_ENV,
    JWT_SECRET: process.env.JWT_SECRET,
    RAZORPAY_KEY_ID: process.env.RAZORPAY_KEY_ID,
    RAZORPAY_KEY_SECRET: process.env.RAZORPAY_KEY_SECRET,
    RAZORPAY_WEBHOOK_SECRET: process.env.RAZORPAY_WEBHOOK_SECRET,
    SHIPROCKET_ENABLED: process.env.SHIPROCKET_ENABLED
  };

  const custId = "674000000000000000000061";
  const usersById = new Map([
    [custId, { _id: custId, email: "p52-buyer@vmind.in", role: "customer", name: "P52 Buyer" }]
  ]);
  const prodStore = new Map([
    ["sku-p52", { id: "sku-p52", name: "Phase 5.2 Hoodie", price: 2499, stock: 6, sizes: ["M", "L"] }]
  ]);
  const orderStore = new Map();
  const intentStore = new Map();

  let claimCallCount = 0;
  let forceZeroMatchOnce = false;
  let injectStockDelayMs = 0;

  const matchesStatusCond = (cur, cond) => {
    if (!cond) return true;
    if (typeof cond === "string") return cur === cond;
    if (Array.isArray(cond.$in)) return cond.$in.includes(cur);
    if (cond.$ne !== undefined && cur === cond.$ne) return false;
    if (Array.isArray(cond.$nin) && cond.$nin.includes(cur)) return false;
    return true;
  };

  User.findById = (id) => ({ lean: async () => usersById.get(String(id)) || null });
  Product.findOne = async (q) => prodStore.get(q.id) || null;
  Product.findOneAndUpdate = async (filter, update) => {
    if (injectStockDelayMs > 0) {
      await new Promise((r) => setTimeout(r, injectStockDelayMs));
    }
    const p = prodStore.get(filter.id);
    if (!p) return null;
    if (filter.stock && typeof filter.stock.$gte === "number" && p.stock < filter.stock.$gte) return null;
    p.stock += update?.$inc?.stock || 0;
    return { ...p };
  };
  Product.updateOne = async (filter, update) => {
    const p = prodStore.get(filter.id);
    if (p && update?.$inc?.stock !== undefined) p.stock += update.$inc.stock;
    return { matchedCount: p ? 1 : 0, modifiedCount: p ? 1 : 0 };
  };
  Coupon.findOne = async () => null;
  RollbackFailure.create = async (doc) => doc;

  CheckoutIntent.create = async (doc) => {
    const saved = { ...doc, _id: `p52_${doc.razorpayOrderId}` };
    intentStore.set(doc.razorpayOrderId, saved);
    return saved;
  };
  CheckoutIntent.findOne = (q) => {
    const exec = async () => {
      if (q?.razorpayOrderId) return intentStore.get(q.razorpayOrderId) || null;
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  CheckoutIntent.findOneAndUpdate = async (filter, update) => {
    if (forceZeroMatchOnce) {
      forceZeroMatchOnce = false;
      return null;
    }
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        if (update?.$set?.finalizationClaimId && filter.$or) {
          claimCallCount += 1;
        }
        Object.assign(it, update?.$set || {});
        return { ...it };
      }
    }
    return null;
  };
  CheckoutIntent.updateOne = async (filter, update) => {
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        Object.assign(it, update?.$set || {});
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };

  Order.findOne = (q) => {
    const exec = async () => {
      if (q?.id) return orderStore.get(q.id) || null;
      for (const o of orderStore.values()) {
        if (matchesMongoFilter(o, q)) return o;
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  Order.updateOne = async (filter, update) => {
    const o = orderStore.get(filter.id);
    if (!o) return { matchedCount: 0, modifiedCount: 0 };
    Object.assign(o, update?.$set || {});
    return { matchedCount: 1, modifiedCount: 1 };
  };
  Order.create = async (doc) => {
    for (const o of orderStore.values()) {
      if (doc.razorpayPaymentId && o.razorpayPaymentId === doc.razorpayPaymentId) {
        const err = new Error("E11000 duplicate razorpayPaymentId");
        err.code = 11000;
        err.keyPattern = { razorpayPaymentId: 1 };
        throw err;
      }
    }
    const stored = { ...doc };
    orderStore.set(stored.id, stored);
    return { toObject: () => stored };
  };

  let rzpSeq = 0;
  let fetchOrderIdMap = new Map();
  paymentRouter._setRazorpayFactory(() => ({
    orders: {
      create: async (opts) => {
        rzpSeq += 1;
        const id = `order_p52_${rzpSeq}`;
        fetchOrderIdMap.set(id, opts.amount);
        return { id, amount: opts.amount, currency: opts.currency, receipt: opts.receipt };
      }
    },
    payments: {
      fetch: async (paymentId) => {
        const oId = paymentId.startsWith("pay_race_") ? paymentId.replace("pay_race_", "") : `order_p52_${rzpSeq}`;
        return {
          id: paymentId,
          order_id: oId,
          amount: 249900,
          currency: "INR",
          status: "captured"
        };
      }
    }
  }));

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const callApi = (method, urlPath, body, headers = {}) =>
    new Promise((resolve, reject) => {
      const payload = body ? JSON.stringify(body) : "";
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: urlPath,
          method,
          headers: {
            ...(body ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
            ...headers
          }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => (raw += c));
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw || "{}") }));
        }
      );
      req.on("error", reject);
      if (payload) req.write(payload);
      req.end();
    });

  try {
    clearIdempotencyStore();
    process.env.NODE_ENV = "production";
    process.env.JWT_SECRET = "vmind_test_secret_min_32_characters_long_2026";
    process.env.RAZORPAY_KEY_ID = "rzp_test_p52";
    process.env.RAZORPAY_KEY_SECRET = "rzp_p52_secret_123456";
    process.env.RAZORPAY_WEBHOOK_SECRET = "rzp_p52_wh_secret_123456";
    process.env.SHIPROCKET_ENABLED = "false";

    const custToken = signToken({ _id: custId, email: "p52-buyer@vmind.in", role: "customer" }, "1h");
    const mkSig = (oId, pId) =>
      crypto.createHmac("sha256", process.env.RAZORPAY_KEY_SECRET).update(`${oId}|${pId}`).digest("hex");

    // 1. Conditional CheckoutIntent.findOneAndUpdate claim succeeds cleanly
    const init1 = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        firstName: "P52",
        lastName: "Buyer",
        email: "p52-buyer@vmind.in",
        address: "10 Road",
        city: "Jaipur",
        pincode: "302012",
        items: [{ productId: "sku-p52", size: "M", qty: 1 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(init1.status, 200);
    const o1 = init1.body.razorpayOrder.id;
    claimCallCount = 0;
    const v1 = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: o1,
        razorpay_payment_id: `pay_race_${o1}`,
        razorpay_signature: mkSig(o1, `pay_race_${o1}`),
        reconcileToken: init1.body.reconcileToken
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(v1.status, 201);
    assert.equal(claimCallCount, 1); // Direct atomic findOneAndUpdate used without mock-bypass
    assert.equal(intentStore.get(o1).status, "finalized");
    assert.equal(prodStore.get("sku-p52").stock, 5);

    // 2. Claim returns null (0 matched) when finalized & valid order exists -> 200 idempotent
    const v1Replay = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: o1,
        razorpay_payment_id: `pay_race_${o1}`,
        razorpay_signature: mkSig(o1, `pay_race_${o1}`),
        reconcileToken: init1.body.reconcileToken
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(v1Replay.status, 200);
    assert.equal(v1Replay.body.idempotent, true);

    // 3. Intent marked "finalized" WITHOUT associated Order (incomplete/orphaned) -> MUST NOT report 200 success!
    intentStore.set("order_orphan_52", {
      _id: "p52_order_orphan_52",
      razorpayOrderId: "order_orphan_52",
      mode: "live",
      user: custId,
      items: [{ productId: "sku-p52", name: "Phase 5.2 Hoodie", size: "M", qty: 1, price: 2499, image: "" }],
      pricing: { subtotal: 2499, discountCode: "", discountPercent: 0, discountAmount: 0, shippingFee: 0, shippingMethod: "standard", total: 2499, amountPaise: 249900 },
      expectedAmountPaise: 249900,
      currency: "INR",
      pincode: "302012",
      customerSnapshot: { customer: "P52 Buyer", email: "p52-buyer@vmind.in", address: "10 Road", city: "Jaipur" },
      status: "finalized",
      orderId: "VM-NONEXISTENT",
      razorpayPaymentId: "pay_race_order_orphan_52",
      expiresAt: new Date(Date.now() + 3600000)
    });
    const orphanVerify = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: "order_orphan_52",
        razorpay_payment_id: "pay_race_order_orphan_52",
        razorpay_signature: mkSig("order_orphan_52", "pay_race_order_orphan_52")
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(orphanVerify.status, 409);
    assert.equal(orphanVerify.body.recoverable, true);
    assert.equal(intentStore.get("order_orphan_52").status, "recovery_required");

    // 4. Conditional claim returns null on expired/failed status cleanly (0 matched documents)
    const initFailClaim = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        firstName: "P52",
        lastName: "Buyer",
        email: "p52-buyer@vmind.in",
        address: "10 Road",
        city: "Jaipur",
        pincode: "302012",
        items: [{ productId: "sku-p52", size: "L", qty: 1 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    const oFailClaim = initFailClaim.body.razorpayOrder.id;
    forceZeroMatchOnce = true;
    intentStore.get(oFailClaim).status = "failed";
    const zeroMatchRes = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: oFailClaim,
        razorpay_payment_id: `pay_race_${oFailClaim}`,
        razorpay_signature: mkSig(oFailClaim, `pay_race_${oFailClaim}`),
        reconcileToken: initFailClaim.body.reconcileToken
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(zeroMatchRes.status, 409);

    // 5. Interleaved concurrent /verify + /webhook with async delay in Product.findOneAndUpdate -> exactly 1 order & 1 stock deduction
    const initConc = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        firstName: "P52",
        lastName: "Race",
        email: "p52-buyer@vmind.in",
        address: "10 Road",
        city: "Jaipur",
        pincode: "302012",
        items: [{ productId: "sku-p52", size: "M", qty: 1 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    const oConc = initConc.body.razorpayOrder.id;
    const payConc = `pay_race_${oConc}`;
    const whBody = {
      event: "payment.captured",
      payload: { payment: { entity: { id: payConc, order_id: oConc, amount: 249900, currency: "INR", status: "captured" } } }
    };
    const whSig = crypto.createHmac("sha256", process.env.RAZORPAY_WEBHOOK_SECRET).update(JSON.stringify(whBody)).digest("hex");

    injectStockDelayMs = 25;
    const [rVerify, rWebhook] = await Promise.all([
      callApi(
        "POST",
        "/api/payments/razorpay/verify",
        {
          razorpay_order_id: oConc,
          razorpay_payment_id: payConc,
          razorpay_signature: mkSig(oConc, payConc),
          reconcileToken: initConc.body.reconcileToken
        },
        { Authorization: `Bearer ${custToken}`, "X-Idempotency-Key": "p52_conc_verify" }
      ),
      callApi("POST", "/api/payments/razorpay/webhook", whBody, { "x-razorpay-signature": whSig })
    ]);
    injectStockDelayMs = 0;

    assert.equal([200, 201, 409].includes(rVerify.status), true);
    if (rVerify.status === 409) {
      assert.equal(rVerify.body.code, "FINALIZATION_IN_PROGRESS");
    }
    assert.equal(rWebhook.status, 200);
    assert.equal(intentStore.get(oConc).status, "finalized");
    assert.equal(prodStore.get("sku-p52").stock, 4); // 5 -> 4 deducted ONCE across interleaved verify + webhook
    assert.equal(Array.from(orderStore.values()).filter((o) => o.razorpayOrderId === oConc).length, 1);
  } finally {
    paymentRouter._resetRazorpayFactory();
    User.findById = orig.userFindById;
    Product.findOne = orig.prodFindOne;
    Product.findOneAndUpdate = orig.prodFindOneAndUpdate;
    Product.updateOne = orig.prodUpdateOne;
    Coupon.findOne = orig.couponFindOne;
    Order.findOne = orig.orderFindOne;
    Order.updateOne = orig.orderUpdateOne;
    Order.create = orig.orderCreate;
    CheckoutIntent.create = orig.intentCreate;
    CheckoutIntent.findOne = orig.intentFindOne;
    CheckoutIntent.findOneAndUpdate = orig.intentFindOneAndUpdate;
    CheckoutIntent.updateOne = orig.intentUpdateOne;
    RollbackFailure.create = orig.rollbackCreate;
    clearIdempotencyStore();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Phase 5.2 Fix 2 & 3 — cancellation recovery before mutation, cross-op AWB/provider metadata persistence, and aborting on DB persistence failure", async () => {
  const User = require("../models/User");
  const Product = require("../models/Product");
  const Order = require("../models/Order");
  const RollbackFailure = require("../models/RollbackFailure");
  const { resetTokenCache } = require("../config/shiprocket");
  const { clearIdempotencyStore } = require("../middleware/idempotency");

  const orig = {
    userFindById: User.findById,
    prodUpdateOne: Product.updateOne,
    orderFindOne: Order.findOne,
    orderFindOneAndUpdate: Order.findOneAndUpdate,
    orderUpdateOne: Order.updateOne,
    rollbackCreate: RollbackFailure.create,
    fetch: globalThis.fetch
  };

  const savedEnv = {
    JWT_SECRET: process.env.JWT_SECRET,
    SHIPROCKET_ENABLED: process.env.SHIPROCKET_ENABLED,
    SHIPROCKET_EMAIL: process.env.SHIPROCKET_EMAIL,
    SHIPROCKET_PASSWORD: process.env.SHIPROCKET_PASSWORD
  };

  const custId = "674000000000000000000071";
  const adminId = "674000000000000000000072";
  const usersById = new Map([
    [custId, { _id: custId, email: "p52sr-cust@vmind.in", role: "customer", name: "SR Buyer" }],
    [adminId, { _id: adminId, email: "p52sr-admin@vmind.in", role: "admin", name: "SR Admin" }]
  ]);
  const prodStore = new Map([["sku-p52sr", { id: "sku-p52sr", name: "Recovery Tee", stock: 10 }]]);
  const orderStore = new Map();

  let srCancelCalls = 0;
  let srShowCalls = 0;
  let srShowMode = "ok"; // "ok" | "timeout" | "not_found"
  let srShowData = null;
  let persistedAwbSeenDuringCancelPost = "";
  let persistedPendingOpSeenDuringCancelPost = "";
  let onReconcileHook = null;
  let throwOnRenewUpdate = false;

  const makeDoc = (raw) => ({
    ...raw,
    toObject() {
      const clone = { ...this };
      delete clone.toObject;
      delete clone.save;
      delete clone.lean;
      return clone;
    },
    async save() {
      orderStore.set(this.id, makeDoc(this.toObject()));
      return this;
    }
  });

  User.findById = (id) => ({ lean: async () => usersById.get(String(id)) || null });
  Product.updateOne = async (filter, update) => {
    const p = prodStore.get(filter.id);
    if (p && update?.$inc?.stock !== undefined) p.stock += update.$inc.stock;
    return { matchedCount: p ? 1 : 0, modifiedCount: p ? 1 : 0 };
  };
  RollbackFailure.create = async (doc) => doc;
  Order.findOne = (q) => {
    const exec = async () => (q?.id ? orderStore.get(q.id) || null : null);
    const p = exec();
    return {
      lean: async () => {
        const d = await p;
        return d ? d.toObject() : null;
      },
      then: (res, rej) => p.then(res, rej)
    };
  };
  Order.findOneAndUpdate = (filter, update) => {
    const exec = async () => {
      if (throwOnRenewUpdate && filter["shiprocket.bookingLockKey"] !== undefined && update?.$set?.["shiprocket.pendingOperation"]) {
        throw new Error("Simulated MongoDB write outage while persisting reconciled metadata");
      }
      const o = orderStore.get(filter.id);
      if (!o) return null;
      if (filter.status && !matchesMongoFilter(o.toObject(), { status: filter.status })) return null;
      if (filter.shipmentStatus && !matchesMongoFilter(o.toObject(), { shipmentStatus: filter.shipmentStatus })) return null;
      if (filter.inventoryRestored?.$ne === true && o.inventoryRestored === true) return null;
      const sr = o.shiprocket || {};
      if (filter["shiprocket.bookingLockKey"] !== undefined) {
        if (sr.bookingLockKey !== filter["shiprocket.bookingLockKey"]) return null;
      }
      const isFreeOrExpired =
        !sr.bookingLockKey ||
        !sr.lockExpiresAt ||
        new Date(sr.lockExpiresAt).getTime() <= Date.now();
      if (Array.isArray(filter.$and)) {
        if (!isFreeOrExpired) return null;
        if (sr.pendingOperation) return null;
        if (["in_progress", "ambiguous_timeout", "local_save_failed"].includes(sr.operationState)) return null;
      } else if (Array.isArray(filter.$or)) {
        if (!isFreeOrExpired) return null;
      }
      const next = o.toObject();
      for (const [k, v] of Object.entries(update?.$set || {})) {
        if (k.startsWith("shiprocket.")) {
          next.shiprocket = next.shiprocket || {};
          next.shiprocket[k.slice("shiprocket.".length)] = v;
        } else {
          next[k] = v;
        }
      }
      const saved = makeDoc(next);
      orderStore.set(next.id, saved);
      return saved;
    };
    const p = exec();
    return {
      lean: async () => {
        const d = await p;
        return d ? d.toObject() : null;
      },
      then: (res, rej) => p.then(res, rej)
    };
  };
  Order.updateOne = async (filter, update) => {
    const o = orderStore.get(filter.id);
    if (!o) return { matchedCount: 0, modifiedCount: 0 };
    if (filter["shiprocket.bookingLockKey"] !== undefined && o.shiprocket?.bookingLockKey !== filter["shiprocket.bookingLockKey"]) {
      return { matchedCount: 0, modifiedCount: 0 };
    }
    const next = o.toObject();
    for (const [k, v] of Object.entries(update?.$set || {})) {
      if (k.startsWith("shiprocket.")) {
        next.shiprocket = next.shiprocket || {};
        next.shiprocket[k.slice("shiprocket.".length)] = v;
      } else {
        next[k] = v;
      }
    }
    orderStore.set(next.id, makeDoc(next));
    return { matchedCount: 1, modifiedCount: 1 };
  };

  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    if (!u.startsWith("https://apiv2.shiprocket.in/v1/external")) {
      return orig.fetch(url, init);
    }
    const mk = (status, data) => ({ ok: status >= 200 && status < 300, status, json: async () => data });
    if (u.endsWith("/auth/login")) return mk(200, { token: "sr_p52_tok" });
    if (u.includes("/orders/show/") || u.includes("/orders?search=")) {
      srShowCalls += 1;
      if (onReconcileHook) {
        const fn = onReconcileHook;
        onReconcileHook = null;
        await fn();
      }
      if (srShowMode === "timeout") {
        const err = new Error("aborted");
        err.name = "AbortError";
        throw err;
      }
      if (srShowMode === "ok" && srShowData) {
        return u.includes("search=") ? mk(200, { data: [srShowData] }) : mk(200, { data: srShowData });
      }
      return u.includes("search=") ? mk(200, { data: [] }) : mk(404, { message: "Not found" });
    }
    if (u.endsWith("/orders/cancel")) {
      srCancelCalls += 1;
      const bodyObj = JSON.parse(init.body || "{}");
      const targetSrId = bodyObj?.ids?.[0];
      for (const ord of orderStore.values()) {
        if (ord.shiprocket?.orderId === targetSrId) {
          persistedAwbSeenDuringCancelPost = ord.shiprocket?.awb || ord.awb || "";
          persistedPendingOpSeenDuringCancelPost = ord.shiprocket?.pendingOperation || "";
        }
      }
      return mk(200, { message: "Cancelled at Shiprocket" });
    }
    return mk(404, { message: "Unhandled" });
  };

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const callApi = (method, urlPath, body, headers = {}) =>
    new Promise((resolve, reject) => {
      const payload = body ? JSON.stringify(body) : "";
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: urlPath,
          method,
          headers: {
            ...(body ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
            ...headers
          }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => (raw += c));
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw || "{}") }));
        }
      );
      req.on("error", reject);
      if (payload) req.write(payload);
      req.end();
    });

  try {
    clearIdempotencyStore();
    resetTokenCache();
    process.env.JWT_SECRET = "vmind_test_secret_min_32_characters_long_2026";
    process.env.SHIPROCKET_ENABLED = "true";
    process.env.SHIPROCKET_EMAIL = "p52sr@vmind.in";
    process.env.SHIPROCKET_PASSWORD = "p52sr-password";

    const custToken = signToken({ _id: custId, email: "p52sr-cust@vmind.in", role: "customer" }, "1h");
    const adminToken = signToken({ _id: adminId, email: "p52sr-admin@vmind.in", role: "admin" }, "1h");

    // 1. Recovery after crashed cancellation when provider NOT yet cancelled -> reconciles first, then calls POST cancel ONCE
    orderStore.set(
      "VM-P52CR1",
      makeDoc({
        id: "VM-P52CR1",
        user: custId,
        email: "p52sr-cust@vmind.in",
        status: "Processing",
        shipmentStatus: "Created",
        paymentStatus: "Paid",
        inventoryRestored: false,
        items: [{ productId: "sku-p52sr", qty: 1 }],
        shiprocket: {
          orderId: 5201,
          shipmentId: 6201,
          bookingLockKey: "crashed-cancel-1",
          lockExpiresAt: new Date(Date.now() - 10000),
          operationState: "in_progress",
          pendingOperation: "cancel"
        }
      })
    );
    srCancelCalls = 0;
    srShowCalls = 0;
    srShowMode = "ok";
    srShowData = { id: 5201, status: "NEW", shipments: [{ id: 6201, awb: "" }] };
    const cr1Res = await callApi("PATCH", "/api/orders/VM-P52CR1/cancel", { reason: "Recover crashed cancel" }, { Authorization: `Bearer ${custToken}` });
    assert.equal(cr1Res.status, 200);
    assert.equal(srShowCalls >= 1, true);
    assert.equal(srCancelCalls, 1);
    assert.equal(orderStore.get("VM-P52CR1").status, "Cancelled");
    assert.equal(orderStore.get("VM-P52CR1").shipmentStatus, "Cancelled");
    assert.equal(prodStore.get("sku-p52sr").stock, 11);

    // 2. Provider ALREADY confirms cancellation -> 0 duplicate POST /orders/cancel calls!
    orderStore.set(
      "VM-P52DONE",
      makeDoc({
        id: "VM-P52DONE",
        user: custId,
        email: "p52sr-cust@vmind.in",
        status: "Processing",
        shipmentStatus: "Created",
        paymentStatus: "Paid",
        inventoryRestored: false,
        items: [{ productId: "sku-p52sr", qty: 2 }],
        shiprocket: {
          orderId: 5202,
          shipmentId: 6202,
          bookingLockKey: "crashed-cancel-2",
          lockExpiresAt: new Date(Date.now() - 10000),
          operationState: "ambiguous_timeout",
          pendingOperation: "cancel"
        }
      })
    );
    srCancelCalls = 0;
    srShowMode = "ok";
    srShowData = { id: 5202, status: "CANCELED", shipments: [{ id: 6202, awb: "" }] };
    const alreadyCanceledRes = await callApi("PATCH", "/api/orders/VM-P52DONE/cancel", { reason: "Duplicate avoid" }, { Authorization: `Bearer ${custToken}` });
    assert.equal(alreadyCanceledRes.status, 200);
    assert.equal(srCancelCalls, 0); // ZERO external POST /orders/cancel calls
    assert.equal(orderStore.get("VM-P52DONE").status, "Cancelled");
    assert.equal(orderStore.get("VM-P52DONE").shipmentStatus, "Cancelled");
    assert.equal(prodStore.get("sku-p52sr").stock, 13);

    // 3. Crashed AWB assignment followed by customer cancellation -> recovers & persists AWB, then cancels cleanly
    orderStore.set(
      "VM-P52AWB",
      makeDoc({
        id: "VM-P52AWB",
        user: custId,
        email: "p52sr-cust@vmind.in",
        status: "Processing",
        shipmentStatus: "Created",
        paymentStatus: "Paid",
        inventoryRestored: false,
        items: [{ productId: "sku-p52sr", qty: 1 }],
        shiprocket: {
          orderId: 5203,
          shipmentId: 6203,
          awb: "",
          bookingLockKey: "crashed-awb-lock",
          lockExpiresAt: new Date(Date.now() - 10000),
          operationState: "in_progress",
          pendingOperation: "assign_awb"
        }
      })
    );
    srCancelCalls = 0;
    persistedAwbSeenDuringCancelPost = "";
    srShowData = { id: 5203, status: "AWB ASSIGNED", shipments: [{ id: 6203, awb: "RECOVERED_AWB_5203", courier: "Xpressbees" }] };
    const awbThenCancelRes = await callApi("PATCH", "/api/orders/VM-P52AWB/cancel", { reason: "Cancel after crashed AWB" }, { Authorization: `Bearer ${custToken}` });
    assert.equal(awbThenCancelRes.status, 200);
    assert.equal(srCancelCalls, 1);
    assert.equal(persistedAwbSeenDuringCancelPost, "RECOVERED_AWB_5203");
    assert.equal(awbThenCancelRes.body.order.shiprocket.awb, "RECOVERED_AWB_5203");
    assert.equal(awbThenCancelRes.body.order.shipmentStatus, "Cancelled");
    assert.equal(prodStore.get("sku-p52sr").stock, 14);

    // 4. Ambiguous provider state on reconcile -> retains ambiguous state & does NOT call POST /orders/cancel
    orderStore.set(
      "VM-P52AMB",
      makeDoc({
        id: "VM-P52AMB",
        user: custId,
        email: "p52sr-cust@vmind.in",
        status: "Processing",
        shipmentStatus: "Created",
        paymentStatus: "Paid",
        inventoryRestored: false,
        items: [{ productId: "sku-p52sr", qty: 1 }],
        shiprocket: {
          orderId: 5204,
          shipmentId: 6204,
          bookingLockKey: "crashed-amb-lock",
          lockExpiresAt: new Date(Date.now() - 10000),
          operationState: "in_progress",
          pendingOperation: "assign_awb"
        }
      })
    );
    srCancelCalls = 0;
    srShowMode = "timeout";
    const ambRes = await callApi("PATCH", "/api/orders/VM-P52AMB/cancel", { reason: "Amb timeout" }, { Authorization: `Bearer ${custToken}` });
    srShowMode = "ok";
    assert.equal(ambRes.status, 504);
    assert.equal(ambRes.body.recoverable, true);
    assert.equal(srCancelCalls, 0);
    assert.equal(orderStore.get("VM-P52AMB").status, "Processing");
    assert.equal(orderStore.get("VM-P52AMB").shiprocket.operationState, "ambiguous_timeout");
    assert.equal(orderStore.get("VM-P52AMB").shiprocket.pendingOperation, "assign_awb");
    assert.equal(prodStore.get("sku-p52sr").stock, 14);

    // 5. Another worker owns active lock -> cancellation blocked (409) & active lock untouched
    orderStore.set(
      "VM-P52LOCKED",
      makeDoc({
        id: "VM-P52LOCKED",
        user: custId,
        email: "p52sr-cust@vmind.in",
        status: "Processing",
        shipmentStatus: "AWB Assigned",
        paymentStatus: "Paid",
        inventoryRestored: false,
        items: [{ productId: "sku-p52sr", qty: 1 }],
        shiprocket: {
          orderId: 5205,
          shipmentId: 6205,
          awb: "AWB5205",
          bookingLockKey: "active-worker-B-key",
          lockExpiresAt: new Date(Date.now() + 60000),
          operationState: "in_progress",
          pendingOperation: "pickup"
        }
      })
    );
    srCancelCalls = 0;
    srShowCalls = 0;
    const lockedCancelRes = await callApi("PATCH", "/api/orders/VM-P52LOCKED/cancel", { reason: "Locked test" }, { Authorization: `Bearer ${custToken}` });
    assert.equal(lockedCancelRes.status, 409);
    assert.equal(srShowCalls, 0);
    assert.equal(srCancelCalls, 0);
    assert.equal(orderStore.get("VM-P52LOCKED").shiprocket.bookingLockKey, "active-worker-B-key");

    // 6. Cross-operation recovery on POST /api/shipping/orders/:orderId/cancel:
    //    (a) Reclaims expired assign_awb lock, persists recovered AWB BEFORE calling cancel POST
    orderStore.set(
      "VM-SRXOP1",
      makeDoc({
        id: "VM-SRXOP1",
        status: "Processing",
        shipmentStatus: "Created",
        paymentStatus: "Paid",
        shiprocket: {
          orderId: 5206,
          shipmentId: 6206,
          awb: "",
          bookingLockKey: "expired-awb-lock",
          lockExpiresAt: new Date(Date.now() - 10000),
          operationState: "in_progress",
          pendingOperation: "assign_awb"
        }
      })
    );
    srCancelCalls = 0;
    persistedAwbSeenDuringCancelPost = "";
    persistedPendingOpSeenDuringCancelPost = "";
    srShowData = { id: 5206, status: "AWB ASSIGNED", shipments: [{ id: 6206, awb: "CROSS_OP_AWB_5206", courier: "Delhivery" }] };
    const srXopRes = await callApi("POST", "/api/shipping/orders/VM-SRXOP1/cancel", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(srXopRes.status, 200);
    assert.equal(srCancelCalls, 1);
    assert.equal(persistedAwbSeenDuringCancelPost, "CROSS_OP_AWB_5206");
    assert.equal(persistedPendingOpSeenDuringCancelPost, "cancel");
    assert.equal(srXopRes.body.order.shiprocket.awb, "CROSS_OP_AWB_5206");
    assert.equal(srXopRes.body.order.shipmentStatus, "Cancelled");

    //    (b) DB persistence failure before replacing pendingOperation aborts cleanly with 0 external POST calls
    orderStore.set(
      "VM-SRDBFAIL",
      makeDoc({
        id: "VM-SRDBFAIL",
        status: "Processing",
        shipmentStatus: "Created",
        paymentStatus: "Paid",
        shiprocket: {
          orderId: 5207,
          shipmentId: 6207,
          awb: "",
          bookingLockKey: "expired-awb-dbfail",
          lockExpiresAt: new Date(Date.now() - 10000),
          operationState: "in_progress",
          pendingOperation: "assign_awb"
        }
      })
    );
    srCancelCalls = 0;
    srShowData = { id: 5207, status: "AWB ASSIGNED", shipments: [{ id: 6207, awb: "AWB5207", courier: "DTDC" }] };
    throwOnRenewUpdate = true;
    const dbFailCancelRes = await callApi("POST", "/api/shipping/orders/VM-SRDBFAIL/cancel", {}, { Authorization: `Bearer ${adminToken}` });
    throwOnRenewUpdate = false;
    assert.equal(dbFailCancelRes.status, 500);
    assert.equal(dbFailCancelRes.body.recoverable, true);
    assert.equal(srCancelCalls, 0);

    //    (c) Stale worker loses ownership mid-reconcile -> 409, 0 cancel POSTs, newer worker lock preserved
    orderStore.set(
      "VM-SRSTALE",
      makeDoc({
        id: "VM-SRSTALE",
        status: "Processing",
        shipmentStatus: "Created",
        paymentStatus: "Paid",
        shiprocket: {
          orderId: 5208,
          shipmentId: 6208,
          awb: "",
          bookingLockKey: "expired-awb-stale",
          lockExpiresAt: new Date(Date.now() - 10000),
          operationState: "in_progress",
          pendingOperation: "assign_awb"
        }
      })
    );
    srCancelCalls = 0;
    srShowData = { id: 5208, status: "AWB ASSIGNED", shipments: [{ id: 6208, awb: "AWB5208", courier: "BlueDart" }] };
    onReconcileHook = async () => {
      await Order.updateOne(
        { id: "VM-SRSTALE" },
        {
          $set: {
            "shiprocket.bookingLockKey": "newer-worker-lock",
            "shiprocket.lockExpiresAt": new Date(Date.now() + 60000)
          }
        }
      );
    };
    const staleMidReconcileRes = await callApi("POST", "/api/shipping/orders/VM-SRSTALE/cancel", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(staleMidReconcileRes.status, 409);
    assert.equal(srCancelCalls, 0);
    assert.equal(orderStore.get("VM-SRSTALE").shiprocket.bookingLockKey, "newer-worker-lock");
  } finally {
    resetTokenCache();
    User.findById = orig.userFindById;
    Product.updateOne = orig.prodUpdateOne;
    Order.findOne = orig.orderFindOne;
    Order.findOneAndUpdate = orig.orderFindOneAndUpdate;
    Order.updateOne = orig.orderUpdateOne;
    RollbackFailure.create = orig.rollbackCreate;
    globalThis.fetch = orig.fetch;
    clearIdempotencyStore();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Phase 5.4 — Razorpay exclusive finalization lease, deterministic verify/webhook concurrency, stale recovery, and owner fencing", async () => {
  const User = require("../models/User");
  const Product = require("../models/Product");
  const Coupon = require("../models/Coupon");
  const Order = require("../models/Order");
  const CheckoutIntent = require("../models/CheckoutIntent");
  const RollbackFailure = require("../models/RollbackFailure");
  const paymentRouter = require("../routes/paymentRoutes");
  const {
    acquireCheckoutFinalizationLease,
    assertAndRenewCheckoutFinalizationLease,
    markCheckoutFinalizedWithClaim,
    markCheckoutRecoveryWithClaim,
    finalizeVerifiedOrder
  } = require("../utils/orderHelper");
  const { clearIdempotencyStore } = require("../middleware/idempotency");

  const orig = {
    userFindById: User.findById,
    prodFindOne: Product.findOne,
    prodFindOneAndUpdate: Product.findOneAndUpdate,
    prodUpdateOne: Product.updateOne,
    couponFindOne: Coupon.findOne,
    couponFindOneAndUpdate: Coupon.findOneAndUpdate,
    couponUpdateOne: Coupon.updateOne,
    orderFindOne: Order.findOne,
    orderUpdateOne: Order.updateOne,
    orderCreate: Order.create,
    intentCreate: CheckoutIntent.create,
    intentFindOne: CheckoutIntent.findOne,
    intentFindOneAndUpdate: CheckoutIntent.findOneAndUpdate,
    intentUpdateOne: CheckoutIntent.updateOne,
    rollbackCreate: RollbackFailure.create
  };

  const savedEnv = {
    NODE_ENV: process.env.NODE_ENV,
    JWT_SECRET: process.env.JWT_SECRET,
    RAZORPAY_KEY_ID: process.env.RAZORPAY_KEY_ID,
    RAZORPAY_KEY_SECRET: process.env.RAZORPAY_KEY_SECRET,
    RAZORPAY_WEBHOOK_SECRET: process.env.RAZORPAY_WEBHOOK_SECRET,
    SHIPROCKET_ENABLED: process.env.SHIPROCKET_ENABLED
  };

  const custId = "674000000000000000000074";
  const usersById = new Map([
    [custId, { _id: custId, email: "p54-buyer@vmind.in", role: "customer", name: "P54 Buyer" }]
  ]);
  const prodStore = new Map();
  const couponStore = new Map();
  const orderStore = new Map();
  const intentStore = new Map();

  let claimAcquireCount = 0;
  let orderCreateCallCount = 0;
  let minStockObserved = Infinity;
  let stockGateDeferred = null;
  let orderGateDeferred = null;
  let simulateCrashOnOrderCreate = false;

  const createDeferred = () => {
    let resolve;
    const promise = new Promise((r) => {
      resolve = r;
    });
    return { promise, resolve };
  };
  const waitBarrier = (promise, label) =>
    Promise.race([
      promise,
      new Promise((_, rej) => setTimeout(() => rej(new Error(`Timeout waiting for barrier: ${label}`)), 3000))
    ]);

  User.findById = (id) => ({ lean: async () => usersById.get(String(id)) || null });
  Product.findOne = async (q) => prodStore.get(q.id) || null;
  Product.findOneAndUpdate = async (filter, update) => {
    const p = prodStore.get(filter.id);
    if (!p) return null;
    if (filter.stock && typeof filter.stock.$gte === "number" && p.stock < filter.stock.$gte) return null;
    p.stock += update?.$inc?.stock || 0;
    minStockObserved = Math.min(minStockObserved, p.stock);
    if (stockGateDeferred) {
      const gate = stockGateDeferred;
      stockGateDeferred = null;
      gate.notifyEntered?.();
      await gate.promise;
    }
    return { ...p };
  };
  Product.updateOne = async (filter, update) => {
    const p = prodStore.get(filter.id);
    if (p && update?.$inc?.stock !== undefined) p.stock += update.$inc.stock;
    return { matchedCount: p ? 1 : 0, modifiedCount: p ? 1 : 0 };
  };
  Coupon.findOne = async (q) => {
    const c = couponStore.get(String(q?.code || "").toUpperCase());
    return c && (!q.status || c.status === q.status) ? { ...c } : null;
  };
  Coupon.findOneAndUpdate = async (filter, update) => {
    const c = couponStore.get(String(filter?.code || "").toUpperCase());
    if (!c || c.status !== filter.status) return null;
    if (c.maxUses !== null && c.maxUses !== undefined && c.uses >= c.maxUses) return null;
    c.uses += update?.$inc?.uses || 0;
    return { ...c };
  };
  Coupon.updateOne = async (filter, update) => {
    const c = couponStore.get(String(filter?.code || "").toUpperCase());
    if (c && update?.$inc?.uses !== undefined) c.uses += update.$inc.uses;
    return { matchedCount: c ? 1 : 0, modifiedCount: c ? 1 : 0 };
  };
  RollbackFailure.create = async (d) => d;

  CheckoutIntent.create = async (doc) => {
    const saved = { ...doc, _id: `p54_${doc.razorpayOrderId}` };
    intentStore.set(doc.razorpayOrderId, saved);
    return saved;
  };
  CheckoutIntent.findOne = (q) => {
    const exec = async () => {
      if (q?.razorpayOrderId) {
        const doc = intentStore.get(q.razorpayOrderId);
        return doc ? { ...doc } : null;
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  CheckoutIntent.findOneAndUpdate = async (filter, update) => {
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        if (update?.$set?.finalizationClaimId && filter.$or) {
          claimAcquireCount += 1;
        }
        Object.assign(it, update?.$set || {});
        return { ...it };
      }
    }
    return null;
  };
  CheckoutIntent.updateOne = async (filter, update) => {
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        Object.assign(it, update?.$set || {});
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };

  Order.findOne = (q) => {
    const exec = async () => {
      if (q?.id) return orderStore.get(q.id) || null;
      for (const o of orderStore.values()) {
        if (matchesMongoFilter(o, q)) return o;
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  Order.updateOne = async (filter, update) => {
    const o = orderStore.get(filter.id);
    if (!o) return { matchedCount: 0, modifiedCount: 0 };
    Object.assign(o, update?.$set || {});
    return { matchedCount: 1, modifiedCount: 1 };
  };
  Order.create = async (doc) => {
    orderCreateCallCount += 1;
    if (orderGateDeferred) {
      const gate = orderGateDeferred;
      orderGateDeferred = null;
      gate.notifyEntered?.();
      await gate.promise;
    }
    if (simulateCrashOnOrderCreate) {
      simulateCrashOnOrderCreate = false;
      throw new Error("Simulated abrupt failure after claim before Order.create");
    }
    for (const o of orderStore.values()) {
      if (doc.razorpayPaymentId && o.razorpayPaymentId === doc.razorpayPaymentId) {
        const err = new Error("E11000 duplicate razorpayPaymentId");
        err.code = 11000;
        err.keyPattern = { razorpayPaymentId: 1 };
        throw err;
      }
    }
    const stored = { ...doc };
    orderStore.set(stored.id, stored);
    return { toObject: () => stored };
  };

  let rzpSeq = 0;
  const amountByOrderId = new Map();
  paymentRouter._setRazorpayFactory(() => ({
    orders: {
      create: async (opts) => {
        rzpSeq += 1;
        const id = `order_p54_${rzpSeq}`;
        amountByOrderId.set(id, opts.amount);
        return { id, amount: opts.amount, currency: opts.currency, receipt: opts.receipt };
      }
    },
    payments: {
      fetch: async (paymentId) => {
        const match = String(paymentId).match(/(order_p54_\d+)/);
        const orderId = match ? match[1] : `order_p54_${rzpSeq}`;
        return {
          id: paymentId,
          order_id: orderId,
          amount: amountByOrderId.get(orderId) || 199900,
          currency: "INR",
          status: "captured"
        };
      }
    }
  }));

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const callApi = (method, urlPath, body, headers = {}) =>
    new Promise((resolve, reject) => {
      const payload = body ? JSON.stringify(body) : "";
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: urlPath,
          method,
          headers: {
            ...(body ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
            ...headers
          }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => (raw += c));
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw || "{}") }));
        }
      );
      req.on("error", reject);
      if (payload) req.write(payload);
      req.end();
    });

  try {
    clearIdempotencyStore();
    process.env.NODE_ENV = "production";
    process.env.JWT_SECRET = "vmind_test_secret_min_32_characters_long_2026";
    process.env.RAZORPAY_KEY_ID = "rzp_test_p54";
    process.env.RAZORPAY_KEY_SECRET = "rzp_p54_secret_123456";
    process.env.RAZORPAY_WEBHOOK_SECRET = "rzp_p54_wh_secret_123456";
    process.env.SHIPROCKET_ENABLED = "false";

    const custToken = signToken({ _id: custId, email: "p54-buyer@vmind.in", role: "customer" }, "1h");
    const mkSig = (oId, pId) =>
      crypto.createHmac("sha256", process.env.RAZORPAY_KEY_SECRET).update(`${oId}|${pId}`).digest("hex");
    const mkWhSig = (payload) =>
      crypto.createHmac("sha256", process.env.RAZORPAY_WEBHOOK_SECRET).update(JSON.stringify(payload)).digest("hex");

    // 1. Verify + Webhook concurrently with stock = 1: webhook enters & pauses inside Order.create, verify sees FINALIZATION_IN_PROGRESS (no false OOS 400!)
    prodStore.set("sku-p54-last", { id: "sku-p54-last", name: "Last Drop Piece", price: 1999, stock: 1, sizes: ["M"] });
    couponStore.set("P54TEN", { code: "P54TEN", status: "Active", discount: 10, maxUses: 1, uses: 0 });
    const init1 = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        firstName: "Race",
        lastName: "One",
        email: "p54-buyer@vmind.in",
        address: "10 Rd",
        city: "Jaipur",
        pincode: "302012",
        discountCode: "P54TEN",
        items: [{ productId: "sku-p54-last", size: "M", qty: 1 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(init1.status, 200);
    const o1 = init1.body.razorpayOrder.id;
    const pay1 = `pay_${o1}`;
    const wh1 = {
      event: "payment.captured",
      payload: { payment: { entity: { id: pay1, order_id: o1, amount: init1.body.pricing.amountPaise, currency: "INR", status: "captured" } } }
    };

    claimAcquireCount = 0;
    orderCreateCallCount = 0;
    const enteredOrderBarrier1 = createDeferred();
    const releaseOrderBarrier1 = createDeferred();
    orderGateDeferred = {
      promise: releaseOrderBarrier1.promise,
      notifyEntered: () => enteredOrderBarrier1.resolve()
    };

    const webhookP1 = callApi("POST", "/api/payments/razorpay/webhook", wh1, { "x-razorpay-signature": mkWhSig(wh1) });
    await waitBarrier(enteredOrderBarrier1.promise, "barrier1");

    // Now webhook holds the active lease and stock is already 0! Verify runs right now:
    const verifyRes1 = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: o1,
        razorpay_payment_id: pay1,
        razorpay_signature: mkSig(o1, pay1),
        reconcileToken: init1.body.reconcileToken
      },
      { Authorization: `Bearer ${custToken}` }
    );
    releaseOrderBarrier1.resolve();
    const webhookRes1 = await webhookP1;

    assert.equal(claimAcquireCount, 1); // ONLY webhook acquired exclusive lease
    assert.equal(orderCreateCallCount, 1);
    assert.equal(verifyRes1.status, 409);
    assert.equal(verifyRes1.body.code, "FINALIZATION_IN_PROGRESS"); // Never false OOS 400!
    assert.equal(verifyRes1.body.status, "finalization_in_progress");
    assert.equal(webhookRes1.status, 200);
    assert.equal(intentStore.get(o1).status, "finalized");
    assert.equal(prodStore.get("sku-p54-last").stock, 0);
    assert.equal(couponStore.get("P54TEN").uses, 1);
    assert.equal(Array.from(orderStore.values()).filter((x) => x.razorpayOrderId === o1).length, 1);

    // 2. Webhook + Webhook concurrently with stock = 5: only 1 enters finalizeVerifiedOrder, minStockObserved === 4 (never 3!)
    prodStore.set("sku-p54-five", { id: "sku-p54-five", name: "Five Unit Hoodie", price: 2000, stock: 5, sizes: ["L"] });
    const init2 = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        firstName: "Webhook",
        lastName: "Duo",
        email: "p54-buyer@vmind.in",
        address: "11 Rd",
        city: "Jaipur",
        pincode: "302012",
        items: [{ productId: "sku-p54-five", size: "L", qty: 1 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    const o2 = init2.body.razorpayOrder.id;
    const pay2 = `pay_${o2}`;
    const wh2 = {
      event: "payment.captured",
      payload: { payment: { entity: { id: pay2, order_id: o2, amount: init2.body.pricing.amountPaise, currency: "INR", status: "captured" } } }
    };
    const wh2Sig = mkWhSig(wh2);

    claimAcquireCount = 0;
    orderCreateCallCount = 0;
    minStockObserved = Infinity;
    const enteredOrderBarrier2 = createDeferred();
    const releaseOrderBarrier2 = createDeferred();
    orderGateDeferred = {
      promise: releaseOrderBarrier2.promise,
      notifyEntered: () => enteredOrderBarrier2.resolve()
    };

    const wh2First = callApi("POST", "/api/payments/razorpay/webhook", wh2, { "x-razorpay-signature": wh2Sig });
    await waitBarrier(enteredOrderBarrier2.promise, "barrier2");
    const wh2Second = await callApi("POST", "/api/payments/razorpay/webhook", wh2, { "x-razorpay-signature": wh2Sig });
    releaseOrderBarrier2.resolve();
    const wh2FirstRes = await wh2First;

    assert.equal(claimAcquireCount, 1);
    assert.equal(orderCreateCallCount, 1);
    assert.equal(minStockObserved, 4); // Stock never dropped below 4!
    assert.equal(wh2Second.status, 200);
    assert.equal(wh2Second.body.status, "finalization_in_progress");
    assert.equal(wh2Second.body.inProgress, true);
    assert.equal(wh2FirstRes.status, 200);
    assert.equal(wh2FirstRes.body.recovered, true);

    // 3. Duplicate webhook delivery after successful finalization -> idempotent 200, 0 mutations
    const wh2DupAfter = await callApi("POST", "/api/payments/razorpay/webhook", wh2, { "x-razorpay-signature": wh2Sig });
    assert.equal(wh2DupAfter.status, 200);
    assert.equal(wh2DupAfter.body.idempotent, true);
    assert.equal(prodStore.get("sku-p54-five").stock, 4);

    // 4. Verify + Verify concurrently with different X-Idempotency-Key headers -> only 1 finalization & 1 stock/coupon decrement
    couponStore.set("P54COUP", { code: "P54COUP", status: "Active", discount: 10, maxUses: 2, uses: 0 });
    const init3 = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        firstName: "Double",
        lastName: "Verify",
        email: "p54-buyer@vmind.in",
        address: "12 Rd",
        city: "Jaipur",
        pincode: "302012",
        discountCode: "P54COUP",
        items: [{ productId: "sku-p54-five", size: "L", qty: 1 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    const o3 = init3.body.razorpayOrder.id;
    const pay3 = `pay_${o3}`;

    claimAcquireCount = 0;
    orderCreateCallCount = 0;
    const enteredOrderBarrier3 = createDeferred();
    const releaseOrderBarrier3 = createDeferred();
    orderGateDeferred = {
      promise: releaseOrderBarrier3.promise,
      notifyEntered: () => enteredOrderBarrier3.resolve()
    };

    const verifyA = callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: o3,
        razorpay_payment_id: pay3,
        razorpay_signature: mkSig(o3, pay3),
        reconcileToken: init3.body.reconcileToken
      },
      { Authorization: `Bearer ${custToken}`, "X-Idempotency-Key": "p54_v_key_A" }
    );
    await waitBarrier(enteredOrderBarrier3.promise, "barrier3");

    const verifyB = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: o3,
        razorpay_payment_id: pay3,
        razorpay_signature: mkSig(o3, pay3),
        reconcileToken: init3.body.reconcileToken
      },
      { Authorization: `Bearer ${custToken}`, "X-Idempotency-Key": "p54_v_key_B" }
    );
    releaseOrderBarrier3.resolve();
    const verifyARes = await verifyA;

    assert.equal(claimAcquireCount, 1);
    assert.equal(orderCreateCallCount, 1);
    assert.equal(verifyARes.status, 201);
    assert.equal(verifyB.status, 409);
    assert.equal(verifyB.body.code, "FINALIZATION_IN_PROGRESS");
    assert.equal(prodStore.get("sku-p54-five").stock, 3);
    assert.equal(couponStore.get("P54COUP").uses, 1);

    // 5. Payment ID mismatch during active finalization (both /verify and /webhook) cannot overwrite claim or snapshot
    const init4 = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        firstName: "Orig",
        lastName: "Owner",
        email: "p54-buyer@vmind.in",
        address: "14 Original St",
        city: "Jaipur",
        pincode: "302012",
        items: [{ productId: "sku-p54-five", size: "L", qty: 1 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    const o4 = init4.body.razorpayOrder.id;
    const pay4A = `pay_A_${o4}`;
    const pay4B = `pay_B_${o4}`;
    const lease4 = await acquireCheckoutFinalizationLease({
      intentId: intentStore.get(o4)._id,
      razorpayOrderId: o4,
      razorpayPaymentId: pay4A
    });
    assert.equal(lease4.acquired, true);

    const mismatchVerify = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: o4,
        razorpay_payment_id: pay4B,
        razorpay_signature: mkSig(o4, pay4B),
        reconcileToken: init4.body.reconcileToken,
        orderData: { firstName: "Hijack", lastName: "Actor", email: "hijack@evil.com", address: "99 Fake", city: "Delhi", pincode: "302012" }
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(mismatchVerify.status, 409);
    assert.equal(mismatchVerify.body.code, "PAYMENT_ID_MISMATCH");

    const whMismatch = {
      event: "payment.captured",
      payload: { payment: { entity: { id: pay4B, order_id: o4, amount: init4.body.pricing.amountPaise, currency: "INR", status: "captured" } } }
    };
    const mismatchWhRes = await callApi("POST", "/api/payments/razorpay/webhook", whMismatch, { "x-razorpay-signature": mkWhSig(whMismatch) });
    assert.equal(mismatchWhRes.status, 409);
    assert.equal(mismatchWhRes.body.code, "PAYMENT_ID_MISMATCH");
    assert.equal(intentStore.get(o4).razorpayPaymentId, pay4A);
    assert.equal(intentStore.get(o4).customerSnapshot.email, "p54-buyer@vmind.in");

    // 6. Missing / empty payment ID in webhook -> 400 rejection, never claims or creates order
    const whMissingPayId = {
      event: "payment.captured",
      payload: { payment: { entity: { id: "", order_id: o4, amount: init4.body.pricing.amountPaise, currency: "INR", status: "captured" } } }
    };
    const missingPayRes = await callApi("POST", "/api/payments/razorpay/webhook", whMissingPayId, { "x-razorpay-signature": mkWhSig(whMissingPayId) });
    assert.equal(missingPayRes.status, 400);
    assert.equal(missingPayRes.body.code, "MISSING_PAYMENT_ID");
    assert.equal(intentStore.get(o4).finalizationClaimId, lease4.claimId);

    // 7. Old worker loses lease after expiry & newer worker acquires lease; old worker cannot mutate or create order, AND non-owner failure cannot reset newer active claim!
    intentStore.get(o4).finalizationClaimExpiresAt = new Date(Date.now() - 5000); // Simulate TTL expiry on stale/crashed claim
    const lease4New = await acquireCheckoutFinalizationLease({
      intentId: intentStore.get(o4)._id,
      razorpayOrderId: o4,
      razorpayPaymentId: pay4A
    });
    assert.equal(lease4New.acquired, true);
    assert.notEqual(lease4New.claimId, lease4.claimId);

    // Old claim fails ownership assertion, markCheckoutFinalizedWithClaim, and markCheckoutRecoveryWithClaim
    await assert.rejects(
      () => assertAndRenewCheckoutFinalizationLease(intentStore.get(o4)._id, lease4.claimId),
      (err) => err?.isClaimLost === true && err?.status === 409
    );
    const oldFinalizeAttempt = await markCheckoutFinalizedWithClaim(intentStore.get(o4)._id, lease4.claimId, {
      orderId: "VM-STALE",
      razorpayPaymentId: pay4A
    });
    assert.equal(oldFinalizeAttempt.matchedCount, 0);
    const oldRecoveryAttempt = await markCheckoutRecoveryWithClaim(intentStore.get(o4)._id, lease4.claimId, {
      status: "recovery_required",
      razorpayPaymentId: pay4A,
      lastError: "Old worker failed"
    });
    assert.equal(oldRecoveryAttempt.matchedCount, 0);
    assert.equal(intentStore.get(o4).status, "paid_pending_finalization");
    assert.equal(intentStore.get(o4).finalizationClaimId, lease4New.claimId);

    // Old worker stopped inside finalizeVerifiedOrder right before Order.create (rolls back stock, creates 0 orders, preserves newer claim)
    const stockBeforeStaleRun = prodStore.get("sku-p54-five").stock;
    await assert.rejects(
      () =>
        finalizeVerifiedOrder({
          user: { _id: custId },
          customer: "Orig Owner",
          email: "p54-buyer@vmind.in",
          address: "14 Original St",
          city: "Jaipur",
          pincode: "302012",
          items: intentStore.get(o4).items,
          trustedIntent: { ...intentStore.get(o4) },
          finalizationClaimId: lease4.claimId, // STALE claimId!
          razorpayOrderId: o4,
          razorpayPaymentId: pay4A
        }),
      (err) => err?.isClaimLost === true
    );
    assert.equal(prodStore.get("sku-p54-five").stock, stockBeforeStaleRun);

    // Even if stock deduction ran first and lease expired mid-flight before Order.create, Path B rolls back stock and aborts cleanly
    const leaseMid = await acquireCheckoutFinalizationLease(
      { intentId: intentStore.get(o4)._id, razorpayOrderId: o4, razorpayPaymentId: pay4A },
      { leaseMs: 60000 }
    );
    // Simulate intent lease expiry + takeover right after Product.findOneAndUpdate deducted stock:
    const enteredStockGate = createDeferred();
    const releaseStockGate = createDeferred();
    stockGateDeferred = {
      promise: releaseStockGate.promise,
      notifyEntered: () => enteredStockGate.resolve()
    };
    orderCreateCallCount = 0;
    const midExpireRun = finalizeVerifiedOrder({
      user: { _id: custId },
      customer: "Orig Owner",
      email: "p54-buyer@vmind.in",
      address: "14 Original St",
      city: "Jaipur",
      pincode: "302012",
      items: intentStore.get(o4).items,
      trustedIntent: intentStore.get(o4),
      finalizationClaimId: lease4New.claimId,
      razorpayOrderId: o4,
      razorpayPaymentId: pay4A
    });
    await waitBarrier(enteredStockGate.promise, "stockGate");
    // Superseded by another worker while paused before Order.create!
    intentStore.get(o4).finalizationClaimId = "claim_newer_winner";
    intentStore.get(o4).finalizationClaimExpiresAt = new Date(Date.now() + 60000);
    releaseStockGate.resolve();

    await assert.rejects(() => midExpireRun, (err) => err?.isClaimLost === true && err?.status === 409);
    assert.equal(orderCreateCallCount, 0); // NEVER reached Order.create!
    assert.equal(prodStore.get("sku-p54-five").stock, stockBeforeStaleRun); // Deducted stock rolled back cleanly!
    assert.equal(intentStore.get(o4).finalizationClaimId, "claim_newer_winner");
    assert.equal(leaseMid.acquired, false); // Could not steal active lease

    // 8. Legacy pending intent without expiry field (null) + crashed claim recovery -> safely reacquired & finalized
    const init5 = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        firstName: "Crash",
        lastName: "Recover",
        email: "p54-buyer@vmind.in",
        address: "15 Crash Rd",
        city: "Jaipur",
        pincode: "302012",
        items: [{ productId: "sku-p54-five", size: "L", qty: 1 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    const o5 = init5.body.razorpayOrder.id;
    const pay5 = `pay_${o5}`;
    // Simulate process SIGKILL crash leaving legacy null-expiry paid_pending_finalization
    intentStore.get(o5).status = "paid_pending_finalization";
    intentStore.get(o5).finalizationClaimId = "crashed_process_claim";
    intentStore.get(o5).finalizationClaimExpiresAt = null;

    const recoveredLegacy = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: o5,
        razorpay_payment_id: pay5,
        razorpay_signature: mkSig(o5, pay5),
        reconcileToken: init5.body.reconcileToken
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(recoveredLegacy.status, 201);
    assert.equal(intentStore.get(o5).status, "finalized");
    assert.equal(prodStore.get("sku-p54-five").stock, 2);

    // 9. Hard failure mid-route leaves recovery_required, then recovers cleanly once DB recovers
    const init6 = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        firstName: "Err",
        lastName: "Recover",
        email: "p54-buyer@vmind.in",
        address: "16 Retry Rd",
        city: "Jaipur",
        pincode: "302012",
        items: [{ productId: "sku-p54-five", size: "L", qty: 1 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    const o6 = init6.body.razorpayOrder.id;
    const pay6 = `pay_${o6}`;
    simulateCrashOnOrderCreate = true;
    const failFirst = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: o6,
        razorpay_payment_id: pay6,
        razorpay_signature: mkSig(o6, pay6),
        reconcileToken: init6.body.reconcileToken
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(failFirst.status, 500);
    assert.equal(intentStore.get(o6).status, "recovery_required");
    assert.equal(intentStore.get(o6).finalizationClaimId, "");

    const recoverSecond = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: o6,
        razorpay_payment_id: pay6,
        razorpay_signature: mkSig(o6, pay6),
        reconcileToken: init6.body.reconcileToken
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(recoverSecond.status, 201);
    assert.equal(intentStore.get(o6).status, "finalized");
    assert.equal(prodStore.get("sku-p54-five").stock, 1);
  } finally {
    paymentRouter._resetRazorpayFactory();
    User.findById = orig.userFindById;
    Product.findOne = orig.prodFindOne;
    Product.findOneAndUpdate = orig.prodFindOneAndUpdate;
    Product.updateOne = orig.prodUpdateOne;
    Coupon.findOne = orig.couponFindOne;
    Coupon.findOneAndUpdate = orig.couponFindOneAndUpdate;
    Coupon.updateOne = orig.couponUpdateOne;
    Order.findOne = orig.orderFindOne;
    Order.updateOne = orig.orderUpdateOne;
    Order.create = orig.orderCreate;
    CheckoutIntent.create = orig.intentCreate;
    CheckoutIntent.findOne = orig.intentFindOne;
    CheckoutIntent.findOneAndUpdate = orig.intentFindOneAndUpdate;
    CheckoutIntent.updateOne = orig.intentUpdateOne;
    RollbackFailure.create = orig.rollbackCreate;
    clearIdempotencyStore();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Phase 5.6A — Path B per-step lease fencing, Path A heartbeat pause & 201 vs idempotent response, Order.id collision retry, and Standalone fail-closed", async () => {
  const mongoose = require("mongoose");
  const User = require("../models/User");
  const Product = require("../models/Product");
  const Coupon = require("../models/Coupon");
  const Order = require("../models/Order");
  const CheckoutIntent = require("../models/CheckoutIntent");
  const RollbackFailure = require("../models/RollbackFailure");
  const paymentRouter = require("../routes/paymentRoutes");
  const {
    acquireCheckoutFinalizationLease,
    startCheckoutFinalizationHeartbeat,
    finalizeVerifiedOrder
  } = require("../utils/orderHelper");
  const { clearIdempotencyStore } = require("../middleware/idempotency");

  const orig = {
    userFindById: User.findById,
    prodFindOne: Product.findOne,
    prodFindOneAndUpdate: Product.findOneAndUpdate,
    prodUpdateOne: Product.updateOne,
    couponFindOne: Coupon.findOne,
    couponFindOneAndUpdate: Coupon.findOneAndUpdate,
    couponUpdateOne: Coupon.updateOne,
    orderFindOne: Order.findOne,
    orderUpdateOne: Order.updateOne,
    orderCreate: Order.create,
    intentCreate: CheckoutIntent.create,
    intentFindOne: CheckoutIntent.findOne,
    intentFindOneAndUpdate: CheckoutIntent.findOneAndUpdate,
    intentUpdateOne: CheckoutIntent.updateOne,
    rollbackCreate: RollbackFailure.create,
    rollbackFindOneAndUpdate: RollbackFailure.findOneAndUpdate,
    startSession: mongoose.startSession,
    readyStateDesc: Object.getOwnPropertyDescriptor(mongoose.connection, "readyState"),
    clientDesc: Object.getOwnPropertyDescriptor(mongoose.connection, "client")
  };

  const savedEnv = {
    NODE_ENV: process.env.NODE_ENV,
    JWT_SECRET: process.env.JWT_SECRET,
    RAZORPAY_KEY_ID: process.env.RAZORPAY_KEY_ID,
    RAZORPAY_KEY_SECRET: process.env.RAZORPAY_KEY_SECRET,
    RAZORPAY_WEBHOOK_SECRET: process.env.RAZORPAY_WEBHOOK_SECRET,
    SHIPROCKET_ENABLED: process.env.SHIPROCKET_ENABLED,
    ALLOW_STANDALONE_UNSAFE_CHECKOUT: process.env.ALLOW_STANDALONE_UNSAFE_CHECKOUT
  };

  const custId = "674000000000000000000080";
  const usersById = new Map([
    [custId, { _id: custId, email: "p56-buyer@vmind.in", role: "customer", name: "P56 Buyer" }]
  ]);
  const prodStore = new Map();
  const couponStore = new Map();
  const orderStore = new Map();
  const intentStore = new Map();
  const rollbackStore = new Map();

  let topoType = "";
  let fakeReadyState = 0;

  const setMockTopo = (readyState, topo) => {
    fakeReadyState = readyState;
    topoType = topo;
    if (readyState === 0) {
      delete mongoose.connection.readyState;
      delete mongoose.connection.client;
    } else {
      Object.defineProperty(mongoose.connection, "readyState", {
        get: () => fakeReadyState,
        configurable: true
      });
      Object.defineProperty(mongoose.connection, "client", {
        get: () => ({ topology: { description: { type: topoType } } }),
        configurable: true
      });
    }
  };

  // Transaction snapshot simulation with rollback on throw
  let txSessionDepth = 0;
  let txActiveSnapshot = null;
  let heartbeatWritesDuringTx = 0;
  let failOrderIdOnce = false;
  let failPaymentDupInTx = false;
  let transientAbortOnce = false;
  let expireClaimInsideTx = false;
  let sku1BeforeHook = null;
  let sku2BeforeHook = null;
  let couponBeforeHook = null;
  let sku2MutatedCount = 0;
  let couponMutatedCount = 0;

  const cloneMap = (m) => {
    const copy = new Map();
    for (const [k, v] of m.entries()) {
      copy.set(k, {
        ...v,
        ...(Array.isArray(v.appliedRollbackKeys) ? { appliedRollbackKeys: [...v.appliedRollbackKeys] } : {}),
        ...(Array.isArray(v.restoredProductIds) ? { restoredProductIds: [...v.restoredProductIds] } : {})
      });
    }
    return copy;
  };

  mongoose.startSession = async () => ({
    async withTransaction(fn) {
      let attempt = 0;
      while (attempt < 3) {
        attempt += 1;
        txSessionDepth += 1;
        txActiveSnapshot = {
          prod: cloneMap(prodStore),
          coupon: cloneMap(couponStore),
          order: cloneMap(orderStore),
          intent: cloneMap(intentStore)
        };
        try {
          await fn();
          txActiveSnapshot = null;
          txSessionDepth -= 1;
          return;
        } catch (err) {
          // Roll back all in-transaction writes atomically on throw!
          prodStore.clear();
          for (const [k, v] of txActiveSnapshot.prod.entries()) prodStore.set(k, v);
          couponStore.clear();
          for (const [k, v] of txActiveSnapshot.coupon.entries()) couponStore.set(k, v);
          orderStore.clear();
          for (const [k, v] of txActiveSnapshot.order.entries()) orderStore.set(k, v);
          intentStore.clear();
          for (const [k, v] of txActiveSnapshot.intent.entries()) intentStore.set(k, v);
          txActiveSnapshot = null;
          txSessionDepth -= 1;

          if (err?.hasErrorLabel?.("TransientTransactionError") && attempt < 3) {
            continue;
          }
          throw err;
        }
      }
    },
    async endSession() {}
  });

  User.findById = (id) => ({ lean: async () => usersById.get(String(id)) || null });
  Product.findOne = (q) => {
    const p = prodStore.get(q?.id) || null;
    const val = p ? { ...p } : null;
    return { lean: async () => val, then: (res, rej) => Promise.resolve(val).then(res, rej) };
  };
  Product.findOneAndUpdate = async (filter, update) => {
    if (filter.id === "sku-p56-1" && sku1BeforeHook) {
      const fn = sku1BeforeHook;
      sku1BeforeHook = null;
      await fn();
    }
    if (filter.id === "sku-p56-2") {
      if (sku2BeforeHook) {
        const fn = sku2BeforeHook;
        sku2BeforeHook = null;
        await fn();
      }
      sku2MutatedCount += 1;
    }
    const p = prodStore.get(filter.id);
    if (!p) return null;
    if (filter.stock && typeof filter.stock.$gte === "number" && p.stock < filter.stock.$gte) return null;
    p.stock += update?.$inc?.stock || 0;
    return { ...p };
  };
  Product.updateOne = async (filter, update) => {
    const p = prodStore.get(filter.id);
    if (!p || !matchesMongoFilter(p, filter)) return { matchedCount: 0, modifiedCount: 0 };
    if (update?.$inc?.stock !== undefined) p.stock += update.$inc.stock;
    if (update?.$addToSet?.appliedRollbackKeys) {
      p.appliedRollbackKeys = p.appliedRollbackKeys || [];
      if (!p.appliedRollbackKeys.includes(update.$addToSet.appliedRollbackKeys)) {
        p.appliedRollbackKeys.push(update.$addToSet.appliedRollbackKeys);
      }
    }
    return { matchedCount: 1, modifiedCount: 1 };
  };
  Coupon.findOne = (q) => {
    const c = couponStore.get(String(q?.code || "").toUpperCase());
    const val = c && (!q.status || c.status === q.status) ? { ...c } : null;
    return { lean: async () => val, then: (res, rej) => Promise.resolve(val).then(res, rej) };
  };
  Coupon.findOneAndUpdate = async (filter, update) => {
    if (couponBeforeHook) {
      const fn = couponBeforeHook;
      couponBeforeHook = null;
      await fn();
    }
    couponMutatedCount += 1;
    const c = couponStore.get(String(filter?.code || "").toUpperCase());
    if (!c || c.status !== filter.status) return null;
    if (c.maxUses !== null && c.maxUses !== undefined && c.uses >= c.maxUses) return null;
    c.uses += update?.$inc?.uses || 0;
    return { ...c };
  };
  Coupon.updateOne = async (filter, update) => {
    const c = couponStore.get(String(filter?.code || "").toUpperCase());
    if (!c || !matchesMongoFilter(c, filter)) return { matchedCount: 0, modifiedCount: 0 };
    if (update?.$inc?.uses !== undefined) c.uses += update.$inc.uses;
    if (update?.$addToSet?.appliedRollbackKeys) {
      c.appliedRollbackKeys = c.appliedRollbackKeys || [];
      if (!c.appliedRollbackKeys.includes(update.$addToSet.appliedRollbackKeys)) {
        c.appliedRollbackKeys.push(update.$addToSet.appliedRollbackKeys);
      }
    }
    return { matchedCount: 1, modifiedCount: 1 };
  };
  RollbackFailure.create = async (d) => {
    const saved = { ...d, _id: `rb_${Date.now()}_${Math.random()}` };
    if (d.recoveryKey) rollbackStore.set(d.recoveryKey, saved);
    return saved;
  };
  RollbackFailure.findOneAndUpdate = async (filter, update) => {
    let rec = filter.recoveryKey ? rollbackStore.get(filter.recoveryKey) : null;
    if (!rec) {
      rec = { _id: `rb_${Date.now()}`, attempts: 0, status: "pending_recovery", ...update?.$set };
      if (filter.recoveryKey) rollbackStore.set(filter.recoveryKey, rec);
    } else {
      Object.assign(rec, update?.$set || {});
    }
    if (update?.$inc?.attempts) rec.attempts = (rec.attempts || 0) + update.$inc.attempts;
    return { ...rec };
  };

  CheckoutIntent.create = async (doc) => {
    const saved = { ...doc, _id: `p56_${doc.razorpayOrderId}` };
    intentStore.set(doc.razorpayOrderId, saved);
    return saved;
  };
  CheckoutIntent.findOne = (q) => {
    const exec = async () => {
      if (expireClaimInsideTx && q?.finalizationClaimId) {
        expireClaimInsideTx = false;
        const target = Array.from(intentStore.values()).find((it) => it._id === q._id);
        if (target) target.finalizationClaimId = "claim_other_worker";
      }
      for (const it of intentStore.values()) {
        if (matchesMongoFilter(it, q)) return { ...it };
      }
      return null;
    };
    const p = exec();
    const chain = {
      lean: () => p,
      session: () => chain,
      then: (res, rej) => p.then(res, rej)
    };
    return chain;
  };
  CheckoutIntent.findOneAndUpdate = async (filter, update, opts = {}) => {
    if (!opts?.session && txSessionDepth > 0 && update?.$set?.finalizationClaimExpiresAt) {
      heartbeatWritesDuringTx += 1;
    }
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        Object.assign(it, update?.$set || {});
        return { ...it };
      }
    }
    return null;
  };
  CheckoutIntent.updateOne = async (filter, update) => {
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        Object.assign(it, update?.$set || {});
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };

  Order.findOne = (q) => {
    const exec = async () => {
      if (q?.id) return orderStore.get(q.id) || null;
      for (const o of orderStore.values()) {
        if (matchesMongoFilter(o, q)) return o;
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  Order.create = async (arg) => {
    const isTxArr = Array.isArray(arg);
    const docs = isTxArr ? arg : [arg];
    const created = [];
    for (const doc of docs) {
      if (transientAbortOnce) {
        transientAbortOnce = false;
        const tErr = new Error("WriteConflict simulated");
        tErr.hasErrorLabel = (lbl) => lbl === "TransientTransactionError";
        throw tErr;
      }
      if (failOrderIdOnce) {
        failOrderIdOnce = false;
        const err = new Error("E11000 duplicate key error collection: orders index: id_1");
        err.code = 11000;
        err.keyPattern = { id: 1 };
        throw err;
      }
      if (failPaymentDupInTx) {
        failPaymentDupInTx = false;
        const winner = { ...doc, id: "VM-TXWIN" };
        orderStore.set(winner.id, winner);
        if (txActiveSnapshot) txActiveSnapshot.order.set(winner.id, winner);
        const err = new Error("E11000 duplicate razorpayPaymentId");
        err.code = 11000;
        err.keyPattern = { razorpayPaymentId: 1 };
        throw err;
      }
      for (const o of orderStore.values()) {
        if (doc.razorpayPaymentId && o.razorpayPaymentId === doc.razorpayPaymentId) {
          const err = new Error("E11000 duplicate razorpayPaymentId");
          err.code = 11000;
          err.keyPattern = { razorpayPaymentId: 1 };
          throw err;
        }
      }
      const stored = { ...doc };
      orderStore.set(stored.id, stored);
      created.push({ toObject: () => stored });
    }
    return isTxArr ? created : created[0];
  };

  let rzpSeq = 0;
  const amtMap = new Map();
  paymentRouter._setRazorpayFactory(() => ({
    orders: {
      create: async (opts) => {
        const id = `order_p56_${++rzpSeq}`;
        amtMap.set(id, opts.amount);
        return { id, amount: opts.amount, currency: opts.currency, receipt: opts.receipt };
      }
    },
    payments: {
      fetch: async (pid) => {
        const oId = pid.replace("pay_", "");
        return { id: pid, order_id: oId, amount: amtMap.get(oId) || 180000, currency: "INR", status: "captured" };
      }
    }
  }));

  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  const callApi = (method, urlPath, body, headers = {}) =>
    new Promise((resolve, reject) => {
      const payload = body ? JSON.stringify(body) : "";
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: urlPath,
          method,
          headers: {
            ...(body ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
            ...headers
          }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => (raw += c));
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw || "{}") }));
        }
      );
      req.on("error", reject);
      if (payload) req.write(payload);
      req.end();
    });

  try {
    clearIdempotencyStore();
    process.env.NODE_ENV = "production";
    process.env.JWT_SECRET = "vmind_test_secret_min_32_characters_long_2026";
    process.env.RAZORPAY_KEY_ID = "rzp_test_p56";
    process.env.RAZORPAY_KEY_SECRET = "rzp_p56_secret_123456";
    process.env.RAZORPAY_WEBHOOK_SECRET = "rzp_p56_wh_secret_123456";
    process.env.SHIPROCKET_ENABLED = "false";

    const custToken = signToken({ _id: custId, email: "p56-buyer@vmind.in", role: "customer" }, "1h");
    const mkSig = (o, p) => crypto.createHmac("sha256", process.env.RAZORPAY_KEY_SECRET).update(`${o}|${p}`).digest("hex");

    // 1. Path B lease expiry BEFORE SKU 1 -> stops cleanly before mutating SKU 1, SKU 2, or Coupon
    setMockTopo(0, "");
    prodStore.set("sku-p56-1", { id: "sku-p56-1", name: "P56 Tee 1", price: 1000, stock: 2, sizes: ["M"] });
    prodStore.set("sku-p56-2", { id: "sku-p56-2", name: "P56 Tee 2", price: 1000, stock: 2, sizes: ["M"] });
    couponStore.set("P56SAVE", { code: "P56SAVE", status: "Active", discount: 10, maxUses: 2, uses: 0 });

    intentStore.set("order_b_1", {
      _id: "p56_order_b_1",
      razorpayOrderId: "order_b_1",
      mode: "live",
      user: custId,
      items: [
        { productId: "sku-p56-1", name: "P56 Tee 1", size: "M", qty: 1, price: 1000 },
        { productId: "sku-p56-2", name: "P56 Tee 2", size: "M", qty: 1, price: 1000 }
      ],
      pricing: { subtotal: 2000, discountCode: "P56SAVE", discountPercent: 10, discountAmount: 200, shippingFee: 0, shippingMethod: "standard", total: 1800, amountPaise: 180000 },
      status: "created"
    });
    const lPreSku = await acquireCheckoutFinalizationLease({ intentId: "p56_order_b_1", razorpayPaymentId: "pay_b_1" });
    assert.equal(lPreSku.acquired, true);
    // Simulate lease expiry BEFORE SKU 1 + SKU 2 + coupon
    intentStore.get("order_b_1").finalizationClaimExpiresAt = new Date(Date.now() - 1000);
    sku2MutatedCount = 0;
    couponMutatedCount = 0;
    await assert.rejects(
      () =>
        finalizeVerifiedOrder({
          customer: "A", email: "p56-buyer@vmind.in", address: "1 Rd", city: "Jaipur",
          trustedIntent: lPreSku.intent, finalizationClaimId: lPreSku.claimId,
          razorpayOrderId: "order_b_1", razorpayPaymentId: "pay_b_1"
        }),
      (e) => e?.isClaimLost === true && e?.status === 409
    );
    assert.equal(prodStore.get("sku-p56-1").stock, 2);
    assert.equal(sku2MutatedCount, 0);
    assert.equal(couponMutatedCount, 0);

    // 2. Lease expiry BETWEEN SKU 1 and SKU 2 -> stops before SKU 2 & rolls back SKU 1!
    intentStore.get("order_b_1").status = "recovery_required";
    const lBetween = await acquireCheckoutFinalizationLease({ intentId: "p56_order_b_1", razorpayPaymentId: "pay_b_1" });
    let callsDuringBetween = 0;
    // Let ensureStillOwnsClaim pass at top, then expire ownership right after sku-1 mutation before sku-2 check!
    sku1BeforeHook = async () => {
      callsDuringBetween += 1;
      // After sku-1 runs, expire claim before loop iteration 2 calls ensureStillOwnsClaim!
      setTimeout(() => {}, 0);
    };
    const origEnsureLeaseFindOneAndUpdate = CheckoutIntent.findOneAndUpdate;
    let renewStep = 0;
    CheckoutIntent.findOneAndUpdate = async (f, u, o) => {
      if (f?._id === "p56_order_b_1" && f?.finalizationClaimId === lBetween.claimId && ++renewStep === 3) {
        // Step 1=top, Step 2=pre-SKU1 (deducts SKU1), Step 3=pre-SKU2 (expires RIGHT between SKU1 and SKU2!)
        intentStore.get("order_b_1").finalizationClaimExpiresAt = new Date(Date.now() - 1000);
      }
      return origEnsureLeaseFindOneAndUpdate(f, u, o);
    };
    sku2MutatedCount = 0;
    couponMutatedCount = 0;
    await assert.rejects(
      () =>
        finalizeVerifiedOrder({
          customer: "A", email: "p56-buyer@vmind.in", address: "1 Rd", city: "Jaipur",
          trustedIntent: lBetween.intent, finalizationClaimId: lBetween.claimId,
          razorpayOrderId: "order_b_1", razorpayPaymentId: "pay_b_1"
        }),
      (e) => e?.isClaimLost === true
    );
    CheckoutIntent.findOneAndUpdate = origEnsureLeaseFindOneAndUpdate;
    assert.equal(sku2MutatedCount, 0); // Stopped BEFORE mutating SKU 2!
    assert.equal(couponMutatedCount, 0);
    assert.equal(prodStore.get("sku-p56-1").stock, 2); // SKU 1 rolled back cleanly!

    // 3. Lease loss RIGHT BEFORE coupon mutation -> Coupon.findOneAndUpdate NOT called & SKUs rolled back!
    intentStore.get("order_b_1").status = "recovery_required";
    const lPreCoupon = await acquireCheckoutFinalizationLease({ intentId: "p56_order_b_1", razorpayPaymentId: "pay_b_1" });
    let couponStep = 0;
    CheckoutIntent.findOneAndUpdate = async (f, u, o) => {
      if (f?._id === "p56_order_b_1" && f?.finalizationClaimId === lPreCoupon.claimId && ++couponStep === 4) {
        // Step 1=top, Step 2=sku-1, Step 3=sku-2, Step 4=pre-coupon!
        intentStore.get("order_b_1").finalizationClaimExpiresAt = new Date(Date.now() - 1000);
      }
      return origEnsureLeaseFindOneAndUpdate(f, u, o);
    };
    couponMutatedCount = 0;
    await assert.rejects(
      () =>
        finalizeVerifiedOrder({
          customer: "A", email: "p56-buyer@vmind.in", address: "1 Rd", city: "Jaipur",
          trustedIntent: lPreCoupon.intent, finalizationClaimId: lPreCoupon.claimId,
          razorpayOrderId: "order_b_1", razorpayPaymentId: "pay_b_1"
        }),
      (e) => e?.isClaimLost === true
    );
    CheckoutIntent.findOneAndUpdate = origEnsureLeaseFindOneAndUpdate;
    assert.equal(couponMutatedCount, 0);
    assert.equal(couponStore.get("P56SAVE").uses, 0);
    assert.equal(prodStore.get("sku-p56-1").stock, 2);
    assert.equal(prodStore.get("sku-p56-2").stock, 2);

    // 4. Real connected Standalone MongoDB FAILS CLOSED with 503 TRANSACTIONS_REQUIRED (zero mutations!)
    setMockTopo(1, "Standalone");
    const initStandalone = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        firstName: "Stand",
        lastName: "Alone",
        email: "p56-buyer@vmind.in",
        address: "1 Rd",
        city: "Jaipur",
        pincode: "302012",
        items: [{ productId: "sku-p56-1", size: "M", qty: 1 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    const oStd = initStandalone.body.razorpayOrder.id;
    const payStd = `pay_${oStd}`;
    const resStandalone = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: oStd,
        razorpay_payment_id: payStd,
        razorpay_signature: mkSig(oStd, payStd),
        reconcileToken: initStandalone.body.reconcileToken
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(resStandalone.status, 503);
    assert.equal(intentStore.get(oStd).status, "recovery_required");
    assert.equal(prodStore.get("sku-p56-1").stock, 2);
    assert.equal(orderStore.size, 0);

    // 5. Path A (ReplicaSetWithPrimary): fresh checkout returns HTTP 201 (NOT 200 idempotent: true), heartbeat paused during tx!
    setMockTopo(1, "ReplicaSetWithPrimary");
    heartbeatWritesDuringTx = 0;
    const initTx = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        firstName: "Replica",
        lastName: "Set",
        email: "p56-buyer@vmind.in",
        address: "1 Rd",
        city: "Jaipur",
        pincode: "302012",
        discountCode: "P56SAVE",
        items: [{ productId: "sku-p56-1", size: "M", qty: 1 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    const oTx1 = initTx.body.razorpayOrder.id;
    const payTx1 = `pay_${oTx1}`;
    const resTxFresh = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: oTx1,
        razorpay_payment_id: payTx1,
        razorpay_signature: mkSig(oTx1, payTx1),
        reconcileToken: initTx.body.reconcileToken
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(resTxFresh.status, 201); // Fresh transaction order -> 201!
    assert.notEqual(resTxFresh.body.idempotent, true);
    assert.equal(heartbeatWritesDuringTx, 0);
    assert.equal(intentStore.get(oTx1).status, "finalized");
    assert.equal(prodStore.get("sku-p56-1").stock, 1);
    assert.equal(couponStore.get("P56SAVE").uses, 1);

    // Verify heartbeat pause/resume guard directly while tx runs (70ms tx > 30ms heartbeat interval!)
    prodStore.get("sku-p56-1").stock += 1;
    prodStore.get("sku-p56-2").stock += 1;
    const preHbStock1 = prodStore.get("sku-p56-1").stock;
    const lHb = await acquireCheckoutFinalizationLease({ intentId: "p56_order_b_1", razorpayPaymentId: "pay_b_1" }, { leaseMs: 300 });
    assert.equal(lHb.acquired, true);
    const hb = startCheckoutFinalizationHeartbeat("p56_order_b_1", lHb.claimId, { leaseMs: 300, intervalMs: 30 });
    heartbeatWritesDuringTx = 0;
    sku1BeforeHook = () => new Promise((r) => setTimeout(r, 70));
    const txWithHb = await finalizeVerifiedOrder({
      customer: "HB", email: "p56-buyer@vmind.in", address: "1 Rd", city: "Jaipur",
      trustedIntent: lHb.intent, finalizationClaimId: lHb.claimId,
      finalizationHeartbeat: hb,
      leaseMs: 300,
      razorpayOrderId: "order_b_1", razorpayPaymentId: "pay_b_1"
    });
    assert.equal(txWithHb._finalizationMeta.finalizedInTransaction, true);
    assert.equal(heartbeatWritesDuringTx, 0); // Heartbeat paused cleanly during tx (would have fired twice at 30ms!)
    assert.equal(prodStore.get("sku-p56-1").stock, preHbStock1 - 1);
    hb.stop();
    prodStore.get("sku-p56-1").stock = 1; // Restore exact stock expected by subsequent Test 19 subtests
    prodStore.get("sku-p56-2").stock = 2;

    // Replay of finalized order returns HTTP 200 idempotent: true
    const resTxReplay = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: oTx1,
        razorpay_payment_id: payTx1,
        razorpay_signature: mkSig(oTx1, payTx1),
        reconcileToken: initTx.body.reconcileToken
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(resTxReplay.status, 200);
    assert.equal(resTxReplay.body.idempotent, true);

    // 6. Path A: Order.id collision retries cleanly WITHOUT duplicating stock/coupon, while razorpayPaymentId E11000 does NOT retry as id collision
    const stockBeforeCol = prodStore.get("sku-p56-2").stock;
    const initCol = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        firstName: "Col",
        lastName: "Lision",
        email: "p56-buyer@vmind.in",
        address: "1 Rd",
        city: "Jaipur",
        pincode: "302012",
        items: [{ productId: "sku-p56-2", size: "M", qty: 1 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    const oCol = initCol.body.razorpayOrder.id;
    const payCol = `pay_${oCol}`;
    failOrderIdOnce = true; // Throws E11000 keyPattern: { id: 1 } on 1st tx, retries on 2nd cleanly!
    const resCol = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: oCol,
        razorpay_payment_id: payCol,
        razorpay_signature: mkSig(oCol, payCol),
        reconcileToken: initCol.body.reconcileToken
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(resCol.status, 201);
    assert.equal(prodStore.get("sku-p56-2").stock, stockBeforeCol - 1); // Deducted strictly ONCE across tx retry!

    // TransientTransactionError inside Path A retries cleanly with exact single deduction
    const initTr = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        firstName: "Trans",
        lastName: "Retry",
        email: "p56-buyer@vmind.in",
        address: "1 Rd",
        city: "Jaipur",
        pincode: "302012",
        items: [{ productId: "sku-p56-2", size: "M", qty: 1 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    const oTr = initTr.body.razorpayOrder.id;
    const payTr = `pay_${oTr}`;
    transientAbortOnce = true;
    const resTr = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: oTr,
        razorpay_payment_id: payTr,
        razorpay_signature: mkSig(oTr, payTr),
        reconcileToken: initTr.body.reconcileToken
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(resTr.status, 201);
    assert.equal(prodStore.get("sku-p56-2").stock, stockBeforeCol - 2);

    // Ownership loss inside Path A transaction aborts cleanly (409 FINALIZATION_IN_PROGRESS) without mutating stock
    const initStaleTx = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        firstName: "Stale",
        lastName: "Tx",
        email: "p56-buyer@vmind.in",
        address: "1 Rd",
        city: "Jaipur",
        pincode: "302012",
        items: [{ productId: "sku-p56-1", size: "M", qty: 1 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    const oStaleTx = initStaleTx.body.razorpayOrder.id;
    const payStaleTx = `pay_${oStaleTx}`;
    expireClaimInsideTx = true;
    const resStaleTx = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: oStaleTx,
        razorpay_payment_id: payStaleTx,
        razorpay_signature: mkSig(oStaleTx, payStaleTx),
        reconcileToken: initStaleTx.body.reconcileToken
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(resStaleTx.status, 409);
    assert.equal(resStaleTx.body.code, "FINALIZATION_IN_PROGRESS");
    assert.equal(prodStore.get("sku-p56-1").stock, 1); // Untouched!

    // razorpayPaymentId duplicate E11000 returns idempotent winner (does NOT loop as Order.id collision)
    const initPayDup = await callApi(
      "POST",
      "/api/payments/razorpay/order",
      {
        firstName: "Pay",
        lastName: "Dup",
        email: "p56-buyer@vmind.in",
        address: "1 Rd",
        city: "Jaipur",
        pincode: "302012",
        items: [{ productId: "sku-p56-1", size: "M", qty: 1 }]
      },
      { Authorization: `Bearer ${custToken}` }
    );
    const oPayDup = initPayDup.body.razorpayOrder.id;
    const payDup = `pay_${oPayDup}`;
    failPaymentDupInTx = true;
    const resPayDup = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: oPayDup,
        razorpay_payment_id: payDup,
        razorpay_signature: mkSig(oPayDup, payDup),
        reconcileToken: initPayDup.body.reconcileToken
      },
      { Authorization: `Bearer ${custToken}` }
    );
    assert.equal(resPayDup.status, 200);
    assert.equal(resPayDup.body.idempotent, true);
    assert.equal(resPayDup.body.order.id, "VM-TXWIN");
  } finally {
    setMockTopo(0, "");
    mongoose.startSession = orig.startSession;
    paymentRouter._resetRazorpayFactory();
    User.findById = orig.userFindById;
    Product.findOne = orig.prodFindOne;
    Product.findOneAndUpdate = orig.prodFindOneAndUpdate;
    Product.updateOne = orig.prodUpdateOne;
    Coupon.findOne = orig.couponFindOne;
    Coupon.findOneAndUpdate = orig.couponFindOneAndUpdate;
    Coupon.updateOne = orig.couponUpdateOne;
    Order.findOne = orig.orderFindOne;
    Order.updateOne = orig.orderUpdateOne;
    Order.create = orig.orderCreate;
    CheckoutIntent.create = orig.intentCreate;
    CheckoutIntent.findOne = orig.intentFindOne;
    CheckoutIntent.findOneAndUpdate = orig.intentFindOneAndUpdate;
    CheckoutIntent.updateOne = orig.intentUpdateOne;
    RollbackFailure.create = orig.rollbackCreate;
    RollbackFailure.findOneAndUpdate = orig.rollbackFindOneAndUpdate;
    clearIdempotencyStore();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((r) => server.close(r));
  }
});

test("Phase 5.6B — Durable idempotent per-item & coupon RollbackFailure recovery, partial cancellation restock, and ambiguous DB reconciliation", async () => {
  const User = require("../models/User");
  const Product = require("../models/Product");
  const Coupon = require("../models/Coupon");
  const Order = require("../models/Order");
  const RollbackFailure = require("../models/RollbackFailure");
  const {
    restoreOrderStockForCancellation,
    reconcileRollbackFailure,
    buildRecoveryKey
  } = require("../utils/orderHelper");
  const { clearIdempotencyStore } = require("../middleware/idempotency");

  const orig = {
    userFindById: User.findById,
    prodFindOne: Product.findOne,
    prodUpdateOne: Product.updateOne,
    couponFindOne: Coupon.findOne,
    couponUpdateOne: Coupon.updateOne,
    orderFindOne: Order.findOne,
    orderUpdateOne: Order.updateOne,
    rollbackFind: RollbackFailure.find,
    rollbackFindOne: RollbackFailure.findOne,
    rollbackFindOneAndUpdate: RollbackFailure.findOneAndUpdate,
    rollbackUpdateOne: RollbackFailure.updateOne,
    rollbackCreate: RollbackFailure.create
  };

  const savedEnv = { JWT_SECRET: process.env.JWT_SECRET };
  const adminId = "674000000000000000000081";
  const usersById = new Map([[adminId, { _id: adminId, email: "rb-admin@vmind.in", role: "admin" }]]);

  const prodStore = new Map([
    ["sku-rb-1", { id: "sku-rb-1", name: "RB Tee 1", stock: 5, appliedRollbackKeys: [] }],
    ["sku-rb-2", { id: "sku-rb-2", name: "RB Tee 2", stock: 5, appliedRollbackKeys: [] }]
  ]);
  const couponStore = new Map([
    ["RBCOUP", { code: "RBCOUP", status: "Active", uses: 2, appliedRollbackKeys: [] }]
  ]);
  const orderStore = new Map([
    [
      "VM-RBCAN1",
      {
        id: "VM-RBCAN1",
        status: "Cancelled",
        inventoryRestored: false,
        restoredProductIds: [],
        rollbackStatus: "none",
        rollbackErrors: [],
        items: [
          { productId: "sku-rb-1", name: "RB Tee 1", qty: 2 },
          { productId: "sku-rb-2", name: "RB Tee 2", qty: 3 }
        ]
      }
    ]
  ]);
  const rollbackStore = new Map();

  let failSku2Once = false;
  let commitThenTimeoutSku2Once = false;
  let commitThenTimeoutCouponOnce = false;

  User.findById = (id) => ({ lean: async () => usersById.get(String(id)) || null });
  Product.findOne = (q) => {
    const val = prodStore.get(q?.id) ? { ...prodStore.get(q.id), appliedRollbackKeys: [...prodStore.get(q.id).appliedRollbackKeys] } : null;
    return { lean: async () => val, then: (r, j) => Promise.resolve(val).then(r, j) };
  };
  Product.updateOne = async (filter, update) => {
    const p = prodStore.get(filter.id);
    if (!p) return { matchedCount: 0, modifiedCount: 0 };
    if (filter.id === "sku-rb-2" && failSku2Once) {
      failSku2Once = false;
      throw new Error("Simulated DB outage on SKU 2");
    }
    if (!matchesMongoFilter(p, { id: filter.id }) || (filter.appliedRollbackKeys?.$ne && p.appliedRollbackKeys.includes(filter.appliedRollbackKeys.$ne))) {
      return { matchedCount: 0, modifiedCount: 0 };
    }
    if (update?.$inc?.stock !== undefined) p.stock += update.$inc.stock;
    if (update?.$addToSet?.appliedRollbackKeys && !p.appliedRollbackKeys.includes(update.$addToSet.appliedRollbackKeys)) {
      p.appliedRollbackKeys.push(update.$addToSet.appliedRollbackKeys);
    }
    if (filter.id === "sku-rb-2" && commitThenTimeoutSku2Once) {
      // Simulate MongoDB applying +qty AND appliedRollbackKeys BEFORE TCP timeout drops ACK!
      commitThenTimeoutSku2Once = false;
      const err = new Error("MongoNetworkTimeoutError: timed out after commit");
      err.isTimeout = true;
      throw err;
    }
    return { matchedCount: 1, modifiedCount: 1 };
  };

  Coupon.findOne = (q) => {
    const c = couponStore.get(String(q?.code || "").toUpperCase());
    const val = c ? { ...c, appliedRollbackKeys: [...c.appliedRollbackKeys] } : null;
    return { lean: async () => val, then: (r, j) => Promise.resolve(val).then(r, j) };
  };
  Coupon.updateOne = async (filter, update) => {
    const c = couponStore.get(String(filter?.code || "").toUpperCase());
    if (!c) return { matchedCount: 0, modifiedCount: 0 };
    if (filter.uses?.$gt !== undefined && !(c.uses > filter.uses.$gt)) return { matchedCount: 0, modifiedCount: 0 };
    if (filter.appliedRollbackKeys?.$ne && c.appliedRollbackKeys.includes(filter.appliedRollbackKeys.$ne)) {
      return { matchedCount: 0, modifiedCount: 0 };
    }
    if (update?.$inc?.uses !== undefined) c.uses += update.$inc.uses;
    if (update?.$addToSet?.appliedRollbackKeys && !c.appliedRollbackKeys.includes(update.$addToSet.appliedRollbackKeys)) {
      c.appliedRollbackKeys.push(update.$addToSet.appliedRollbackKeys);
    }
    if (commitThenTimeoutCouponOnce) {
      commitThenTimeoutCouponOnce = false;
      const err = new Error("socket timed out after coupon update");
      err.isTimeout = true;
      throw err;
    }
    return { matchedCount: 1, modifiedCount: 1 };
  };

  Order.findOne = (q) => ({ lean: async () => (q?.id ? orderStore.get(q.id) || null : null) });
  Order.updateOne = async (filter, update) => {
    const o = orderStore.get(filter.id);
    if (!o) return { matchedCount: 0, modifiedCount: 0 };
    Object.assign(o, update?.$set || {});
    const toAdd = update?.$addToSet?.restoredProductIds?.$each || [];
    for (const pid of toAdd) {
      if (!o.restoredProductIds.includes(pid)) o.restoredProductIds.push(pid);
    }
    return { matchedCount: 1, modifiedCount: 1 };
  };

  RollbackFailure.find = () => ({
    sort: () => ({ limit: () => ({ lean: async () => Array.from(rollbackStore.values()) }) })
  });
  RollbackFailure.findOne = (q) => {
    const exec = async () => {
      for (const rec of rollbackStore.values()) {
        if (matchesMongoFilter(rec, q)) return { ...rec, items: rec.items.map((it) => ({ ...it })) };
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (r, j) => p.then(r, j) };
  };
  RollbackFailure.findOneAndUpdate = async (filter, update, opts = {}) => {
    let matched = null;
    for (const rec of rollbackStore.values()) {
      if (matchesMongoFilter(rec, filter)) {
        matched = rec;
        break;
      }
    }
    if (!matched) {
      if (!opts?.upsert) return null;
      const key = filter.recoveryKey || `rb_${rollbackStore.size + 1}`;
      matched = { _id: key, attempts: 0, status: "pending_recovery", ...update?.$set };
      rollbackStore.set(key, matched);
    } else {
      Object.assign(matched, update?.$set || {});
    }
    if (update?.$inc?.attempts) matched.attempts = (matched.attempts || 0) + update.$inc.attempts;
    return { ...matched };
  };
  RollbackFailure.updateOne = async (filter, update) => {
    const rec = rollbackStore.get(filter.recoveryKey);
    if (!rec || (filter.status && rec.status !== filter.status)) return { matchedCount: 0, modifiedCount: 0 };
    Object.assign(rec, update?.$set || {});
    return { matchedCount: 1, modifiedCount: 1 };
  };
  RollbackFailure.create = async (d) => {
    rollbackStore.set(d.recoveryKey || `rb_${rollbackStore.size}`, { ...d });
    return d;
  };

  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  const callApi = (method, urlPath, body, headers = {}) =>
    new Promise((resolve, reject) => {
      const payload = body ? JSON.stringify(body) : "";
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: urlPath,
          method,
          headers: {
            ...(body ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
            ...headers
          }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => (raw += c));
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw || "{}") }));
        }
      );
      req.on("error", reject);
      if (payload) req.write(payload);
      req.end();
    });

  try {
    clearIdempotencyStore();
    process.env.JWT_SECRET = "vmind_test_secret_min_32_characters_long_2026";
    const adminToken = signToken({ _id: adminId, email: "rb-admin@vmind.in", role: "admin" }, "1h");

    // 1. Partial multi-SKU cancellation restock: SKU 1 succeeds (5->7), SKU 2 fails
    failSku2Once = true;
    const cancelRes1 = await restoreOrderStockForCancellation(orderStore.get("VM-RBCAN1"), {
      primaryError: "Customer cancelled"
    });
    assert.equal(cancelRes1.ok, false);
    assert.equal(prodStore.get("sku-rb-1").stock, 7);
    assert.equal(prodStore.get("sku-rb-2").stock, 5);
    assert.deepEqual(orderStore.get("VM-RBCAN1").restoredProductIds, ["sku-rb-1"]);
    assert.equal(orderStore.get("VM-RBCAN1").inventoryRestored, false);

    const recKey = buildRecoveryKey({ operation: "order_cancel_stock_rollback", orderId: "VM-RBCAN1" });
    const rbDoc1 = rollbackStore.get(recKey);
    assert.equal(rbDoc1.status, "pending_recovery");
    assert.equal(rbDoc1.items.find((i) => i.id === "sku-rb-1").restorationState, "restored");
    assert.equal(rbDoc1.items.find((i) => i.id === "sku-rb-2").restorationState, "pending");

    // 2. Retrying restoreOrderStockForCancellation skips SKU 1 (does NOT double-restore!), restores SKU 2 (5->8), resolves record!
    const cancelRes2 = await restoreOrderStockForCancellation(orderStore.get("VM-RBCAN1"), {
      primaryError: "Retry restock"
    });
    assert.equal(cancelRes2.ok, true);
    assert.equal(prodStore.get("sku-rb-1").stock, 7); // Strictly untouched (no +2 twice)!
    assert.equal(prodStore.get("sku-rb-2").stock, 8); // Restored +3 once!
    assert.equal(orderStore.get("VM-RBCAN1").inventoryRestored, true);
    assert.equal(rollbackStore.get(recKey).status, "resolved");

    // 3. Re-running reconcile endpoint on resolved record returns idempotent ok with zero stock changes
    const recEndpointResolved = await callApi(
      "POST",
      `/api/orders/rollback-failures/${encodeURIComponent(recKey)}/reconcile`,
      {},
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(recEndpointResolved.status, 200);
    assert.equal(recEndpointResolved.body.alreadyResolved, true);
    assert.equal(prodStore.get("sku-rb-1").stock, 7);
    assert.equal(prodStore.get("sku-rb-2").stock, 8);

    // 4. Ambiguous DB timeout AFTER commit on both SKU 2 and Coupon: reconciling checks appliedRollbackKeys FIRST -> zero double-restock or double coupon decrement!
    const ambigKey = "checkout_rollback:pay_ambig_56";
    rollbackStore.set(ambigKey, {
      _id: ambigKey,
      recoveryKey: ambigKey,
      operation: "checkout_compensation_rollback",
      status: "pending_recovery",
      razorpayPaymentId: "pay_ambig_56",
      items: [
        { id: "sku-rb-1", productId: "sku-rb-1", name: "RB Tee 1", qty: 1, restorationState: "restored" },
        { id: "sku-rb-2", productId: "sku-rb-2", name: "RB Tee 2", qty: 1, restorationState: "ambiguous" }
      ],
      couponCode: "RBCOUP",
      couponRestorationState: "ambiguous",
      rollbackError: "Ambiguous socket timeout",
      attempts: 1
    });

    // Trigger direct ambiguous update failure where DB committed BEFORE throwing timeout error!
    commitThenTimeoutSku2Once = true;
    commitThenTimeoutCouponOnce = true;
    // First attempt via reconcile hits the commit-then-timeout -> stock went 8->9, coupon went 2->1 on DB, while reconcile returns pending/ambiguous!
    const firstAmbigAttempt = await reconcileRollbackFailure(ambigKey);
    assert.equal(firstAmbigAttempt.ok, false);
    assert.equal(prodStore.get("sku-rb-2").stock, 9);
    assert.equal(couponStore.get("RBCOUP").uses, 1);
    assert.equal(rollbackStore.get(ambigKey).status, "pending_recovery"); // Not prematurely resolved!

    // Second reconcile detects appliedRollbackKeys ALREADY present -> marks resolved WITHOUT re-incrementing stock or re-decrementing coupon!
    const secondAmbigAttempt = await callApi(
      "POST",
      `/api/orders/rollback-failures/${encodeURIComponent(ambigKey)}/reconcile`,
      {},
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(secondAmbigAttempt.status, 200);
    assert.equal(secondAmbigAttempt.body.resolved, true);
    assert.equal(prodStore.get("sku-rb-1").stock, 7); // Already restored -> untouched!
    assert.equal(prodStore.get("sku-rb-2").stock, 9); // Reconciled from appliedRollbackKeys -> NOT 10!
    assert.equal(couponStore.get("RBCOUP").uses, 1); // Reconciled from appliedRollbackKeys -> NOT 0!
    assert.equal(rollbackStore.get(ambigKey).status, "resolved");
  } finally {
    User.findById = orig.userFindById;
    Product.findOne = orig.prodFindOne;
    Product.updateOne = orig.prodUpdateOne;
    Coupon.findOne = orig.couponFindOne;
    Coupon.updateOne = orig.couponUpdateOne;
    Order.findOne = orig.orderFindOne;
    Order.updateOne = orig.orderUpdateOne;
    RollbackFailure.find = orig.rollbackFind;
    RollbackFailure.findOne = orig.rollbackFindOne;
    RollbackFailure.findOneAndUpdate = orig.rollbackFindOneAndUpdate;
    RollbackFailure.updateOne = orig.rollbackUpdateOne;
    RollbackFailure.create = orig.rollbackCreate;
    clearIdempotencyStore();
    if (savedEnv.JWT_SECRET === undefined) delete process.env.JWT_SECRET;
    else process.env.JWT_SECRET = savedEnv.JWT_SECRET;
    await new Promise((r) => server.close(r));
  }
});

test("Phase 5.8A — Transactional RollbackAppliedKey deduplication, ambiguous commit reconciliation, standalone fail-closed, and concurrent reconcile locking", async () => {
  const mongoose = require("mongoose");
  const User = require("../models/User");
  const Product = require("../models/Product");
  const Coupon = require("../models/Coupon");
  const Order = require("../models/Order");
  const RollbackFailure = require("../models/RollbackFailure");
  const RollbackAppliedKey = require("../models/RollbackAppliedKey");
  const {
    restoreOrderStock,
    restoreCouponUsage,
    reconcileRollbackFailure,
    recordRollbackFailure
  } = require("../utils/orderHelper");
  const { clearIdempotencyStore } = require("../middleware/idempotency");

  const orig = {
    userFindById: User.findById,
    prodFindOne: Product.findOne,
    prodFindOneAndUpdate: Product.findOneAndUpdate,
    prodUpdateOne: Product.updateOne,
    couponFindOne: Coupon.findOne,
    couponFindOneAndUpdate: Coupon.findOneAndUpdate,
    couponUpdateOne: Coupon.updateOne,
    orderFindOne: Order.findOne,
    orderUpdateOne: Order.updateOne,
    rollbackFindOne: RollbackFailure.findOne,
    rollbackFindOneAndUpdate: RollbackFailure.findOneAndUpdate,
    rollbackUpdateOne: RollbackFailure.updateOne,
    rollbackCreate: RollbackFailure.create,
    appliedKeyFindOne: RollbackAppliedKey.findOne,
    appliedKeyFindOneAndUpdate: RollbackAppliedKey.findOneAndUpdate,
    appliedKeyCreate: RollbackAppliedKey.create,
    startSession: mongoose.startSession
  };

  const savedEnv = {
    NODE_ENV: process.env.NODE_ENV,
    DB_ENV: process.env.DB_ENV,
    JWT_SECRET: process.env.JWT_SECRET
  };

  const adminId = "674000000000000000000088";
  const usersById = new Map([[adminId, { _id: adminId, email: "p58-admin@vmind.in", role: "admin" }]]);
  const prodStore = new Map();
  const couponStore = new Map();
  const orderStore = new Map();
  const rollbackStore = new Map();
  const appliedKeyStore = new Map();

  let topoType = "ReplicaSetWithPrimary";
  let fakeReadyState = 1;
  const setTopo = (rs, tp) => {
    fakeReadyState = rs;
    topoType = tp;
    if (rs === 0) {
      delete mongoose.connection.readyState;
      delete mongoose.connection.client;
    } else {
      Object.defineProperty(mongoose.connection, "readyState", { get: () => fakeReadyState, configurable: true });
      Object.defineProperty(mongoose.connection, "client", {
        get: () => ({ topology: { description: { type: topoType } } }),
        configurable: true
      });
    }
  };

  const cloneMap = (m) => {
    const out = new Map();
    for (const [k, v] of m.entries()) {
      out.set(k, {
        ...v,
        ...(Array.isArray(v.appliedRollbackKeys) ? { appliedRollbackKeys: [...v.appliedRollbackKeys] } : {}),
        ...(Array.isArray(v.items) ? { items: v.items.map((x) => ({ ...x })) } : {})
      });
    }
    return out;
  };

  let failProductInTxOnce = false;
  let commitThenTimeoutTxOnce = false;
  let txGateDeferred = null;
  let reconcileGateDeferred = null;

  const createDeferred = () => {
    let resolve;
    const promise = new Promise((r) => {
      resolve = r;
    });
    return { promise, resolve };
  };
  const waitBarrier = (p, label) =>
    Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(`Timeout: ${label}`)), 3000))]);

  const activeKeyLocks = new Set();
  mongoose.startSession = async () => {
    const sessionState = { keysWritten: [], prodRollback: [], couponRollback: [] };
    return {
      _txState: sessionState,
      async withTransaction(fn) {
        let attempts = 0;
        while (attempts < 3) {
          attempts += 1;
          sessionState.keysWritten = [];
          sessionState.prodRollback = [];
          sessionState.couponRollback = [];
          try {
            await fn();
            if (commitThenTimeoutTxOnce) {
              // Commit happened on server, then network ACK timed out!
              commitThenTimeoutTxOnce = false;
              const err = new Error("MongoNetworkTimeoutError: socket dropped after tx commit");
              err.isTimeout = true;
              throw err;
            }
            for (const k of sessionState.keysWritten) activeKeyLocks.delete(k);
            return;
          } catch (err) {
            for (const k of sessionState.keysWritten) activeKeyLocks.delete(k);
            if (!err?.isTimeout) {
              // Roll back ONLY this transaction's own mutations (never erase another concurrent tx!)
              for (const k of sessionState.keysWritten) appliedKeyStore.delete(k);
              for (const { id, delta } of sessionState.prodRollback) {
                const p = prodStore.get(id);
                if (p) p.stock -= delta;
              }
              for (const { code, delta } of sessionState.couponRollback) {
                const c = couponStore.get(code);
                if (c) c.uses -= delta;
              }
            }
            if (err?.hasErrorLabel?.("TransientTransactionError") && attempts < 3) {
              await new Promise((r) => setTimeout(r, 5));
              continue;
            }
            throw err;
          }
        }
      },
      async endSession() {}
    };
  };

  User.findById = (id) => ({ lean: async () => usersById.get(String(id)) || null });
  Product.findOne = (q) => {
    const p = prodStore.get(q?.id) || null;
    const val = p ? { ...p, appliedRollbackKeys: [...(p.appliedRollbackKeys || [])] } : null;
    return { lean: async () => val, session: () => ({ lean: async () => val }), then: (r, j) => Promise.resolve(val).then(r, j) };
  };
  Product.findOneAndUpdate = async (filter, update, opts = {}) => {
    if (failProductInTxOnce) {
      failProductInTxOnce = false;
      throw new Error("Simulated product failure inside tx");
    }
    if (txGateDeferred) {
      const g = txGateDeferred;
      txGateDeferred = null;
      g.notifyEntered?.();
      await g.promise;
    }
    const p = prodStore.get(filter.id);
    if (!p || !matchesMongoFilter(p, filter)) return null;
    if (update?.$inc?.stock !== undefined) {
      p.stock += update.$inc.stock;
      opts?.session?._txState?.prodRollback?.push({ id: p.id, delta: update.$inc.stock });
    }
    return { ...p };
  };
  Product.updateOne = async () => {
    throw new Error("Unexpected non-transactional Product.updateOne in transactional Phase 5.8 test");
  };

  Coupon.findOne = (q) => {
    const c = couponStore.get(String(q?.code || "").toUpperCase());
    const val = c ? { ...c, appliedRollbackKeys: [...(c.appliedRollbackKeys || [])] } : null;
    return { lean: async () => val, then: (r, j) => Promise.resolve(val).then(r, j) };
  };
  Coupon.findOneAndUpdate = async (filter, update, opts = {}) => {
    const c = couponStore.get(String(filter?.code || "").toUpperCase());
    if (!c || !matchesMongoFilter(c, filter)) return null;
    if (update?.$inc?.uses !== undefined) {
      c.uses += update.$inc.uses;
      opts?.session?._txState?.couponRollback?.push({ code: c.code, delta: update.$inc.uses });
    }
    return { ...c };
  };
  Coupon.updateOne = async () => {
    throw new Error("Unexpected non-transactional Coupon.updateOne in transactional Phase 5.8 test");
  };

  RollbackAppliedKey.findOne = (q) => {
    const rec = appliedKeyStore.get(q?.mutationKey) || null;
    const val = rec ? { ...rec } : null;
    return {
      lean: async () => val,
      session: () => ({ lean: async () => val }),
      then: (r, j) => Promise.resolve(val).then(r, j)
    };
  };
  RollbackAppliedKey.findOneAndUpdate = async (filter, update) => {
    for (const rec of appliedKeyStore.values()) {
      if (matchesMongoFilter(rec, filter)) {
        Object.assign(rec, update?.$set || {});
        return { ...rec };
      }
    }
    return null;
  };
  RollbackAppliedKey.create = async (docs, opts = {}) => {
    const arr = Array.isArray(docs) ? docs : [docs];
    const created = [];
    for (const doc of arr) {
      if (activeKeyLocks.has(doc.mutationKey)) {
        const wErr = new Error("WriteConflict on in-flight RollbackAppliedKey");
        wErr.hasErrorLabel = (l) => l === "TransientTransactionError";
        throw wErr;
      }
      if (appliedKeyStore.has(doc.mutationKey)) {
        const err = new Error("E11000 duplicate mutationKey");
        err.code = 11000;
        err.keyPattern = { mutationKey: 1 };
        throw err;
      }
      activeKeyLocks.add(doc.mutationKey);
      const saved = { ...doc, _id: `ak_${appliedKeyStore.size + 1}` };
      appliedKeyStore.set(doc.mutationKey, saved);
      opts?.session?._txState?.keysWritten?.push(doc.mutationKey);
      created.push(saved);
    }
    return Array.isArray(docs) ? created : created[0];
  };

  Order.findOne = (q) => ({ lean: async () => (q?.id ? orderStore.get(q.id) || null : null) });
  Order.updateOne = async (filter, update) => {
    const o = orderStore.get(filter.id);
    if (!o) return { matchedCount: 0, modifiedCount: 0 };
    Object.assign(o, update?.$set || {});
    return { matchedCount: 1, modifiedCount: 1 };
  };

  RollbackFailure.findOne = (q) => {
    const exec = async () => {
      for (const rec of rollbackStore.values()) {
        if (matchesMongoFilter(rec, q)) {
          return { ...rec, items: (rec.items || []).map((it) => ({ ...it })) };
        }
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (r, j) => p.then(r, j) };
  };
  RollbackFailure.findOneAndUpdate = async (filter, update, opts = {}) => {
    if (reconcileGateDeferred && filter?.reconciliationClaimId && update?.$set?.status) {
      const g = reconcileGateDeferred;
      reconcileGateDeferred = null;
      g.notifyEntered?.();
      await g.promise;
    }
    let matched = null;
    for (const rec of rollbackStore.values()) {
      if (matchesMongoFilter(rec, filter)) {
        matched = rec;
        break;
      }
    }
    if (!matched) {
      if (!opts?.upsert) return null;
      const key = filter.recoveryKey || `rb_${rollbackStore.size + 1}`;
      matched = { _id: key, attempts: 0, status: "pending_recovery", ...update?.$set };
      rollbackStore.set(key, matched);
    } else {
      Object.assign(matched, update?.$set || {});
    }
    if (update?.$inc?.attempts) matched.attempts = (matched.attempts || 0) + update.$inc.attempts;
    return { ...matched };
  };
  RollbackFailure.updateOne = async () => ({ matchedCount: 0, modifiedCount: 0 });
  RollbackFailure.create = async (d) => {
    rollbackStore.set(d.recoveryKey || `rb_${rollbackStore.size + 1}`, { ...d });
    return d;
  };

  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  const callApi = (method, urlPath, body, headers = {}) =>
    new Promise((resolve, reject) => {
      const payload = body ? JSON.stringify(body) : "";
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: urlPath,
          method,
          headers: {
            ...(body ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
            ...headers
          }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => (raw += c));
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw || "{}") }));
        }
      );
      req.on("error", reject);
      if (payload) req.write(payload);
      req.end();
    });

  try {
    clearIdempotencyStore();
    process.env.NODE_ENV = "production";
    process.env.DB_ENV = "staging";
    process.env.JWT_SECRET = "vmind_test_secret_min_32_characters_long_2026";
    const adminToken = signToken({ _id: adminId, email: "p58-admin@vmind.in", role: "admin" }, "1h");

    setTopo(1, "ReplicaSetWithPrimary");
    prodStore.set("sku-58-1", { id: "sku-58-1", name: "P58 Item", stock: 10, appliedRollbackKeys: [] });
    couponStore.set("P58COUP", { code: "P58COUP", uses: 2, appliedRollbackKeys: [] });

    // 1. Concurrent restoreOrderStock on same recoveryKey -> RollbackAppliedKey enforces EXACTLY ONCE (+2, not +4) & leaves product array empty!
    const enteredTx = createDeferred();
    const releaseTx = createDeferred();
    txGateDeferred = { promise: releaseTx.promise, notifyEntered: () => enteredTx.resolve() };
    const rA = restoreOrderStock([{ id: "sku-58-1", name: "P58 Item", qty: 2 }], { recoveryKey: "rk_conc_58" });
    await waitBarrier(enteredTx.promise, "txConc");
    const rB = restoreOrderStock([{ id: "sku-58-1", name: "P58 Item", qty: 2 }], { recoveryKey: "rk_conc_58" });
    releaseTx.resolve();
    const [resA, resB] = await Promise.all([rA, rB]);
    assert.equal(resA.ok, true);
    assert.equal(resB.ok, true);
    assert.equal(prodStore.get("sku-58-1").stock, 12);
    assert.equal(prodStore.get("sku-58-1").appliedRollbackKeys.length, 0); // Unbounded array NOT grown!
    assert.equal(appliedKeyStore.get("rk_conc_58:item:sku-58-1").state, "applied");

    // 2. Concurrent restoreCouponUsage -> decremented strictly ONCE (uses 2 -> 1)
    const [cA, cB] = await Promise.all([
      restoreCouponUsage("P58COUP", { recoveryKey: "rk_conc_58" }),
      restoreCouponUsage("P58COUP", { recoveryKey: "rk_conc_58" })
    ]);
    assert.equal(cA.ok, true);
    assert.equal(cB.ok, true);
    assert.equal(couponStore.get("P58COUP").uses, 1);
    assert.equal(couponStore.get("P58COUP").appliedRollbackKeys.length, 0);
    assert.equal(appliedKeyStore.get("rk_conc_58:coupon:P58COUP").state, "applied");

    // 3. Transaction failure aborts cleanly -> leaves ZERO RollbackAppliedKey committed!
    failProductInTxOnce = true;
    const failedTxRes = await restoreOrderStock([{ id: "sku-58-1", qty: 2 }], {
      recoveryKey: "rk_fail_tx_58",
      skipRecordFailure: true
    });
    assert.equal(failedTxRes.ok, false);
    assert.equal(prodStore.get("sku-58-1").stock, 12);
    assert.equal(appliedKeyStore.has("rk_fail_tx_58:item:sku-58-1"), false);

    // 4. Ambiguous commit (committed stock + key BEFORE throwing timeout) -> retry reads persisted RollbackAppliedKey & does NOT re-increment!
    commitThenTimeoutTxOnce = true;
    const ambigRes = await restoreOrderStock([{ id: "sku-58-1", qty: 3 }], {
      recoveryKey: "rk_ambig_tx_58",
      skipRecordFailure: true
    });
    assert.equal(ambigRes.ok, false);
    assert.equal(prodStore.get("sku-58-1").stock, 15);
    assert.equal(appliedKeyStore.get("rk_ambig_tx_58:item:sku-58-1").state, "applied");

    const retryAmbig = await restoreOrderStock([{ id: "sku-58-1", qty: 3 }], {
      recoveryKey: "rk_ambig_tx_58",
      skipRecordFailure: true
    });
    assert.equal(retryAmbig.ok, true);
    assert.equal(retryAmbig.restored[0].alreadyApplied, true);
    assert.equal(prodStore.get("sku-58-1").stock, 15); // NOT 18!

    // 5. Legacy Phase 5.6 appliedRollbackKeys compatibility -> honored and never double-restored!
    prodStore.set("sku-58-legacy", {
      id: "sku-58-legacy",
      name: "Legacy SKU",
      stock: 5,
      appliedRollbackKeys: ["rk_legacy_58:item:sku-58-legacy"]
    });
    const legRes = await restoreOrderStock([{ id: "sku-58-legacy", qty: 4 }], { recoveryKey: "rk_legacy_58" });
    assert.equal(legRes.ok, true);
    assert.equal(legRes.restored[0].alreadyApplied, true);
    assert.equal(prodStore.get("sku-58-legacy").stock, 5);

    // 6. Connected Standalone DB (readyState === 1, Standalone) fails closed safely for rollback!
    setTopo(1, "Standalone");
    const stdRb = await restoreOrderStock([{ id: "sku-58-1", qty: 1 }], {
      recoveryKey: "rk_std_58",
      skipRecordFailure: true
    });
    assert.equal(stdRb.ok, false);
    assert.match(stdRb.failures[0].reason, /TRANSACTIONS_REQUIRED/);
    assert.equal(prodStore.get("sku-58-1").stock, 15);
    assert.equal(appliedKeyStore.has("rk_std_58:item:sku-58-1"), false);

    // 7. Reconcile concurrency locking, stale owner fencing, expired lease recovery, and resolved immutability
    setTopo(1, "ReplicaSetWithPrimary");
    rollbackStore.set("rk_rec_lease", {
      _id: "rk_rec_lease",
      recoveryKey: "rk_rec_lease",
      operation: "checkout_compensation_rollback",
      status: "pending_recovery",
      items: [{ id: "sku-58-1", productId: "sku-58-1", name: "P58 Item", qty: 1, restorationState: "pending" }],
      couponCode: "P58COUP",
      couponRestorationState: "pending",
      rollbackError: "prior failure",
      attempts: 1,
      reconciliationClaimId: "",
      reconciliationClaimExpiresAt: null
    });

    const enteredRec = createDeferred();
    const releaseRec = createDeferred();
    reconcileGateDeferred = { promise: releaseRec.promise, notifyEntered: () => enteredRec.resolve() };
    const rec1P = callApi(
      "POST",
      "/api/orders/rollback-failures/rk_rec_lease/reconcile",
      {},
      { Authorization: `Bearer ${adminToken}`, "X-Idempotency-Key": "rec_key_1" }
    );
    await waitBarrier(enteredRec.promise, "recLock");

    // Concurrent second request with DIFFERENT idempotency key is rejected 409 RECONCILIATION_IN_PROGRESS!
    const rec2Res = await callApi(
      "POST",
      "/api/orders/rollback-failures/rk_rec_lease/reconcile",
      {},
      { Authorization: `Bearer ${adminToken}`, "X-Idempotency-Key": "rec_key_2" }
    );
    assert.equal(rec2Res.status, 409);
    assert.equal(rec2Res.body.code, "RECONCILIATION_IN_PROGRESS");

    releaseRec.resolve();
    const rec1Res = await rec1P;
    assert.equal(rec1Res.status, 200);
    assert.equal(rec1Res.body.resolved, true);
    assert.equal(prodStore.get("sku-58-1").stock, 16);
    assert.equal(couponStore.get("P58COUP").uses, 0);

    // Calling recordRollbackFailure again on an already-resolved key MUST NOT revert resolved -> pending_recovery!
    await recordRollbackFailure({
      recoveryKey: "rk_rec_lease",
      operation: "checkout_compensation_rollback",
      items: [{ id: "sku-58-1", qty: 1, restorationState: "pending" }],
      rollbackError: "late replay"
    });
    assert.equal(rollbackStore.get("rk_rec_lease").status, "resolved");

    // Repeated reconcile on resolved record returns 200 alreadyResolved without touching stock/coupon
    const rec3Res = await callApi(
      "POST",
      "/api/orders/rollback-failures/rk_rec_lease/reconcile",
      {},
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(rec3Res.status, 200);
    assert.equal(rec3Res.body.alreadyResolved, true);
    assert.equal(prodStore.get("sku-58-1").stock, 16);

    // Expired lease can be recovered cleanly AND stale owner losing lease mid-flight gets 409 & cannot overwrite!
    rollbackStore.set("rk_rec_expired", {
      _id: "rk_rec_expired",
      recoveryKey: "rk_rec_expired",
      operation: "checkout_stock_rollback",
      status: "pending_recovery",
      items: [{ id: "sku-58-1", productId: "sku-58-1", name: "P58 Item", qty: 1, restorationState: "pending" }],
      couponCode: "",
      couponRestorationState: "none",
      rollbackError: "stalled worker",
      attempts: 1,
      reconciliationClaimId: "dead_worker_claim",
      reconciliationClaimExpiresAt: new Date(Date.now() - 5000)
    });
    const recExpired = await reconcileRollbackFailure("rk_rec_expired");
    assert.equal(recExpired.resolved, true);
    assert.equal(prodStore.get("sku-58-1").stock, 17);

    // Stale owner attempt: lease changes during pause before completion update -> 409 & newer state intact!
    rollbackStore.set("rk_rec_stale", {
      _id: "rk_rec_stale",
      recoveryKey: "rk_rec_stale",
      operation: "checkout_stock_rollback",
      status: "pending_recovery",
      items: [{ id: "sku-58-1", productId: "sku-58-1", name: "P58 Item", qty: 1, restorationState: "pending" }],
      couponCode: "",
      couponRestorationState: "none",
      rollbackError: "stale test",
      attempts: 1,
      reconciliationClaimId: "",
      reconciliationClaimExpiresAt: null
    });
    const enteredStale = createDeferred();
    const releaseStale = createDeferred();
    reconcileGateDeferred = { promise: releaseStale.promise, notifyEntered: () => enteredStale.resolve() };
    const staleP = reconcileRollbackFailure("rk_rec_stale").catch((e) => e);
    await waitBarrier(enteredStale.promise, "staleRec");
    // Newer worker steals ownership before stale worker writes completion!
    rollbackStore.get("rk_rec_stale").reconciliationClaimId = "newer_reconciler_claim";
    rollbackStore.get("rk_rec_stale").reconciliationClaimExpiresAt = new Date(Date.now() + 30000);
    releaseStale.resolve();
    const staleErr = await staleP;
    assert.equal(staleErr.status, 409);
    assert.equal(staleErr.code, "RECONCILIATION_IN_PROGRESS");
    assert.equal(rollbackStore.get("rk_rec_stale").reconciliationClaimId, "newer_reconciler_claim");
  } finally {
    setTopo(0, "");
    mongoose.startSession = orig.startSession;
    User.findById = orig.userFindById;
    Product.findOne = orig.prodFindOne;
    Product.findOneAndUpdate = orig.prodFindOneAndUpdate;
    Product.updateOne = orig.prodUpdateOne;
    Coupon.findOne = orig.couponFindOne;
    Coupon.findOneAndUpdate = orig.couponFindOneAndUpdate;
    Coupon.updateOne = orig.couponUpdateOne;
    Order.findOne = orig.orderFindOne;
    Order.updateOne = orig.orderUpdateOne;
    RollbackFailure.findOne = orig.rollbackFindOne;
    RollbackFailure.findOneAndUpdate = orig.rollbackFindOneAndUpdate;
    RollbackFailure.updateOne = orig.rollbackUpdateOne;
    RollbackFailure.create = orig.rollbackCreate;
    RollbackAppliedKey.findOne = orig.appliedKeyFindOne;
    RollbackAppliedKey.findOneAndUpdate = orig.appliedKeyFindOneAndUpdate;
    RollbackAppliedKey.create = orig.appliedKeyCreate;
    clearIdempotencyStore();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((r) => server.close(r));
  }
});

test("Phase 5.8B — Sanitized production 500 errors, DB_ENV=production guards across standalone/sandbox/JWT/seed", async () => {
  const User = require("../models/User");
  const RollbackFailure = require("../models/RollbackFailure");
  const Product = require("../models/Product");
  const Coupon = require("../models/Coupon");
  const Order = require("../models/Order");
  const Review = require("../models/Review");
  const StoreConfig = require("../models/StoreConfig");
  const { validateStartupEnvironment } = require("../config/db");
  const { ensureDatabaseSeeded } = require("../seed");
  const { isUnsafeStandaloneFallbackAllowed } = require("../utils/orderHelper");
  const { clearIdempotencyStore } = require("../middleware/idempotency");

  const orig = {
    userFindById: User.findById,
    userFindOne: User.findOne,
    userCreate: User.create,
    prodCount: Product.countDocuments,
    couponCount: Coupon.countDocuments,
    orderCount: Order.countDocuments,
    reviewCount: Review.countDocuments,
    cfgFindOne: StoreConfig.findOne,
    cfgCreate: StoreConfig.create,
    rbFindOneAndUpdate: RollbackFailure.findOneAndUpdate
  };

  const savedEnv = {
    NODE_ENV: process.env.NODE_ENV,
    DB_ENV: process.env.DB_ENV,
    JWT_SECRET: process.env.JWT_SECRET,
    ALLOW_STANDALONE_UNSAFE_CHECKOUT: process.env.ALLOW_STANDALONE_UNSAFE_CHECKOUT,
    ALLOW_RAZORPAY_DEMO: process.env.ALLOW_RAZORPAY_DEMO,
    RAZORPAY_KEY_ID: process.env.RAZORPAY_KEY_ID,
    RAZORPAY_KEY_SECRET: process.env.RAZORPAY_KEY_SECRET,
    ADMIN_SEED_PASSWORD: process.env.ADMIN_SEED_PASSWORD,
    DEMO_SEED_PASSWORD: process.env.DEMO_SEED_PASSWORD,
    DISABLE_SEED: process.env.DISABLE_SEED
  };

  const adminId = "674000000000000000000089";
  User.findById = () => ({ lean: async () => ({ _id: adminId, email: "p58-sec@vmind.in", role: "admin" }) });

  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  const callApi = (method, urlPath, body, headers = {}) =>
    new Promise((resolve, reject) => {
      const payload = body ? JSON.stringify(body) : "";
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: urlPath,
          method,
          headers: {
            ...(body ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
            ...headers
          }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => (raw += c));
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw || "{}") }));
        }
      );
      req.on("error", reject);
      if (payload) req.write(payload);
      req.end();
    });

  try {
    clearIdempotencyStore();
    process.env.JWT_SECRET = "vmind_test_secret_min_32_characters_long_2026";
    const adminToken = signToken({ _id: adminId, email: "p58-sec@vmind.in", role: "admin" }, "1h");

    // 1. Unexpected internal exception in production hides raw internal exception details
    process.env.NODE_ENV = "production";
    process.env.DB_ENV = "production";
    RollbackFailure.findOneAndUpdate = async () => {
      throw new Error("ECONNREFUSED 10.22.1.4:27017 internal cluster socket secret");
    };
    const internal500Res = await callApi(
      "POST",
      "/api/orders/rollback-failures/rk_err/reconcile",
      {},
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(internal500Res.status, 500);
    assert.equal(internal500Res.body.message, "Failed to reconcile rollback failure record.");
    assert.doesNotMatch(internal500Res.body.message, /ECONNREFUSED|10\.22/);

    // 4xx validation messages remain intact in production
    const bad400Res = await callApi(
      "GET",
      "/api/orders/rollback-failures?status=bogus",
      null,
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(bad400Res.status, 400);
    assert.match(bad400Res.body.message, /Invalid status filter/);

    // 2. Startup validator rejects DB_ENV=production with missing or non-production NODE_ENV
    assert.throws(
      () => validateStartupEnvironment({ DB_ENV: "production", JWT_SECRET: "vmind_test_secret_min_32_characters_long_2026" }),
      /DB_ENV=production requires NODE_ENV=production/
    );
    assert.throws(
      () => validateStartupEnvironment({ DB_ENV: "production", NODE_ENV: "development", JWT_SECRET: "vmind_test_secret_min_32_characters_long_2026" }),
      /DB_ENV=production requires NODE_ENV=production/
    );

    // 3. Even if NODE_ENV=development, DB_ENV=production blocks unsafe standalone checkout & sandbox demo payments!
    process.env.NODE_ENV = "development";
    process.env.DB_ENV = "production";
    process.env.ALLOW_STANDALONE_UNSAFE_CHECKOUT = "true";
    process.env.ALLOW_RAZORPAY_DEMO = "true";
    process.env.RAZORPAY_KEY_ID = "";
    process.env.RAZORPAY_KEY_SECRET = "";
    assert.equal(isUnsafeStandaloneFallbackAllowed(), false);

    // Sandbox /razorpay/verify demo blocked when DB_ENV=production regardless of NODE_ENV
    const demoBlockedRes = await callApi(
      "POST",
      "/api/payments/razorpay/verify",
      { razorpay_order_id: "order_demo_123", razorpay_payment_id: "pay_demo_123" },
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(demoBlockedRes.status, 503);
    assert.match(demoBlockedRes.body.message, /Razorpay keys are not configured/i);

    // 4. Seed credential safety: production refuses fallback password, development preserves fallback!
    const createdUsers = [];
    User.findOne = async () => null;
    User.create = async (u) => {
      createdUsers.push(u);
      return u;
    };
    Product.countDocuments = async () => 5;
    Coupon.countDocuments = async () => 3;
    Order.countDocuments = async () => 2;
    Review.countDocuments = async () => 4;
    StoreConfig.findOne = async () => ({ key: "ok" });
    StoreConfig.create = async () => ({});

    delete process.env.ADMIN_SEED_PASSWORD;
    delete process.env.DEMO_SEED_PASSWORD;
    delete process.env.DISABLE_SEED;
    process.env.NODE_ENV = "production";
    process.env.DB_ENV = "production";
    await assert.rejects(() => ensureDatabaseSeeded(), /requires explicit ADMIN_SEED_PASSWORD/);
    assert.equal(createdUsers.length, 0);

    // With explicit strong ADMIN_SEED_PASSWORD in production: seeds admin, skips hardcoded demo user!
    process.env.ADMIN_SEED_PASSWORD = "Strong_Prod_Admin_Pass_2026!";
    await ensureDatabaseSeeded();
    assert.equal(createdUsers.length, 1);
    assert.equal(createdUsers[0].role, "admin");
    assert.equal(createdUsers[0].password, "Strong_Prod_Admin_Pass_2026!");

    // In development (NODE_ENV=development, DB_ENV=staging): preserves dev fallback seed functionality
    createdUsers.length = 0;
    delete process.env.ADMIN_SEED_PASSWORD;
    delete process.env.DEMO_SEED_PASSWORD;
    process.env.NODE_ENV = "development";
    process.env.DB_ENV = "staging";
    await ensureDatabaseSeeded();
    assert.equal(createdUsers.length, 2);
  } finally {
    User.findById = orig.userFindById;
    User.findOne = orig.userFindOne;
    User.create = orig.userCreate;
    Product.countDocuments = orig.prodCount;
    Coupon.countDocuments = orig.couponCount;
    Order.countDocuments = orig.orderCount;
    Review.countDocuments = orig.reviewCount;
    StoreConfig.findOne = orig.cfgFindOne;
    StoreConfig.create = orig.cfgCreate;
    RollbackFailure.findOneAndUpdate = orig.rbFindOneAndUpdate;
    clearIdempotencyStore();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((r) => server.close(r));
  }
});

test("Phase 5.13 Strategy 4: Order schema naming, startup Order.init gating, error sanitization, and regression guards", async () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const Order = require("../models/Order");
  const {
    ORDER_PAYMENT_INDEX_NAME,
    sanitizeMongoErrorMessage,
    verifyOrderPaymentIndexSchemaDefinition,
    ensureOrderIndexesInitialized,
    getOrderIndexStatus,
    resetOrderIndexInitStateForTests
  } = require("../config/db");

  // 1-5: Verify Order schema exposes exactly one razorpayPaymentId index with canonical Strategy 4 definition
  const orderIndexes = Order.schema.indexes();
  const paymentIndexes = orderIndexes.filter(
    ([fields]) => fields && Object.keys(fields).length === 1 && "razorpayPaymentId" in fields
  );
  assert.equal(paymentIndexes.length, 1);

  const [payFields, payOpts] = paymentIndexes[0];
  assert.deepEqual(payFields, { razorpayPaymentId: 1 });
  assert.equal(payOpts.name, "razorpayPaymentId_partial_unique_v1");
  assert.equal(ORDER_PAYMENT_INDEX_NAME, "razorpayPaymentId_partial_unique_v1");
  assert.equal(payOpts.unique, true);
  assert.deepEqual(payOpts.partialFilterExpression, {
    razorpayPaymentId: { $type: "string", $gt: "" }
  });

  // Path-level options must NOT enable field-level index/unique that would emit legacy razorpayPaymentId_1
  const payPath = Order.schema.path("razorpayPaymentId");
  assert.equal(Boolean(payPath?.options?.index), false);
  assert.equal(Boolean(payPath?.options?.unique), false);
  assert.equal(
    orderIndexes.some(([, opts]) => opts?.name === "razorpayPaymentId_1"),
    false
  );
  assert.equal(verifyOrderPaymentIndexSchemaDefinition(Order), true);

  // 8: Verify all other Order indexes remain completely unchanged
  const hasKey = (fieldName, expectedOpts = {}) =>
    orderIndexes.some(([fields, opts]) => {
      if (!fields || fields[fieldName] !== 1 || Object.keys(fields).length !== 1) return false;
      return Object.entries(expectedOpts).every(([k, v]) => opts?.[k] === v);
    });
  assert.equal(hasKey("id", { unique: true }), true);
  assert.equal(hasKey("razorpayOrderId"), true);
  assert.equal(hasKey("idempotencyKey", { unique: true, sparse: true }), true);
  assert.equal(hasKey("shiprocket.orderId"), true);
  assert.equal(hasKey("shiprocket.shipmentId"), true);
  assert.equal(hasKey("shiprocket.awb"), true);

  // 6 & 7: Controlled index initialization logging, credential redaction, deduplication & startup gating
  const origLog = console.log;
  const origErr = console.error;
  const logs = [];
  const errors = [];
  console.log = (...args) => logs.push(args.join(" "));
  console.error = (...args) => errors.push(args.join(" "));

  try {
    resetOrderIndexInitStateForTests();

    // Redaction safety
    const redacted = sanitizeMongoErrorMessage(
      "failed on mongodb+srv://dbuser:SuperSecretPass99@cluster0.example.mongodb.net/vmind_fashion_staging?password=secret123"
    );
    assert.equal(redacted.includes("SuperSecretPass99"), false);
    assert.equal(redacted.includes("secret123"), false);
    assert.match(redacted, /mongodb\+srv:\/\/\[REDACTED\]@/);

    // 6. Failure surfaces, logs safely, does NOT silently ignore, and 7. blocks traffic acceptance
    const listenCallsOnFail = [];
    const failingMockOrder = {
      schema: Order.schema,
      init: async () => {
        const err = new Error(
          "E11000 duplicate key on mongodb+srv://admin:TopSecretPW@cluster.example.net/vmind_fashion"
        );
        err.code = 11000;
        err.codeName = "DuplicateKey";
        throw err;
      }
    };

    await assert.rejects(
      () =>
        app.startServer({
          env: { NODE_ENV: "development", DB_ENV: "staging" },
          validateStartup: () => {},
          connect: async () => ({}),
          ensureOrderIndexes: (args) =>
            ensureOrderIndexesInitialized({ ...args, OrderModel: failingMockOrder, force: true }),
          seedDatabase: async () => {
            throw new Error("seedDatabase must not run after Order.init failure");
          },
          listen: async () => {
            listenCallsOnFail.push("listened");
          },
          exitOnFailure: false
        }),
      (err) => err.code === 11000 && !err.message.includes("TopSecretPW")
    );
    assert.equal(listenCallsOnFail.length, 0);
    const failedState = getOrderIndexStatus();
    assert.equal(failedState.status, "failed");
    assert.equal(failedState.lastError.code, 11000);
    assert.equal(failedState.lastError.message.includes("TopSecretPW"), false);
    assert.equal(errors.some((l) => l.includes("Order index initialization failed") && !l.includes("TopSecretPW")), true);

    // 7. Startup awaits Order.init() strictly BEFORE accepting traffic and avoids duplicate init calls
    resetOrderIndexInitStateForTests();
    let releaseInit;
    const initGate = new Promise((r) => {
      releaseInit = r;
    });
    let initInvokeCount = 0;
    const timeline = [];
    const gatedMockOrder = {
      schema: Order.schema,
      init: () => {
        initInvokeCount += 1;
        timeline.push("order_init_started");
        return initGate.then(() => {
          timeline.push("order_init_resolved");
        });
      }
    };

    // Concurrent calls to ensureOrderIndexesInitialized share single init invocation
    const p1 = ensureOrderIndexesInitialized({ OrderModel: gatedMockOrder, dbEnv: "staging" });
    const p2 = ensureOrderIndexesInitialized({ OrderModel: gatedMockOrder, dbEnv: "staging" });
    assert.equal(initInvokeCount, 1);
    releaseInit();
    await Promise.all([p1, p2]);
    assert.equal(initInvokeCount, 1);

    // 7. Startup awaits Order.init() strictly BEFORE accepting traffic and avoids duplicate init calls
    resetOrderIndexInitStateForTests();
    timeline.length = 0;
    let releaseStartupInit;
    const startupInitGate = new Promise((r) => {
      releaseStartupInit = r;
    });
    let startupInitInvokeCount = 0;
    const startupMockOrder = {
      schema: Order.schema,
      init: () => {
        startupInitInvokeCount += 1;
        timeline.push("order_init_started");
        return startupInitGate.then(() => {
          timeline.push("order_init_resolved");
        });
      }
    };

    let listenStartedBeforeInit = false;
    const startupPromise = app.startServer({
      env: { NODE_ENV: "development", DB_ENV: "staging" },
      validateStartup: () => timeline.push("validate"),
      connect: async () => timeline.push("connect"),
      ensureOrderIndexes: (args) =>
        ensureOrderIndexesInitialized({ ...args, OrderModel: startupMockOrder }),
      seedDatabase: async () => timeline.push("seed"),
      listen: async () => {
        listenStartedBeforeInit = !timeline.includes("order_init_resolved");
        timeline.push("listen");
        return { close: () => {} };
      },
      exitOnFailure: false
    });

    await new Promise((r) => setTimeout(r, 25));
    assert.equal(timeline.includes("listen"), false);
    assert.equal(timeline.includes("seed"), false);

    releaseStartupInit();
    await startupPromise;

    assert.equal(startupInitInvokeCount, 1);
    assert.equal(listenStartedBeforeInit, false);
    assert.deepEqual(timeline, [
      "validate",
      "connect",
      "order_init_started",
      "order_init_resolved",
      "seed",
      "listen"
    ]);
    const readyState = getOrderIndexStatus();
    assert.equal(readyState.status, "ready");
    assert.equal(readyState.indexName, "razorpayPaymentId_partial_unique_v1");
    assert.equal(logs.some((l) => l.includes("Order indexes initialized [staging] (razorpayPaymentId_partial_unique_v1)")), true);

    // 10. Source guard: zero syncIndexes() or dropIndex() calls introduced in startup/index setup
    const dbSource = fs.readFileSync(path.join(__dirname, "../config/db.js"), "utf8");
    const serverSource = fs.readFileSync(path.join(__dirname, "../server.js"), "utf8");
    const orderSource = fs.readFileSync(path.join(__dirname, "../models/Order.js"), "utf8");
    for (const src of [dbSource, serverSource, orderSource]) {
      assert.equal(/\.syncIndexes\s*\(/.test(src), false);
      assert.equal(/\.dropIndex(?:es)?\s*\(/.test(src), false);
    }
  } finally {
    console.log = origLog;
    console.error = origErr;
    resetOrderIndexInitStateForTests();
  }
});

test("Phase 5.15 Partial Index Query Compatibility — direct, $or, reconcile, empty/null/missing/non-string, duplicate recovery, and webhook/verify regression", async () => {
  const User = require("../models/User");
  const Order = require("../models/Order");
  const Product = require("../models/Product");
  const Coupon = require("../models/Coupon");
  const CheckoutIntent = require("../models/CheckoutIntent");
  const RollbackFailure = require("../models/RollbackFailure");
  const { buildRazorpayPaymentIdFilter, finalizeVerifiedOrder } = require("../utils/orderHelper");
  const { _setRazorpayFactory, _resetRazorpayFactory } = require("../routes/paymentRoutes");
  const { clearIdempotencyStore } = require("../middleware/idempotency");

  // 1. Unit checks for buildRazorpayPaymentIdFilter across empty, null, missing, non-string, and valid inputs
  assert.deepEqual(buildRazorpayPaymentIdFilter("  pay_valid_515  "), {
    razorpayPaymentId: { $type: "string", $gt: "", $eq: "pay_valid_515" }
  });
  assert.equal(buildRazorpayPaymentIdFilter(""), null);
  assert.equal(buildRazorpayPaymentIdFilter("   "), null);
  assert.equal(buildRazorpayPaymentIdFilter(null), null);
  assert.equal(buildRazorpayPaymentIdFilter(undefined), null);
  assert.equal(buildRazorpayPaymentIdFilter(12345), null);
  assert.equal(buildRazorpayPaymentIdFilter({ $ne: "" }), null);
  assert.equal(buildRazorpayPaymentIdFilter(["pay_arr"]), null);

  // Verify filter semantics reject empty, missing, null, and non-string docs when evaluated
  const nonEmptyFilter = buildRazorpayPaymentIdFilter("pay_target_515");
  assert.equal(matchesMongoFilter({ razorpayPaymentId: "" }, nonEmptyFilter), false);
  assert.equal(matchesMongoFilter({}, nonEmptyFilter), false);
  assert.equal(matchesMongoFilter({ razorpayPaymentId: null }, nonEmptyFilter), false);
  assert.equal(matchesMongoFilter({ razorpayPaymentId: 999 }, nonEmptyFilter), false);
  assert.equal(matchesMongoFilter({ razorpayPaymentId: "pay_target_515" }, nonEmptyFilter), true);

  const orig = {
    userFindById: User.findById,
    orderFindOne: Order.findOne,
    orderUpdateOne: Order.updateOne,
    orderCreate: Order.create,
    intentFindOne: CheckoutIntent.findOne,
    intentUpdateOne: CheckoutIntent.updateOne,
    intentFindOneAndUpdate: CheckoutIntent.findOneAndUpdate,
    prodFindOne: Product.findOne,
    prodFindOneAndUpdate: Product.findOneAndUpdate,
    prodUpdateOne: Product.updateOne,
    couponFindOne: Coupon.findOne,
    couponFindOneAndUpdate: Coupon.findOneAndUpdate,
    rbCreate: RollbackFailure.create,
    rbFindOneAndUpdate: RollbackFailure.findOneAndUpdate,
    jwtSecret: process.env.JWT_SECRET,
    rzpId: process.env.RAZORPAY_KEY_ID,
    rzpSecret: process.env.RAZORPAY_KEY_SECRET,
    rzpWebhook: process.env.RAZORPAY_WEBHOOK_SECRET
  };

  process.env.JWT_SECRET = "vmind_test_secret_515_min_32_characters";
  process.env.RAZORPAY_KEY_ID = "rzp_test_515";
  process.env.RAZORPAY_KEY_SECRET = "rzp_secret_515";
  process.env.RAZORPAY_WEBHOOK_SECRET = "rzp_webhook_515";

  const observedOrderQueries = [];
  const orders = [
    { id: "VM-EMPTY", razorpayOrderId: "order_empty", razorpayPaymentId: "", idempotencyKey: "idem_empty", user: null, total: 1200, paymentStatus: "Paid" },
    { id: "VM-NULL", razorpayOrderId: "order_null", razorpayPaymentId: null, idempotencyKey: "idem_null", user: null, total: 1200, paymentStatus: "Paid" },
    { id: "VM-MISS", razorpayOrderId: "order_miss", idempotencyKey: "idem_miss", user: null, total: 1200, paymentStatus: "Paid" },
    { id: "VM-NUM", razorpayOrderId: "order_num", razorpayPaymentId: 424242, idempotencyKey: "idem_num", user: null, total: 1200, paymentStatus: "Paid" },
    { id: "VM-PAID-1", razorpayOrderId: "order_live_515", razorpayPaymentId: "pay_live_515", idempotencyKey: "idem_live_515", user: null, total: 1200, paymentStatus: "Paid" }
  ];

  const intentDoc = {
    _id: "intent_515",
    razorpayOrderId: "order_live_515",
    mode: "live",
    expectedAmountPaise: 120000,
    currency: "INR",
    status: "created",
    razorpayPaymentId: "",
    orderId: "",
    customerSnapshot: {
      customer: "Test Buyer",
      email: "buyer515@example.com",
      address: "123 Fashion St",
      city: "Jaipur",
      state: "Rajasthan",
      pincode: "302012"
    },
    items: [{ id: "sku-01", productId: "sku-01", name: "Heavy Tee", qty: 1, price: 1200 }],
    pricing: { subtotal: 1200, discountCode: "", discountPercent: 0, discountAmount: 0, shippingFee: 0, shippingMethod: "standard", total: 1200, amountPaise: 120000 }
  };

  User.findById = (id) => ({
    lean: async () => ({ _id: id, role: "admin", email: "admin@vmind.in" })
  });
  Order.findOne = (q) => {
    observedOrderQueries.push(q);
    const exec = async () => {
      for (const o of orders) {
        if (matchesMongoFilter(o, q)) return { ...o };
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  Order.updateOne = async () => ({ matchedCount: 1, modifiedCount: 1 });
  Order.create = async () => {
    const dupErr = new Error("E11000 duplicate key on razorpayPaymentId_partial_unique_v1");
    dupErr.code = 11000;
    dupErr.keyPattern = { razorpayPaymentId: 1 };
    throw dupErr;
  };

  CheckoutIntent.findOne = (q) => {
    const exec = async () => (matchesMongoFilter(intentDoc, q) ? { ...intentDoc } : null);
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  CheckoutIntent.updateOne = async () => ({ matchedCount: 1, modifiedCount: 1 });
  CheckoutIntent.findOneAndUpdate = async (filter, update) => {
    if (matchesMongoFilter(intentDoc, filter)) {
      Object.assign(intentDoc, update?.$set || {});
      return { ...intentDoc };
    }
    return null;
  };
  Product.findOne = async () => ({ id: "sku-01", name: "Heavy Tee", price: 1200, stock: 5, primaryImage: "/products/sku-01/image_1.jpg" });
  Product.findOneAndUpdate = async (filter) => ({ id: filter.id, name: "Heavy Tee", stock: 4 });
  Product.updateOne = async () => ({ matchedCount: 1, modifiedCount: 1 });
  Coupon.findOne = async () => null;
  Coupon.findOneAndUpdate = async () => null;
  RollbackFailure.create = async (doc) => doc;
  RollbackFailure.findOneAndUpdate = async () => null;

  _setRazorpayFactory(() => ({
    payments: {
      fetch: async (payId) => ({
        id: payId,
        order_id: "order_live_515",
        amount: 120000,
        currency: "INR",
        status: "captured"
      })
    }
  }));

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  const callJson = (method, urlPath, body = null, headers = {}) =>
    new Promise((resolve, reject) => {
      const payload = body ? JSON.stringify(body) : null;
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: urlPath,
          method,
          headers: {
            ...(payload ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
            ...headers
          }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => { raw += c; });
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw) }));
        }
      );
      req.on("error", reject);
      if (payload) req.write(payload);
      req.end();
    });

  try {
    // 2. Direct lookup + verification path uses partial-filter predicate
    const sig = crypto.createHmac("sha256", "rzp_secret_515").update("order_live_515|pay_live_515").digest("hex");
    const verifyRes = await callJson("POST", "/api/payments/razorpay/verify", {
      razorpay_order_id: "order_live_515",
      razorpay_payment_id: "pay_live_515",
      razorpay_signature: sig
    });
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyRes.body.idempotent, true);
    assert.equal(verifyRes.body.order.id, "VM-PAID-1");
    assert.equal(
      observedOrderQueries.some((q) =>
        q?.razorpayPaymentId?.$type === "string" &&
        q?.razorpayPaymentId?.$gt === "" &&
        q?.razorpayPaymentId?.$eq === "pay_live_515"
      ),
      true
    );

    // 3. Empty/whitespace/non-string payment IDs in /verify fail cleanly BEFORE issuing Order queries
    observedOrderQueries.length = 0;
    const emptyVerifyRes = await callJson("POST", "/api/payments/razorpay/verify", {
      razorpay_order_id: "order_live_515",
      razorpay_payment_id: "   ",
      razorpay_signature: sig
    });
    assert.equal(emptyVerifyRes.status, 400);
    assert.equal(observedOrderQueries.length, 0);

    // 4. Reconciliation lookup with partial-filter payment ID, plus empty paymentId fallback preserving razorpayOrderId branch
    const adminToken = signToken({ _id: "admin_515", role: "admin", email: "admin@vmind.in" });
    observedOrderQueries.length = 0;
    const recRes = await callJson(
      "GET",
      "/api/payments/razorpay/reconcile?paymentId=pay_live_515",
      null,
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(recRes.status, 200);
    assert.equal(recRes.body.found, true);
    assert.equal(recRes.body.order.id, "VM-PAID-1");
    assert.equal(
      observedOrderQueries.some((q) =>
        Array.isArray(q?.$or) &&
        q.$or.some((b) => b?.razorpayPaymentId?.$type === "string" && b?.razorpayPaymentId?.$gt === "" && b?.razorpayPaymentId?.$eq === "pay_live_515")
      ),
      true
    );

    // Empty paymentId on reconcile with valid razorpayOrderId does NOT emit razorpayPaymentId filter branch
    observedOrderQueries.length = 0;
    const recOrderOnlyRes = await callJson(
      "GET",
      "/api/payments/razorpay/reconcile?paymentId=&razorpayOrderId=order_empty",
      null,
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(recOrderOnlyRes.status, 200);
    assert.equal(recOrderOnlyRes.body.found, true);
    assert.equal(recOrderOnlyRes.body.order.id, "VM-EMPTY");
    assert.equal(
      observedOrderQueries.some((q) =>
        Array.isArray(q?.$or) && q.$or.some((b) => "razorpayPaymentId" in b)
      ),
      false
    );

    // 5. Webhook regression: $or query includes partial-filter razorpayPaymentId predicate alongside razorpayOrderId
    const whPayload = {
      event: "payment.captured",
      payload: {
        payment: {
          entity: {
            id: "pay_live_515",
            order_id: "order_live_515",
            amount: 120000,
            currency: "INR",
            status: "captured"
          }
        }
      }
    };
    const whRaw = JSON.stringify(whPayload);
    const whSig = crypto.createHmac("sha256", "rzp_webhook_515").update(whRaw).digest("hex");
    observedOrderQueries.length = 0;
    const whRes = await callJson("POST", "/api/payments/razorpay/webhook", whPayload, { "x-razorpay-signature": whSig });
    assert.equal(whRes.status, 200);
    assert.equal(whRes.body.idempotent, true);
    assert.equal(whRes.body.orderId, "VM-PAID-1");
    assert.equal(
      observedOrderQueries.some((q) =>
        Array.isArray(q?.$or) &&
        q.$or.some((b) => b?.razorpayOrderId === "order_live_515") &&
        q.$or.some((b) => b?.razorpayPaymentId?.$type === "string" && b?.razorpayPaymentId?.$gt === "" && b?.razorpayPaymentId?.$eq === "pay_live_515")
      ),
      true
    );

    // 6. Duplicate finalization recovery on Order.create E11000 winner lookup uses partial-filter predicate
    observedOrderQueries.length = 0;
    const dupRecovered = await finalizeVerifiedOrder({
      customer: "Test Buyer",
      email: "buyer515@example.com",
      address: "123 Fashion St",
      city: "Jaipur",
      items: [{ productId: "sku-01", qty: 1, price: 1200 }],
      razorpayOrderId: "order_new_515",
      razorpayPaymentId: "pay_race_dup_only"
    }).catch(async () => {
      // Now test E11000 winner lookup when razorpayPaymentId matches winner
      orders.push({ id: "VM-WINNER-515", razorpayOrderId: "order_live_515", razorpayPaymentId: "pay_e11000_win_515", idempotencyKey: "" });
      return finalizeVerifiedOrder({
        customer: "Test Buyer",
        email: "buyer515@example.com",
        address: "123 Fashion St",
        city: "Jaipur",
        items: [{ productId: "sku-01", qty: 1, price: 1200 }],
        razorpayOrderId: "order_live_515",
        razorpayPaymentId: "pay_e11000_win_515"
      });
    });
    assert.equal(dupRecovered.id, "VM-WINNER-515");
    assert.equal(dupRecovered._finalizationMeta.idempotent, true);
    assert.equal(
      observedOrderQueries.some((q) =>
        q?.razorpayPaymentId?.$type === "string" &&
        q?.razorpayPaymentId?.$gt === "" &&
        q?.razorpayPaymentId?.$eq === "pay_e11000_win_515"
      ),
      true
    );
  } finally {
    User.findById = orig.userFindById;
    Order.findOne = orig.orderFindOne;
    Order.updateOne = orig.orderUpdateOne;
    Order.create = orig.orderCreate;
    CheckoutIntent.findOne = orig.intentFindOne;
    CheckoutIntent.updateOne = orig.intentUpdateOne;
    CheckoutIntent.findOneAndUpdate = orig.intentFindOneAndUpdate;
    Product.findOne = orig.prodFindOne;
    Product.findOneAndUpdate = orig.prodFindOneAndUpdate;
    Product.updateOne = orig.prodUpdateOne;
    Coupon.findOne = orig.couponFindOne;
    Coupon.findOneAndUpdate = orig.couponFindOneAndUpdate;
    RollbackFailure.create = orig.rbCreate;
    RollbackFailure.findOneAndUpdate = orig.rbFindOneAndUpdate;
    _resetRazorpayFactory();
    clearIdempotencyStore();
    if (orig.jwtSecret === undefined) delete process.env.JWT_SECRET; else process.env.JWT_SECRET = orig.jwtSecret;
    if (orig.rzpId === undefined) delete process.env.RAZORPAY_KEY_ID; else process.env.RAZORPAY_KEY_ID = orig.rzpId;
    if (orig.rzpSecret === undefined) delete process.env.RAZORPAY_KEY_SECRET; else process.env.RAZORPAY_KEY_SECRET = orig.rzpSecret;
    if (orig.rzpWebhook === undefined) delete process.env.RAZORPAY_WEBHOOK_SECRET; else process.env.RAZORPAY_WEBHOOK_SECRET = orig.rzpWebhook;
    await new Promise((r) => server.close(r));
  }
});

test("Phase 5.18 Checkout Idempotency Identity Hardening — identity binding, resource shortage classification, and caller compatibility", async () => {
  const User = require("../models/User");
  const Order = require("../models/Order");
  const Product = require("../models/Product");
  const Coupon = require("../models/Coupon");
  const RollbackFailure = require("../models/RollbackFailure");
  const { finalizeVerifiedOrder } = require("../utils/orderHelper");
  const { clearIdempotencyStore } = require("../middleware/idempotency");

  const orig = {
    userFindById: User.findById,
    orderFindOne: Order.findOne,
    orderCreate: Order.create,
    prodFindOne: Product.findOne,
    prodFindOneAndUpdate: Product.findOneAndUpdate,
    prodUpdateOne: Product.updateOne,
    couponFindOne: Coupon.findOne,
    couponFindOneAndUpdate: Coupon.findOneAndUpdate,
    rbCreate: RollbackFailure.create,
    rbFindOneAndUpdate: RollbackFailure.findOneAndUpdate
  };

  let prodStock = 5;
  let couponUses = 0;
  let couponMaxUses = 5;
  let simulateConcurrentWinner = null;
  let prodFindOneAndUpdateCalls = 0;
  const orderStore = [];

  User.findById = (id) => ({
    lean: async () => (String(id) === "admin_518" ? { _id: "admin_518", role: "admin", email: "admin@vmind.in" } : null)
  });

  Product.findOne = async (q) => {
    if (q?.id === "sku-518-ok") {
      return { id: "sku-518-ok", name: "Hardened Tee", price: 1400, stock: prodStock, sizes: ["L"], primaryImage: "/products/sku-01/image_1.jpg" };
    }
    return null;
  };
  Product.findOneAndUpdate = async (filter, update) => {
    prodFindOneAndUpdateCalls += 1;
    if (filter.id === "sku-518-ok" && (!filter.stock || prodStock >= filter.stock.$gte)) {
      prodStock += update.$inc.stock;
      return { id: "sku-518-ok", name: "Hardened Tee", stock: prodStock };
    }
    return null;
  };
  Product.updateOne = async (_f, update) => {
    if (update?.$inc?.stock !== undefined) prodStock += update.$inc.stock;
    return { matchedCount: 1, modifiedCount: 1 };
  };
  Coupon.findOne = async (q) => {
    if (q?.code === "HARD518") {
      if (simulateConcurrentWinner && simulateConcurrentWinner.triggerOn === "coupon") {
        orderStore.push(simulateConcurrentWinner.order);
        couponUses = couponMaxUses;
        simulateConcurrentWinner = null;
      }
      return { code: "HARD518", discount: 10, type: "percentage", maxUses: couponMaxUses, uses: couponUses, status: "Active" };
    }
    return null;
  };
  Coupon.findOneAndUpdate = async (filter, update) => {
    if (filter.code === "HARD518" && couponUses < couponMaxUses) {
      couponUses += update.$inc.uses;
      return { code: "HARD518", uses: couponUses };
    }
    return null;
  };
  RollbackFailure.create = async (doc) => doc;
  RollbackFailure.findOneAndUpdate = async () => null;

  Order.findOne = (q) => {
    const exec = async () => {
      for (const o of orderStore) {
        if (matchesMongoFilter(o, q)) return { ...o };
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  Order.create = async (doc) => {
    const created = { ...doc, _id: `ord_${orderStore.length + 1}` };
    orderStore.push(created);
    return { toObject: () => created };
  };

  try {
    // Seed legitimate committed Order A
    const orderA = {
      id: "VM-518-A",
      user: "cust_A",
      email: "buyerA@example.com",
      razorpayOrderId: "order_518_A",
      razorpayPaymentId: "pay_518_A",
      idempotencyKey: "idem_518_A"
    };
    orderStore.push(orderA);

    // 1. Same payment + same checkout + same idempotencyKey -> legitimate winner recovery
    const sameRes = await finalizeVerifiedOrder({
      user: "cust_A",
      customer: "Buyer A",
      email: "buyerA@example.com",
      address: "1 Road",
      city: "Jaipur",
      items: [{ productId: "sku-518-ok", qty: 1 }],
      razorpayOrderId: "order_518_A",
      razorpayPaymentId: "pay_518_A",
      idempotencyKey: "idem_518_A"
    });
    assert.equal(sameRes.id, "VM-518-A");
    assert.equal(sameRes._finalizationMeta.idempotent, true);

    // 2. Same idempotencyKey + different Razorpay payment -> reject unrelated winner (409) without deducting stock
    const callsBefore2 = prodFindOneAndUpdateCalls;
    await assert.rejects(
      () =>
        finalizeVerifiedOrder({
          user: "cust_B",
          customer: "Buyer B",
          email: "buyerB@example.com",
          address: "2 Road",
          city: "Jaipur",
          items: [{ productId: "sku-518-ok", qty: 1 }],
          razorpayOrderId: "order_518_A",
          razorpayPaymentId: "pay_518_DIFFERENT",
          idempotencyKey: "idem_518_A"
        }),
      (err) => err.status === 409 && err.code === "IDEMPOTENCY_KEY_CONFLICT"
    );
    assert.equal(prodFindOneAndUpdateCalls, callsBefore2);

    // 3. Same idempotencyKey + different Razorpay order -> reject unrelated winner (409)
    await assert.rejects(
      () =>
        finalizeVerifiedOrder({
          user: "cust_A",
          customer: "Buyer A",
          email: "buyerA@example.com",
          address: "1 Road",
          city: "Jaipur",
          items: [{ productId: "sku-518-ok", qty: 1 }],
          razorpayOrderId: "order_518_DIFFERENT",
          razorpayPaymentId: "pay_518_A",
          idempotencyKey: "idem_518_A"
        }),
      (err) => err.status === 409 && err.code === "PAYMENT_IDENTITY_CONFLICT"
    );

    // Also test direct match ONLY on idempotencyKey with different Razorpay order (when paymentId isn't matched first)
    await assert.rejects(
      () =>
        finalizeVerifiedOrder({
          user: "cust_B",
          customer: "Buyer B",
          email: "buyerB@example.com",
          address: "2 Road",
          city: "Jaipur",
          items: [{ productId: "sku-518-ok", qty: 1 }],
          razorpayOrderId: "order_518_DIFFERENT",
          razorpayPaymentId: "pay_518_FRESH",
          idempotencyKey: "idem_518_A"
        }),
      (err) => err.status === 409 && err.code === "IDEMPOTENCY_KEY_CONFLICT"
    );

    // 4. Same payment identity + stock exhaustion -> recover committed winner (concurrent commit during finalize)
    prodStock = 1;
    let firstFindCall = true;
    const origFindOneFn = Order.findOne;
    Order.findOne = (q) => {
      const exec = async () => {
        // First precheck sees null (simulating concurrent race before winner committed)
        if (firstFindCall) {
          firstFindCall = false;
          return null;
        }
        for (const o of orderStore) {
          if (matchesMongoFilter(o, q)) return { ...o };
        }
        return null;
      };
      const p = exec();
      return { lean: () => p, then: (res, rej) => p.then(res, rej) };
    };
    const origProdFind = Product.findOne;
    Product.findOne = async (q) => {
      if (q?.id === "sku-518-ok") {
        // Simulate concurrent winner committing right as second worker checks stock
        prodStock = 0;
        orderStore.push({
          id: "VM-518-STOCK-WIN",
          user: "cust_S",
          email: "stocks@example.com",
          razorpayOrderId: "order_518_stock_win",
          razorpayPaymentId: "pay_518_stock_win",
          idempotencyKey: "idem_518_stock_win"
        });
        return { id: "sku-518-ok", name: "Hardened Tee", price: 1400, stock: 0, sizes: ["L"], primaryImage: "/products/sku-01/image_1.jpg" };
      }
      return null;
    };
    const stockRaceWin = await finalizeVerifiedOrder({
      user: "cust_S",
      customer: "Stock Winner",
      email: "stocks@example.com",
      address: "3 Road",
      city: "Jaipur",
      items: [{ productId: "sku-518-ok", qty: 1 }],
      razorpayOrderId: "order_518_stock_win",
      razorpayPaymentId: "pay_518_stock_win",
      idempotencyKey: "idem_518_stock_loser_retry"
    });
    assert.equal(stockRaceWin.id, "VM-518-STOCK-WIN");
    assert.equal(stockRaceWin._finalizationMeta.idempotent, true);
    Product.findOne = origProdFind;
    Order.findOne = origFindOneFn;

    // 5. Same payment identity + coupon maxUses exhaustion -> recover committed winner
    prodStock = 5;
    couponUses = 0;
    couponMaxUses = 1;
    let couponPrecheckSkipped = true;
    Order.findOne = (q) => {
      const exec = async () => {
        if (couponPrecheckSkipped) {
          couponPrecheckSkipped = false;
          return null;
        }
        for (const o of orderStore) {
          if (matchesMongoFilter(o, q)) return { ...o };
        }
        return null;
      };
      const p = exec();
      return { lean: () => p, then: (res, rej) => p.then(res, rej) };
    };
    simulateConcurrentWinner = {
      triggerOn: "coupon",
      order: {
        id: "VM-518-COUPON-WIN",
        user: "cust_C",
        email: "couponw@example.com",
        razorpayOrderId: "order_518_coupon_win",
        razorpayPaymentId: "pay_518_coupon_win",
        idempotencyKey: "idem_518_coupon_win"
      }
    };
    const couponRaceWin = await finalizeVerifiedOrder({
      user: "cust_C",
      customer: "Coupon Winner",
      email: "couponw@example.com",
      address: "4 Road",
      city: "Jaipur",
      discountCode: "HARD518",
      items: [{ productId: "sku-518-ok", qty: 1 }],
      razorpayOrderId: "order_518_coupon_win",
      razorpayPaymentId: "pay_518_coupon_win",
      idempotencyKey: "idem_518_coupon_loser_retry"
    });
    assert.equal(couponRaceWin.id, "VM-518-COUPON-WIN");
    assert.equal(couponRaceWin._finalizationMeta.idempotent, true);

    // Restore standard Order.findOne
    Order.findOne = (q) => {
      const exec = async () => {
        for (const o of orderStore) {
          if (matchesMongoFilter(o, q)) return { ...o };
        }
        return null;
      };
      const p = exec();
      return { lean: () => p, then: (res, rej) => p.then(res, rej) };
    };

    // 6. Invalid checkout payload returning HTTP 400 must NOT be masked even if an order with matching payment exists post-precheck
    let bypassPrecheckOnce = true;
    Order.findOne = (q) => {
      const exec = async () => {
        if (bypassPrecheckOnce) {
          bypassPrecheckOnce = false;
          return null;
        }
        for (const o of orderStore) {
          if (matchesMongoFilter(o, q)) return { ...o };
        }
        return null;
      };
      const p = exec();
      return { lean: () => p, then: (res, rej) => p.then(res, rej) };
    };
    await assert.rejects(
      () =>
        finalizeVerifiedOrder({
          user: "cust_A",
          customer: "Buyer A",
          email: "buyerA@example.com",
          address: "1 Road",
          city: "Jaipur",
          items: [{ productId: "sku-518-ok", size: "XXXL_INVALID", qty: 1 }],
          razorpayOrderId: "order_518_A",
          razorpayPaymentId: "pay_518_A"
        }),
      (err) => err.status === 400 && err.isResourceShortage !== true && /Size .* is unavailable/i.test(err.message)
    );

    // Also test empty items payload HTTP 400 preserved cleanly without fallback recovery
    bypassPrecheckOnce = true;
    await assert.rejects(
      () =>
        finalizeVerifiedOrder({
          user: "cust_A",
          customer: "Buyer A",
          email: "buyerA@example.com",
          address: "1 Road",
          city: "Jaipur",
          items: [],
          razorpayOrderId: "order_518_A",
          razorpayPaymentId: "pay_518_A"
        }),
      (err) => err.status === 400 && err.isResourceShortage !== true && /at least one product item/i.test(err.message)
    );

    // Restore Order.findOne
    Order.findOne = (q) => {
      const exec = async () => {
        for (const o of orderStore) {
          if (matchesMongoFilter(o, q)) return { ...o };
        }
        return null;
      };
      const p = exec();
      return { lean: () => p, then: (res, rej) => p.then(res, rej) };
    };

    // 7. Genuine resource shortage with NO committed winner preserves original shortage error
    prodStock = 0;
    await assert.rejects(
      () =>
        finalizeVerifiedOrder({
          user: "cust_N",
          customer: "No Winner",
          email: "nowin@example.com",
          address: "5 Road",
          city: "Jaipur",
          items: [{ productId: "sku-518-ok", qty: 1 }],
          razorpayOrderId: "order_518_gen_short",
          razorpayPaymentId: "pay_518_gen_short",
          idempotencyKey: "idem_518_gen_short"
        }),
      (err) => err.status === 400 && err.isResourceShortage === true && /sold out/i.test(err.message)
    );

    prodStock = 5;
    couponUses = 1;
    couponMaxUses = 1;
    await assert.rejects(
      () =>
        finalizeVerifiedOrder({
          user: "cust_N",
          customer: "No Winner",
          email: "nowin@example.com",
          address: "5 Road",
          city: "Jaipur",
          discountCode: "HARD518",
          items: [{ productId: "sku-518-ok", qty: 1 }],
          razorpayOrderId: "order_518_gen_coupon_short",
          razorpayPaymentId: "pay_518_gen_coupon_short",
          idempotencyKey: "idem_518_gen_coupon_short"
        }),
      (err) => err.status === 400 && err.isResourceShortage === true && /maximum usage limit/i.test(err.message)
    );

    // 8. Admin POST /api/orders caller check: rejects unrelated idempotencyKey with 409 without returning unrelated Order A
    const adminToken = signToken({ _id: "admin_518", role: "admin", email: "admin@vmind.in" });
    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address();
    try {
      const adminRes = await new Promise((resolve, reject) => {
        const payload = JSON.stringify({
          customer: "Admin Manual",
          email: "manual@example.com",
          address: "10 Manual Rd",
          city: "Jaipur",
          items: [{ productId: "sku-518-ok", qty: 1 }],
          idempotencyKey: "idem_518_A"
        });
        const req = http.request(
          {
            hostname: "127.0.0.1",
            port,
            path: "/api/orders",
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "Content-Length": Buffer.byteLength(payload),
              Authorization: `Bearer ${adminToken}`,
              "x-idempotency-key": "idem_518_A"
            }
          },
          (res) => {
            let raw = "";
            res.on("data", (c) => { raw += c; });
            res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw) }));
          }
        );
        req.on("error", reject);
        req.write(payload);
        req.end();
      });
      assert.equal(adminRes.status, 409);
      assert.equal(adminRes.body.code, "IDEMPOTENCY_KEY_CONFLICT");
    } finally {
      await new Promise((r) => server.close(r));
    }
  } finally {
    User.findById = orig.userFindById;
    Order.findOne = orig.orderFindOne;
    Order.create = orig.orderCreate;
    Product.findOne = orig.prodFindOne;
    Product.findOneAndUpdate = orig.prodFindOneAndUpdate;
    Product.updateOne = orig.prodUpdateOne;
    Coupon.findOne = orig.couponFindOne;
    Coupon.findOneAndUpdate = orig.couponFindOneAndUpdate;
    RollbackFailure.create = orig.rbCreate;
    RollbackFailure.findOneAndUpdate = orig.rbFindOneAndUpdate;
    clearIdempotencyStore();
  }
});

test("Phase 5.20 Identity Edge-Case Hardening, Admin Verify Ownership & Path A Transaction Recovery", async () => {
  const mongoose = require("mongoose");
  const User = require("../models/User");
  const Order = require("../models/Order");
  const Product = require("../models/Product");
  const Coupon = require("../models/Coupon");
  const CheckoutIntent = require("../models/CheckoutIntent");
  const RollbackFailure = require("../models/RollbackFailure");
  const { finalizeVerifiedOrder } = require("../utils/orderHelper");
  const { _setRazorpayFactory, _resetRazorpayFactory } = require("../routes/paymentRoutes");
  const { clearIdempotencyStore } = require("../middleware/idempotency");

  const orig = {
    userFindById: User.findById,
    orderFindOne: Order.findOne,
    orderCreate: Order.create,
    prodFindOne: Product.findOne,
    prodFindOneAndUpdate: Product.findOneAndUpdate,
    prodUpdateOne: Product.updateOne,
    couponFindOne: Coupon.findOne,
    couponFindOneAndUpdate: Coupon.findOneAndUpdate,
    intentFindOne: CheckoutIntent.findOne,
    intentFindOneAndUpdate: CheckoutIntent.findOneAndUpdate,
    intentUpdateOne: CheckoutIntent.updateOne,
    rbCreate: RollbackFailure.create,
    rbFindOneAndUpdate: RollbackFailure.findOneAndUpdate,
    startSession: mongoose.startSession,
    readyStateDesc: Object.getOwnPropertyDescriptor(mongoose.connection, "readyState"),
    clientDesc: Object.getOwnPropertyDescriptor(mongoose.connection, "client")
  };

  const savedEnv = {
    JWT_SECRET: process.env.JWT_SECRET,
    RAZORPAY_KEY_ID: process.env.RAZORPAY_KEY_ID,
    RAZORPAY_KEY_SECRET: process.env.RAZORPAY_KEY_SECRET
  };
  process.env.JWT_SECRET = "vmind_test_secret_520_min_32_characters";
  process.env.RAZORPAY_KEY_ID = "rzp_test_520";
  process.env.RAZORPAY_KEY_SECRET = "rzp_secret_520";

  const custA = "674000000000000000000521";
  const custB = "674000000000000000000522";
  const adminId = "674000000000000000000520";
  const usersById = new Map([
    [custA, { _id: custA, email: "custA@vmind.in", role: "customer", name: "Cust A" }],
    [custB, { _id: custB, email: "custB@vmind.in", role: "customer", name: "Cust B" }],
    [adminId, { _id: adminId, email: "admin520@vmind.in", role: "admin", name: "Admin 520" }]
  ]);

  const prodStore = new Map();
  const couponStore = new Map();
  const orderStore = new Map();
  const intentStore = new Map();

  let fakeReadyState = 0;
  let fakeTopo = "";
  const setTopo = (rs, tp) => {
    fakeReadyState = rs;
    fakeTopo = tp;
    if (rs === 0) {
      delete mongoose.connection.readyState;
      delete mongoose.connection.client;
    } else {
      Object.defineProperty(mongoose.connection, "readyState", { get: () => fakeReadyState, configurable: true });
      Object.defineProperty(mongoose.connection, "client", {
        get: () => ({ topology: { description: { type: fakeTopo } } }),
        configurable: true
      });
    }
  };

  let txSnapshot = null;
  let prodHook = null;
  let couponHook = null;
  let orderCreateHook = null;

  const commitExternal = (fn) => {
    fn(prodStore, couponStore, orderStore, intentStore);
    if (txSnapshot) {
      fn(txSnapshot.prod, txSnapshot.coupon, txSnapshot.order, txSnapshot.intent);
    }
  };

  const cloneMap = (m) => {
    const out = new Map();
    for (const [k, v] of m.entries()) out.set(k, { ...v });
    return out;
  };

  mongoose.startSession = async () => ({
    async withTransaction(fn) {
      txSnapshot = {
        prod: cloneMap(prodStore),
        coupon: cloneMap(couponStore),
        order: cloneMap(orderStore),
        intent: cloneMap(intentStore)
      };
      try {
        await fn();
        txSnapshot = null;
      } catch (err) {
        prodStore.clear();
        for (const [k, v] of txSnapshot.prod.entries()) prodStore.set(k, v);
        couponStore.clear();
        for (const [k, v] of txSnapshot.coupon.entries()) couponStore.set(k, v);
        orderStore.clear();
        for (const [k, v] of txSnapshot.order.entries()) orderStore.set(k, v);
        intentStore.clear();
        for (const [k, v] of txSnapshot.intent.entries()) intentStore.set(k, v);
        txSnapshot = null;
        throw err;
      }
    },
    async endSession() {}
  });

  User.findById = (id) => ({
    lean: async () => usersById.get(String(id)) || null
  });
  Product.findOne = async (q) => {
    const p = prodStore.get(q?.id) || null;
    return p ? { ...p } : null;
  };
  Product.findOneAndUpdate = async (filter, update) => {
    if (prodHook) {
      const fn = prodHook;
      prodHook = null;
      await fn();
    }
    const p = prodStore.get(filter.id);
    if (!p) return null;
    if (filter.stock && typeof filter.stock.$gte === "number" && p.stock < filter.stock.$gte) return null;
    p.stock += update?.$inc?.stock || 0;
    return { ...p };
  };
  Product.updateOne = async () => ({ matchedCount: 1, modifiedCount: 1 });
  Coupon.findOne = async (q) => {
    const c = couponStore.get(String(q?.code || "").toUpperCase());
    return c && (!q.status || c.status === q.status) ? { ...c } : null;
  };
  Coupon.findOneAndUpdate = async (filter, update) => {
    if (couponHook) {
      const fn = couponHook;
      couponHook = null;
      await fn();
    }
    const c = couponStore.get(String(filter?.code || "").toUpperCase());
    if (!c || c.status !== filter.status) return null;
    if (c.maxUses !== null && c.maxUses !== undefined && c.uses >= c.maxUses) return null;
    c.uses += update?.$inc?.uses || 0;
    return { ...c };
  };
  Order.findOne = (q) => {
    const exec = async () => {
      for (const o of orderStore.values()) {
        if (matchesMongoFilter(o, q)) return { ...o };
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  Order.create = async (arg) => {
    const isArr = Array.isArray(arg);
    const docs = isArr ? arg : [arg];
    const created = [];
    for (const doc of docs) {
      if (orderCreateHook) {
        const fn = orderCreateHook;
        orderCreateHook = null;
        await fn(doc);
      }
      for (const ex of orderStore.values()) {
        if (doc.idempotencyKey && ex.idempotencyKey === doc.idempotencyKey) {
          const e = new Error("E11000 duplicate idempotencyKey");
          e.code = 11000;
          e.keyPattern = { idempotencyKey: 1 };
          throw e;
        }
        if (doc.razorpayPaymentId && ex.razorpayPaymentId === doc.razorpayPaymentId) {
          const e = new Error("E11000 duplicate razorpayPaymentId");
          e.code = 11000;
          e.keyPattern = { razorpayPaymentId: 1 };
          throw e;
        }
      }
      const saved = { ...doc, _id: `ord520_${orderStore.size + 1}` };
      orderStore.set(saved.id, saved);
      created.push({ ...saved, toObject: () => ({ ...saved }) });
    }
    return isArr ? created : created[0];
  };
  CheckoutIntent.findOne = (q) => {
    const exec = async () => {
      for (const it of intentStore.values()) {
        if (matchesMongoFilter(it, q)) return { ...it };
      }
      return null;
    };
    const p = exec();
    const chain = { lean: () => p, session: () => chain, then: (res, rej) => p.then(res, rej) };
    return chain;
  };
  CheckoutIntent.findOneAndUpdate = async (filter, update) => {
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        Object.assign(it, update?.$set || {});
        return { ...it };
      }
    }
    return null;
  };
  CheckoutIntent.updateOne = async (filter, update) => {
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        Object.assign(it, update?.$set || {});
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };
  RollbackFailure.create = async (d) => d;
  RollbackFailure.findOneAndUpdate = async () => null;

  _setRazorpayFactory(() => ({
    payments: {
      fetch: async (payId) => {
        if (payId === "pay_adm_custA") return { id: payId, order_id: "order_adm_custA", amount: 140000, currency: "INR", status: "captured" };
        if (payId === "pay_adm_guest") return { id: payId, order_id: "order_adm_guest", amount: 140000, currency: "INR", status: "captured" };
        return null;
      }
    }
  }));

  try {
    prodStore.set("sku-520", { id: "sku-520", name: "Audit Jacket", price: 1400, stock: 5, sizes: ["L"], primaryImage: "/products/sku-01/image_1.jpg" });
    couponStore.set("CPN520", { code: "CPN520", discount: 10, type: "percentage", maxUses: 1, uses: 0, status: "Active" });

    // -------------------------------------------------------------------------
    // TASK 1: Non-Razorpay idempotencyKey symmetry across all 4 caller/order states
    // -------------------------------------------------------------------------
    orderStore.set("VM-AUTH-520", {
      id: "VM-AUTH-520",
      user: custA,
      email: "custA@vmind.in",
      razorpayOrderId: "",
      razorpayPaymentId: "",
      idempotencyKey: "idem_auth_520"
    });
    orderStore.set("VM-GUEST-520", {
      id: "VM-GUEST-520",
      user: null,
      email: "guest520@vmind.in",
      razorpayOrderId: "",
      razorpayPaymentId: "",
      idempotencyKey: "idem_guest_520"
    });

    // 1a. Authenticated caller + matching authenticated Order -> ALLOWED
    const authAuthOk = await finalizeVerifiedOrder({
      user: custA,
      customer: "Cust A",
      email: "custA@vmind.in",
      address: "1 Road",
      city: "Jaipur",
      items: [{ productId: "sku-520", qty: 1 }],
      idempotencyKey: "idem_auth_520"
    });
    assert.equal(authAuthOk.id, "VM-AUTH-520");
    assert.equal(authAuthOk._finalizationMeta.idempotent, true);

    // 1b. Guest caller + matching guest Order -> ALLOWED
    const guestGuestOk = await finalizeVerifiedOrder({
      user: null,
      customer: "Guest 520",
      email: "guest520@vmind.in",
      address: "2 Road",
      city: "Jaipur",
      items: [{ productId: "sku-520", qty: 1 }],
      idempotencyKey: "idem_guest_520"
    });
    assert.equal(guestGuestOk.id, "VM-GUEST-520");
    assert.equal(guestGuestOk._finalizationMeta.idempotent, true);

    // 1c. Guest caller (even passing same email!) + authenticated Order -> REJECTED (409)
    await assert.rejects(
      () =>
        finalizeVerifiedOrder({
          user: null,
          customer: "Spoof Guest",
          email: "custA@vmind.in",
          address: "1 Road",
          city: "Jaipur",
          items: [{ productId: "sku-520", qty: 1 }],
          idempotencyKey: "idem_auth_520"
        }),
      (err) => err.status === 409 && err.code === "IDEMPOTENCY_KEY_CONFLICT"
    );

    // 1d. Authenticated caller + guest/legacy Order (idempotencyKey-only) -> REJECTED (409)
    await assert.rejects(
      () =>
        finalizeVerifiedOrder({
          user: custA,
          customer: "Cust A",
          email: "guest520@vmind.in",
          address: "2 Road",
          city: "Jaipur",
          items: [{ productId: "sku-520", qty: 1 }],
          idempotencyKey: "idem_guest_520"
        }),
      (err) => err.status === 409 && err.code === "IDEMPOTENCY_KEY_CONFLICT"
    );

    // 1e. Guest caller + authenticated Razorpay Order (even matching pay+order) -> REJECTED (409)
    orderStore.set("VM-RZP-AUTH-520", {
      id: "VM-RZP-AUTH-520",
      user: custA,
      email: "custA@vmind.in",
      razorpayOrderId: "order_rzp_auth_520",
      razorpayPaymentId: "pay_rzp_auth_520",
      idempotencyKey: "idem_rzp_auth_520"
    });
    await assert.rejects(
      () =>
        finalizeVerifiedOrder({
          user: null,
          customer: "Cust A",
          email: "custA@vmind.in",
          address: "1 Road",
          city: "Jaipur",
          items: [{ productId: "sku-520", qty: 1 }],
          razorpayOrderId: "order_rzp_auth_520",
          razorpayPaymentId: "pay_rzp_auth_520",
          idempotencyKey: "idem_rzp_auth_520"
        }),
      (err) => err.status === 409 && err.code === "PAYMENT_IDENTITY_CONFLICT"
    );

    // 1f. Authenticated caller + legacy guest Order on verified Razorpay (pay+order match) -> ALLOWED
    orderStore.set("VM-RZP-LEGACY-520", {
      id: "VM-RZP-LEGACY-520",
      user: null,
      email: "custA@vmind.in",
      razorpayOrderId: "order_rzp_legacy_520",
      razorpayPaymentId: "pay_rzp_legacy_520",
      idempotencyKey: "idem_rzp_legacy_520"
    });
    const authLegacyPayOk = await finalizeVerifiedOrder({
      user: custA,
      customer: "Cust A",
      email: "custA@vmind.in",
      address: "1 Road",
      city: "Jaipur",
      items: [{ productId: "sku-520", qty: 1 }],
      razorpayOrderId: "order_rzp_legacy_520",
      razorpayPaymentId: "pay_rzp_legacy_520",
      idempotencyKey: "idem_rzp_legacy_520"
    });
    assert.equal(authLegacyPayOk.id, "VM-RZP-LEGACY-520");

    // -------------------------------------------------------------------------
    // TASK 2: Admin verify user precedence + customer isolation over HTTP
    // -------------------------------------------------------------------------
    intentStore.set("order_adm_custA", {
      _id: "intent_adm_custA",
      razorpayOrderId: "order_adm_custA",
      mode: "live",
      user: custA,
      items: [{ productId: "sku-520", name: "Audit Jacket", size: "L", qty: 1, price: 1400 }],
      pricing: { subtotal: 1400, discountCode: "", discountPercent: 0, discountAmount: 0, shippingFee: 0, shippingMethod: "standard", total: 1400, amountPaise: 140000 },
      expectedAmountPaise: 140000,
      currency: "INR",
      status: "created",
      customerSnapshot: { customer: "Cust A", email: "custA@vmind.in", address: "1 Road", city: "Jaipur", state: "Rajasthan", pincode: "302012" },
      expiresAt: new Date(Date.now() + 3600000)
    });
    intentStore.set("order_adm_guest", {
      _id: "intent_adm_guest",
      razorpayOrderId: "order_adm_guest",
      mode: "live",
      user: null,
      items: [{ productId: "sku-520", name: "Audit Jacket", size: "L", qty: 1, price: 1400 }],
      pricing: { subtotal: 1400, discountCode: "", discountPercent: 0, discountAmount: 0, shippingFee: 0, shippingMethod: "standard", total: 1400, amountPaise: 140000 },
      expectedAmountPaise: 140000,
      currency: "INR",
      status: "created",
      customerSnapshot: { customer: "Guest Buyer", email: "guestb@vmind.in", address: "2 Road", city: "Jaipur", state: "Rajasthan", pincode: "302012" },
      expiresAt: new Date(Date.now() + 3600000)
    });

    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address();
    const postJson = (urlPath, body, token = null) =>
      new Promise((resolve, reject) => {
        const payload = JSON.stringify(body);
        const req = http.request(
          {
            hostname: "127.0.0.1",
            port,
            path: urlPath,
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "Content-Length": Buffer.byteLength(payload),
              ...(token ? { Authorization: `Bearer ${token}` } : {})
            }
          },
          (res) => {
            let raw = "";
            res.on("data", (c) => { raw += c; });
            res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw) }));
          }
        );
        req.on("error", reject);
        req.write(payload);
        req.end();
      });

    try {
      const custBToken = signToken({ _id: custB, role: "customer", email: "custB@vmind.in" });
      const adminToken = signToken({ _id: adminId, role: "admin", email: "admin520@vmind.in" });

      // Customer B cannot verify Customer A's CheckoutIntent
      const sigCustA = crypto.createHmac("sha256", "rzp_secret_520").update("order_adm_custA|pay_adm_custA").digest("hex");
      const crossCustRes = await postJson("/api/payments/razorpay/verify", {
        razorpay_order_id: "order_adm_custA",
        razorpay_payment_id: "pay_adm_custA",
        razorpay_signature: sigCustA
      }, custBToken);
      assert.equal(crossCustRes.status, 403);

      // Admin verifying Customer A's CheckoutIntent creates Order owned by custA (NOT adminId)
      const adminVerifyRes = await postJson("/api/payments/razorpay/verify", {
        razorpay_order_id: "order_adm_custA",
        razorpay_payment_id: "pay_adm_custA",
        razorpay_signature: sigCustA
      }, adminToken);
      assert.equal(adminVerifyRes.status, 201);
      assert.equal(String(adminVerifyRes.body.order.user), custA);

      // Admin verifying Guest CheckoutIntent preserves user: null (NOT adminId)
      const sigGuest = crypto.createHmac("sha256", "rzp_secret_520").update("order_adm_guest|pay_adm_guest").digest("hex");
      const adminGuestRes = await postJson("/api/payments/razorpay/verify", {
        razorpay_order_id: "order_adm_guest",
        razorpay_payment_id: "pay_adm_guest",
        razorpay_signature: sigGuest
      }, adminToken);
      assert.equal(adminGuestRes.status, 201);
      assert.equal(adminGuestRes.body.order.user, null);
    } finally {
      await new Promise((r) => server.close(r));
    }

    // -------------------------------------------------------------------------
    // TASK 3: Path A (supportsMongoTransactions() === true) Transaction Tests
    // -------------------------------------------------------------------------
    setTopo(1, "ReplicaSetWithPrimary");

    // 3a. Path A Stock exhaustion after concurrent transaction commits matching winner
    prodStore.set("sku-tx-stock", { id: "sku-tx-stock", name: "Tx Stock Tee", price: 1000, stock: 1 });
    prodHook = async () => {
      // Simulate concurrent winner committing outside tx before this tx's findOneAndUpdate
      commitExternal((ps, _cs, os) => {
        ps.get("sku-tx-stock").stock = 0;
        os.set("VM-TX-WIN-1", {
          id: "VM-TX-WIN-1",
          user: custA,
          email: "custA@vmind.in",
          razorpayOrderId: "order_tx_win_1",
          razorpayPaymentId: "pay_tx_win_1",
          idempotencyKey: "idem_tx_win_1"
        });
      });
    };
    const pathAStockWin = await finalizeVerifiedOrder({
      user: custA,
      customer: "Cust A",
      email: "custA@vmind.in",
      address: "1 Road",
      city: "Jaipur",
      items: [{ productId: "sku-tx-stock", qty: 1 }],
      trustedIntent: {
        _id: "int_tx_1",
        razorpayOrderId: "order_tx_win_1",
        user: custA,
        items: [{ productId: "sku-tx-stock", name: "Tx Stock Tee", size: "L", qty: 1, price: 1000 }],
        pricing: { subtotal: 1000, discountCode: "", discountPercent: 0, discountAmount: 0, shippingFee: 0, shippingMethod: "standard", total: 1000 }
      },
      razorpayOrderId: "order_tx_win_1",
      razorpayPaymentId: "pay_tx_win_1",
      idempotencyKey: "idem_tx_loser_1"
    });
    assert.equal(pathAStockWin.id, "VM-TX-WIN-1");
    assert.equal(pathAStockWin._finalizationMeta.idempotent, true);
    assert.equal(prodStore.get("sku-tx-stock").stock, 0);

    // 3b. Path A Coupon maxUses exhaustion after concurrent transaction commits winner (+ partial stock rollback)
    prodStore.set("sku-tx-cpn", { id: "sku-tx-cpn", name: "Tx Coupon Tee", price: 1000, stock: 5 });
    couponStore.set("TXCPN1", { code: "TXCPN1", discount: 10, type: "percentage", maxUses: 1, uses: 0, status: "Active" });
    couponHook = async () => {
      // Simulate concurrent winner already consumed the coupon and committed its Order (txSnapshot rolls back ONLY our stock deduction!)
      commitExternal((_ps, cs, os) => {
        cs.get("TXCPN1").uses = 1;
        os.set("VM-TX-CPN-WIN", {
          id: "VM-TX-CPN-WIN",
          user: custA,
          email: "custA@vmind.in",
          razorpayOrderId: "order_tx_cpn_win",
          razorpayPaymentId: "pay_tx_cpn_win",
          idempotencyKey: "idem_tx_cpn_win"
        });
      });
    };
    const pathACouponWin = await finalizeVerifiedOrder({
      user: custA,
      customer: "Cust A",
      email: "custA@vmind.in",
      address: "1 Road",
      city: "Jaipur",
      items: [{ productId: "sku-tx-cpn", qty: 1 }],
      trustedIntent: {
        _id: "int_tx_2",
        razorpayOrderId: "order_tx_cpn_win",
        user: custA,
        items: [{ productId: "sku-tx-cpn", name: "Tx Coupon Tee", size: "L", qty: 1, price: 1000 }],
        pricing: { subtotal: 1000, discountCode: "TXCPN1", discountPercent: 10, discountAmount: 100, shippingFee: 0, shippingMethod: "standard", total: 900 }
      },
      razorpayOrderId: "order_tx_cpn_win",
      razorpayPaymentId: "pay_tx_cpn_win",
      idempotencyKey: "idem_tx_cpn_loser"
    });
    assert.equal(pathACouponWin.id, "VM-TX-CPN-WIN");
    assert.equal(pathACouponWin._finalizationMeta.idempotent, true);
    // Aborted tx's sku-tx-cpn deduction rolled back cleanly to 5!
    assert.equal(prodStore.get("sku-tx-cpn").stock, 5);

    // 3c. Path A E11000 idempotencyKey collision inside transaction rejects 409 and never returns unrelated Order
    prodStore.set("sku-tx-idem", { id: "sku-tx-idem", name: "Tx Idem Tee", price: 1000, stock: 5 });
    orderCreateHook = async () => {
      // Simulate concurrent insert of an unrelated Order holding the same idempotencyKey AFTER precheck passed
      commitExternal((_ps, _cs, os) => {
        os.set("VM-UNRELATED-TX", {
          id: "VM-UNRELATED-TX",
          user: custB,
          email: "custB@vmind.in",
          razorpayOrderId: "order_unrelated_tx",
          razorpayPaymentId: "pay_unrelated_tx",
          idempotencyKey: "idem_tx_race_collide"
        });
      });
    };
    await assert.rejects(
      () =>
        finalizeVerifiedOrder({
          user: custA,
          customer: "Cust A",
          email: "custA@vmind.in",
          address: "1 Road",
          city: "Jaipur",
          items: [{ productId: "sku-tx-idem", qty: 1 }],
          trustedIntent: {
            _id: "int_tx_3",
            razorpayOrderId: "order_tx_mine",
            user: custA,
            items: [{ productId: "sku-tx-idem", name: "Tx Idem Tee", size: "L", qty: 1, price: 1000 }],
            pricing: { subtotal: 1000, discountCode: "", discountPercent: 0, discountAmount: 0, shippingFee: 0, shippingMethod: "standard", total: 1000 }
          },
          razorpayOrderId: "order_tx_mine",
          razorpayPaymentId: "pay_tx_mine",
          idempotencyKey: "idem_tx_race_collide"
        }),
      (err) => err.status === 409 && err.code === "IDEMPOTENCY_KEY_CONFLICT"
    );
    assert.equal(prodStore.get("sku-tx-idem").stock, 5);

    // 3d. Path A transaction abort leaves zero partial stock/coupon mutations
    couponStore.set("TXABORT", { code: "TXABORT", discount: 10, type: "percentage", maxUses: 5, uses: 0, status: "Active" });
    orderCreateHook = async () => {
      const dbErr = new Error("Simulated transient storage abort");
      dbErr.status = 500;
      throw dbErr;
    };
    await assert.rejects(
      () =>
        finalizeVerifiedOrder({
          user: custA,
          customer: "Cust A",
          email: "custA@vmind.in",
          address: "1 Road",
          city: "Jaipur",
          items: [{ productId: "sku-tx-idem", qty: 2 }],
          trustedIntent: {
            _id: "int_tx_4",
            razorpayOrderId: "order_tx_abort",
            user: custA,
            items: [{ productId: "sku-tx-idem", name: "Tx Idem Tee", size: "L", qty: 2, price: 1000 }],
            pricing: { subtotal: 2000, discountCode: "TXABORT", discountPercent: 10, discountAmount: 200, shippingFee: 0, shippingMethod: "standard", total: 1800 }
          },
          razorpayOrderId: "order_tx_abort",
          razorpayPaymentId: "pay_tx_abort"
        }),
      /Simulated transient storage abort/
    );
    assert.equal(prodStore.get("sku-tx-idem").stock, 5);
    assert.equal(couponStore.get("TXABORT").uses, 0);

    // 3e. Path A resource shortage with an UNRELATED existing Order never returns unrelated Order as winner
    prodStore.set("sku-tx-zero", { id: "sku-tx-zero", name: "Zero Stock Tee", price: 1000, stock: 0 });
    await assert.rejects(
      () =>
        finalizeVerifiedOrder({
          user: custA,
          customer: "Cust A",
          email: "custA@vmind.in",
          address: "1 Road",
          city: "Jaipur",
          items: [{ productId: "sku-tx-zero", qty: 1 }],
          trustedIntent: {
            _id: "int_tx_5",
            razorpayOrderId: "order_tx_short_unrel",
            user: custA,
            items: [{ productId: "sku-tx-zero", name: "Zero Stock Tee", size: "L", qty: 1, price: 1000 }],
            pricing: { subtotal: 1000, discountCode: "", discountPercent: 0, discountAmount: 0, shippingFee: 0, shippingMethod: "standard", total: 1000 }
          },
          razorpayOrderId: "order_tx_short_unrel",
          razorpayPaymentId: "pay_tx_short_unrel",
          idempotencyKey: "idem_unrelated_nonexistent"
        }),
      (err) => err.status === 400 && err.isResourceShortage === true && /no longer has sufficient stock/i.test(err.message)
    );
  } finally {
    setTopo(0, "");
    if (orig.readyStateDesc) Object.defineProperty(mongoose.connection, "readyState", orig.readyStateDesc);
    if (orig.clientDesc) Object.defineProperty(mongoose.connection, "client", orig.clientDesc);
    mongoose.startSession = orig.startSession;
    User.findById = orig.userFindById;
    Order.findOne = orig.orderFindOne;
    Order.create = orig.orderCreate;
    Product.findOne = orig.prodFindOne;
    Product.findOneAndUpdate = orig.prodFindOneAndUpdate;
    Product.updateOne = orig.prodUpdateOne;
    Coupon.findOne = orig.couponFindOne;
    Coupon.findOneAndUpdate = orig.couponFindOneAndUpdate;
    CheckoutIntent.findOne = orig.intentFindOne;
    CheckoutIntent.findOneAndUpdate = orig.intentFindOneAndUpdate;
    CheckoutIntent.updateOne = orig.intentUpdateOne;
    RollbackFailure.create = orig.rbCreate;
    RollbackFailure.findOneAndUpdate = orig.rbFindOneAndUpdate;
    _resetRazorpayFactory();
    clearIdempotencyStore();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
});

test("Phase 5.22 Guest Checkout Ownership Fix & HTTP Route Regression (Scenarios A-H + Identity Parity)", async () => {
  const User = require("../models/User");
  const Order = require("../models/Order");
  const Product = require("../models/Product");
  const Coupon = require("../models/Coupon");
  const CheckoutIntent = require("../models/CheckoutIntent");
  const RollbackFailure = require("../models/RollbackFailure");
  const { finalizeVerifiedOrder } = require("../utils/orderHelper");
  const { _setRazorpayFactory, _resetRazorpayFactory } = require("../routes/paymentRoutes");
  const { clearIdempotencyStore } = require("../middleware/idempotency");

  const orig = {
    userFindById: User.findById,
    orderFind: Order.find,
    orderFindOne: Order.findOne,
    orderFindOneAndUpdate: Order.findOneAndUpdate,
    orderUpdateOne: Order.updateOne,
    orderCreate: Order.create,
    prodFindOne: Product.findOne,
    prodFindOneAndUpdate: Product.findOneAndUpdate,
    prodUpdateOne: Product.updateOne,
    couponFindOne: Coupon.findOne,
    intentCreate: CheckoutIntent.create,
    intentFindOne: CheckoutIntent.findOne,
    intentFindOneAndUpdate: CheckoutIntent.findOneAndUpdate,
    intentUpdateOne: CheckoutIntent.updateOne,
    rbCreate: RollbackFailure.create
  };

  const savedEnv = {
    JWT_SECRET: process.env.JWT_SECRET,
    RAZORPAY_KEY_ID: process.env.RAZORPAY_KEY_ID,
    RAZORPAY_KEY_SECRET: process.env.RAZORPAY_KEY_SECRET,
    RAZORPAY_WEBHOOK_SECRET: process.env.RAZORPAY_WEBHOOK_SECRET
  };
  process.env.JWT_SECRET = "vmind_test_secret_522_min_32_characters";
  process.env.RAZORPAY_KEY_ID = "rzp_test_522";
  process.env.RAZORPAY_KEY_SECRET = "rzp_secret_522";
  process.env.RAZORPAY_WEBHOOK_SECRET = "rzp_webhook_522";

  const custA = "674000000000000000000525";
  const custB = "674000000000000000000526";
  const adminId = "674000000000000000000527";
  const usersById = new Map([
    [custA, { _id: custA, email: "custa522@vmind.in", role: "customer", name: "Cust A" }],
    [custB, { _id: custB, email: "custb522@vmind.in", role: "customer", name: "Cust B" }],
    [adminId, { _id: adminId, email: "admin522@vmind.in", role: "admin", name: "Admin 522" }]
  ]);

  const prodStore = new Map([
    ["sku-522", { id: "sku-522", name: "Ownership Test Tee", price: 1500, stock: 50, sizes: ["L"], primaryImage: "/products/sku-01/image_1.jpg" }]
  ]);
  const orderStore = new Map();
  const intentStore = new Map();
  let rzpOrderSeq = 0;

  User.findById = (id) => ({ lean: async () => usersById.get(String(id)) || null });
  Product.findOne = async (q) => {
    const p = prodStore.get(q?.id) || null;
    return p ? { ...p } : null;
  };
  Product.findOneAndUpdate = async (filter, update) => {
    const p = prodStore.get(filter.id);
    if (!p || (filter.stock && p.stock < filter.stock.$gte)) return null;
    p.stock += update?.$inc?.stock || 0;
    return { ...p };
  };
  Product.updateOne = async () => ({ matchedCount: 1, modifiedCount: 1 });
  Coupon.findOne = async () => null;
  RollbackFailure.create = async (d) => d;

  CheckoutIntent.create = async (doc) => {
    const saved = { ...doc, _id: `intent522_${doc.razorpayOrderId}` };
    intentStore.set(doc.razorpayOrderId, saved);
    return saved;
  };
  CheckoutIntent.findOne = (q) => {
    const exec = async () => {
      for (const it of intentStore.values()) {
        if (matchesMongoFilter(it, q)) return { ...it };
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  CheckoutIntent.findOneAndUpdate = async (filter, update) => {
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        Object.assign(it, update?.$set || {});
        return { ...it };
      }
    }
    return null;
  };
  CheckoutIntent.updateOne = async (filter, update) => {
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        Object.assign(it, update?.$set || {});
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };

  Order.find = (q) => {
    const exec = async () => Array.from(orderStore.values()).filter((o) => matchesMongoFilter(o, q)).map((o) => ({ ...o }));
    const p = exec();
    const chain = {
      sort: () => chain,
      lean: () => p,
      then: (res, rej) => p.then(res, rej)
    };
    return chain;
  };
  Order.findOne = (q) => {
    const exec = async () => {
      for (const o of orderStore.values()) {
        if (matchesMongoFilter(o, q)) return { ...o };
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  Order.updateOne = async (filter, update) => {
    const o = orderStore.get(filter.id);
    if (o) Object.assign(o, update?.$set || {});
    return { matchedCount: o ? 1 : 0, modifiedCount: o ? 1 : 0 };
  };
  Order.create = async (doc) => {
    for (const o of orderStore.values()) {
      if (doc.razorpayPaymentId && o.razorpayPaymentId === doc.razorpayPaymentId) {
        const err = new Error("E11000 duplicate payment");
        err.code = 11000;
        err.keyPattern = { razorpayPaymentId: 1 };
        throw err;
      }
      if (doc.idempotencyKey && o.idempotencyKey === doc.idempotencyKey) {
        const err = new Error("E11000 duplicate idempotencyKey");
        err.code = 11000;
        err.keyPattern = { idempotencyKey: 1 };
        throw err;
      }
    }
    const saved = { ...doc, _id: `ord522_${doc.id}` };
    orderStore.set(doc.id, saved);
    return { toObject: () => ({ ...saved }) };
  };

  _setRazorpayFactory(() => ({
    orders: {
      create: async (opts) => {
        rzpOrderSeq += 1;
        return { id: `order_522_${rzpOrderSeq}`, amount: opts.amount, currency: opts.currency };
      }
    },
    payments: {
      fetch: async (payId) => {
        // payId convention: pay_for_<razorpayOrderId>
        const rzpOrderId = String(payId).replace(/^pay_(?:for|wh|race)_/, "");
        const it = intentStore.get(rzpOrderId);
        return {
          id: payId,
          order_id: rzpOrderId,
          amount: it ? it.expectedAmountPaise : 150000,
          currency: "INR",
          status: "captured"
        };
      }
    }
  }));

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  const callJson = (method, urlPath, body = null, headers = {}) =>
    new Promise((resolve, reject) => {
      const payload = body ? JSON.stringify(body) : null;
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: urlPath,
          method,
          headers: {
            ...(payload ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
            ...headers
          }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => { raw += c; });
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw) }));
        }
      );
      req.on("error", reject);
      if (payload) req.write(payload);
      req.end();
    });

  const signRzp = (ordId, payId) =>
    crypto.createHmac("sha256", "rzp_secret_522").update(`${ordId}|${payId}`).digest("hex");
  const signWh = (payloadObj) =>
    crypto.createHmac("sha256", "rzp_webhook_522").update(JSON.stringify(payloadObj)).digest("hex");

  const initCheckout = async ({ email, token = null, customer = "Guest Buyer" }) => {
    const res = await callJson(
      "POST",
      "/api/payments/razorpay/order",
      {
        customer,
        email,
        address: "10 Fashion Ave",
        city: "Jaipur",
        state: "Rajasthan",
        pincode: "302012",
        items: [{ productId: "sku-522", qty: 1 }]
      },
      token ? { Authorization: `Bearer ${token}` } : {}
    );
    assert.equal(res.status, 200);
    return res.body;
  };

  try {
    const custAToken = signToken({ _id: custA, role: "customer", email: "custa522@vmind.in" });
    const custBToken = signToken({ _id: custB, role: "customer", email: "custb522@vmind.in" });
    const adminToken = signToken({ _id: adminId, role: "admin", email: "admin522@vmind.in" });

    // A. Guest intent + guest verification -> Order.user remains null; reconcileToken works
    const initA = await initCheckout({ email: "guesta@example.com" });
    const ordIdA = initA.razorpayOrder.id;
    const payIdA = `pay_for_${ordIdA}`;
    const verA = await callJson("POST", "/api/payments/razorpay/verify", {
      razorpay_order_id: ordIdA,
      razorpay_payment_id: payIdA,
      razorpay_signature: signRzp(ordIdA, payIdA),
      reconcileToken: initA.reconcileToken
    });
    assert.equal(verA.status, 201);
    assert.equal(verA.body.order.user, null);
    assert.equal(orderStore.get(verA.body.order.id).user, null);

    // B. Guest intent + authenticated non-admin (custB) -> Order.user remains null; session must NOT claim Order
    const initB = await initCheckout({ email: "guestb@example.com" });
    const ordIdB = initB.razorpayOrder.id;
    const payIdB = `pay_for_${ordIdB}`;
    const verB = await callJson(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: ordIdB,
        razorpay_payment_id: payIdB,
        razorpay_signature: signRzp(ordIdB, payIdB)
      },
      { Authorization: `Bearer ${custBToken}` }
    );
    assert.equal(verB.status, 201);
    assert.equal(verB.body.order.user, null);
    assert.equal(orderStore.get(verB.body.order.id).user, null);
    const custBOrders = await callJson("GET", "/api/orders/my", null, { Authorization: `Bearer ${custBToken}` });
    assert.equal(custBOrders.status, 200);
    assert.equal(custBOrders.body.orders.some((o) => o.id === verB.body.order.id), false);

    // C. Guest intent + admin verification -> Order.user remains null
    const initC = await initCheckout({ email: "guestc@example.com" });
    const ordIdC = initC.razorpayOrder.id;
    const payIdC = `pay_for_${ordIdC}`;
    const verC = await callJson(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: ordIdC,
        razorpay_payment_id: payIdC,
        razorpay_signature: signRzp(ordIdC, payIdC)
      },
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(verC.status, 201);
    assert.equal(verC.body.order.user, null);
    assert.equal(orderStore.get(verC.body.order.id).user, null);

    // D. Customer-owned (custA) intent + same customer (custA) -> Order.user remains custA
    const initD = await initCheckout({ email: "custa522@vmind.in", token: custAToken, customer: "Cust A" });
    const ordIdD = initD.razorpayOrder.id;
    const payIdD = `pay_for_${ordIdD}`;
    const verD = await callJson(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: ordIdD,
        razorpay_payment_id: payIdD,
        razorpay_signature: signRzp(ordIdD, payIdD)
      },
      { Authorization: `Bearer ${custAToken}` }
    );
    assert.equal(verD.status, 201);
    assert.equal(String(verD.body.order.user), custA);

    // E. Customer-owned (custA) intent + different customer (custB) without reconcileToken -> 403, no Order
    const initE = await initCheckout({ email: "custa522@vmind.in", token: custAToken, customer: "Cust A" });
    const ordIdE = initE.razorpayOrder.id;
    const payIdE = `pay_for_${ordIdE}`;
    const verE = await callJson(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: ordIdE,
        razorpay_payment_id: payIdE,
        razorpay_signature: signRzp(ordIdE, payIdE)
      },
      { Authorization: `Bearer ${custBToken}` }
    );
    assert.equal(verE.status, 403);
    assert.equal(Array.from(orderStore.values()).some((o) => o.razorpayOrderId === ordIdE), false);

    // F. Customer-owned (custA) intent + valid reconcileToken (verified by custB session) -> Order.user remains custA, never custB
    const verF = await callJson(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: ordIdE,
        razorpay_payment_id: payIdE,
        razorpay_signature: signRzp(ordIdE, payIdE),
        reconcileToken: initE.reconcileToken
      },
      { Authorization: `Bearer ${custBToken}` }
    );
    assert.equal(verF.status, 201);
    assert.equal(String(verF.body.order.user), custA);
    assert.equal(String(orderStore.get(verF.body.order.id).user), custA);

    // Reconcile endpoint check: custB cannot recover custA's Order without reconcileToken
    const recDenied = await callJson(
      "GET",
      `/api/payments/razorpay/reconcile?razorpayOrderId=${ordIdE}`,
      null,
      { Authorization: `Bearer ${custBToken}` }
    );
    assert.equal(recDenied.status, 403);

    // G. Webhook-first then verify (authenticated non-admin custB calling verify on guest intent) -> winner kept with user: null
    const initG = await initCheckout({ email: "guestg@example.com" });
    const ordIdG = initG.razorpayOrder.id;
    const payIdG = `pay_wh_${ordIdG}`;
    const whBodyG = {
      event: "payment.captured",
      payload: { payment: { entity: { id: payIdG, order_id: ordIdG, amount: 150000, currency: "INR", status: "captured" } } }
    };
    const whG = await callJson("POST", "/api/payments/razorpay/webhook", whBodyG, { "x-razorpay-signature": signWh(whBodyG) });
    assert.equal(whG.status, 200);
    assert.equal(whG.body.recovered, true);
    assert.equal(orderStore.get(whG.body.orderId).user, null);

    const verAfterWh = await callJson(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: ordIdG,
        razorpay_payment_id: payIdG,
        razorpay_signature: signRzp(ordIdG, payIdG)
      },
      { Authorization: `Bearer ${custBToken}` }
    );
    assert.equal(verAfterWh.status, 200);
    assert.equal(verAfterWh.body.idempotent, true);
    assert.equal(verAfterWh.body.order.user, null);
    assert.equal(orderStore.get(whG.body.orderId).user, null);

    // H. Verify-first then webhook + concurrent race on guest intent -> ownership never mutates away from null
    const initH = await initCheckout({ email: "guesth@example.com" });
    const ordIdH = initH.razorpayOrder.id;
    const payIdH = `pay_race_${ordIdH}`;
    const whBodyH = {
      event: "payment.captured",
      payload: { payment: { entity: { id: payIdH, order_id: ordIdH, amount: 150000, currency: "INR", status: "captured" } } }
    };
    const [raceV, raceW] = await Promise.all([
      callJson(
        "POST",
        "/api/payments/razorpay/verify",
        {
          razorpay_order_id: ordIdH,
          razorpay_payment_id: payIdH,
          razorpay_signature: signRzp(ordIdH, payIdH)
        },
        { Authorization: `Bearer ${custBToken}` }
      ),
      callJson("POST", "/api/payments/razorpay/webhook", whBodyH, { "x-razorpay-signature": signWh(whBodyH) })
    ]);
    assert.ok([200, 201].includes(raceV.status));
    assert.equal(raceW.status, 200);
    const createdH = Array.from(orderStore.values()).filter((o) => o.razorpayOrderId === ordIdH);
    assert.equal(createdH.length, 1);
    assert.equal(createdH[0].user, null);

    // Replay webhook after verify -> remains idempotent and guest-owned
    const replayH = await callJson("POST", "/api/payments/razorpay/webhook", whBodyH, { "x-razorpay-signature": signWh(whBodyH) });
    assert.equal(replayH.status, 200);
    assert.equal(replayH.body.idempotent, true);
    assert.equal(createdH[0].user, null);

    // Task 4: Non-Razorpay idempotencyKey isolation preserves guest-only vs auth-only boundaries
    orderStore.set("VM-GUEST-522", {
      id: "VM-GUEST-522",
      user: null,
      email: "guest522@example.com",
      razorpayOrderId: "",
      razorpayPaymentId: "",
      idempotencyKey: "idem_guest_522"
    });
    const legitGuest = await finalizeVerifiedOrder({
      user: null,
      customer: "Guest 522",
      email: "guest522@example.com",
      address: "1 Road",
      city: "Jaipur",
      items: [{ productId: "sku-522", qty: 1 }],
      idempotencyKey: "idem_guest_522"
    });
    assert.equal(legitGuest.id, "VM-GUEST-522");
    assert.equal(legitGuest.user, null);

    await assert.rejects(
      () =>
        finalizeVerifiedOrder({
          user: custA,
          customer: "Cust A",
          email: "guest522@example.com",
          address: "1 Road",
          city: "Jaipur",
          items: [{ productId: "sku-522", qty: 1 }],
          idempotencyKey: "idem_guest_522"
        }),
      (err) => err.status === 409 && err.code === "IDEMPOTENCY_KEY_CONFLICT"
    );
  } finally {
    User.findById = orig.userFindById;
    Order.find = orig.orderFind;
    Order.findOne = orig.orderFindOne;
    Order.findOneAndUpdate = orig.orderFindOneAndUpdate;
    Order.updateOne = orig.orderUpdateOne;
    Order.create = orig.orderCreate;
    Product.findOne = orig.prodFindOne;
    Product.findOneAndUpdate = orig.prodFindOneAndUpdate;
    Product.updateOne = orig.prodUpdateOne;
    Coupon.findOne = orig.couponFindOne;
    CheckoutIntent.create = orig.intentCreate;
    CheckoutIntent.findOne = orig.intentFindOne;
    CheckoutIntent.findOneAndUpdate = orig.intentFindOneAndUpdate;
    CheckoutIntent.updateOne = orig.intentUpdateOne;
    RollbackFailure.create = orig.rbCreate;
    _resetRazorpayFactory();
    clearIdempotencyStore();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((r) => server.close(r));
  }
});

test("Phase 5.24 Order Authorization, Guest Privacy, Snapshot Integrity & Tracking Hardening", async () => {
  const User = require("../models/User");
  const Order = require("../models/Order");
  const Product = require("../models/Product");
  const Coupon = require("../models/Coupon");
  const CheckoutIntent = require("../models/CheckoutIntent");
  const RollbackFailure = require("../models/RollbackFailure");
  const shiprocketConfig = require("../config/shiprocket");
  const { _setRazorpayFactory, _resetRazorpayFactory } = require("../routes/paymentRoutes");
  const { clearIdempotencyStore } = require("../middleware/idempotency");
  const { signOrderTrackingToken } = require("../utils/orderHelper");

  const orig = {
    userFindById: User.findById,
    userFindOne: User.findOne,
    userCreate: User.create,
    userFindByIdAndUpdate: User.findByIdAndUpdate,
    orderFind: Order.find,
    orderFindOne: Order.findOne,
    orderFindOneAndUpdate: Order.findOneAndUpdate,
    orderUpdateOne: Order.updateOne,
    orderCreate: Order.create,
    prodFindOne: Product.findOne,
    prodFindOneAndUpdate: Product.findOneAndUpdate,
    prodUpdateOne: Product.updateOne,
    couponFindOne: Coupon.findOne,
    couponFindOneAndUpdate: Coupon.findOneAndUpdate,
    couponUpdateOne: Coupon.updateOne,
    intentCreate: CheckoutIntent.create,
    intentFindOne: CheckoutIntent.findOne,
    intentFindOneAndUpdate: CheckoutIntent.findOneAndUpdate,
    intentUpdateOne: CheckoutIntent.updateOne,
    rbCreate: RollbackFailure.create,
    globalFetch: global.fetch
  };

  const savedEnv = {
    NODE_ENV: process.env.NODE_ENV,
    JWT_SECRET: process.env.JWT_SECRET,
    RAZORPAY_KEY_ID: process.env.RAZORPAY_KEY_ID,
    RAZORPAY_KEY_SECRET: process.env.RAZORPAY_KEY_SECRET,
    RAZORPAY_WEBHOOK_SECRET: process.env.RAZORPAY_WEBHOOK_SECRET,
    SHIPROCKET_ENABLED: process.env.SHIPROCKET_ENABLED,
    ALLOW_RAZORPAY_DEMO: process.env.ALLOW_RAZORPAY_DEMO
  };
  process.env.NODE_ENV = "test";
  process.env.JWT_SECRET = "vmind_test_secret_524_min_32_characters";
  process.env.RAZORPAY_KEY_ID = "rzp_test_524";
  process.env.RAZORPAY_KEY_SECRET = "rzp_secret_524";
  process.env.RAZORPAY_WEBHOOK_SECRET = "rzp_webhook_524";
  process.env.SHIPROCKET_ENABLED = "false";

  const custA = "674000000000000000000531";
  const custB = "674000000000000000000532";
  const adminId = "674000000000000000000533";
  let userSeq = 0;

  const userStore = new Map([
    [custA, { _id: custA, email: "custa524@vmind.in", role: "customer", name: "Cust A 524", phone: "+91 9000000001", wishlist: [], addresses: [] }],
    [custB, { _id: custB, email: "custb524@vmind.in", role: "customer", name: "Cust B 524", phone: "+91 9000000002", wishlist: [], addresses: [] }],
    [adminId, { _id: adminId, email: "admin524@vmind.in", role: "admin", name: "Admin 524", phone: "+91 9000000003", wishlist: [], addresses: [] }]
  ]);

  const prodStore = new Map([
    ["sku-524", { id: "sku-524", name: "Privacy Hardened Jacket", price: 2000, stock: 25, sizes: ["M", "L"], primaryImage: "/products/sku-01/image_1.jpg" }]
  ]);
  const couponStore = new Map([
    ["PRIV10", { code: "PRIV10", discount: 10, type: "percent", status: "Active", uses: 0, maxUses: 100 }]
  ]);
  const orderStore = new Map();
  const intentStore = new Map();
  let rzpOrderSeq = 0;
  let orderFindOneAndUpdateCount = 0;
  let srFetchCallCount = 0;

  global.fetch = async () => {
    srFetchCallCount += 1;
    throw new Error("Unexpected external Shiprocket call");
  };

  User.findById = (id) => ({ lean: async () => userStore.get(String(id)) || null });
  User.findOne = (q) => {
    const email = String(q?.email || "").trim().toLowerCase();
    for (const u of userStore.values()) {
      if (u.email === email) return { ...u };
    }
    return null;
  };
  User.create = async (doc) => {
    userSeq += 1;
    const id = `6740000000000000000006${String(userSeq).padStart(2, "0")}`;
    const saved = { ...doc, _id: id, wishlist: [], addresses: [] };
    userStore.set(id, saved);
    return { ...saved };
  };
  User.findByIdAndUpdate = (id, updates) => ({
    lean: async () => {
      const existing = userStore.get(String(id));
      if (!existing) return null;
      Object.assign(existing, updates || {});
      return { ...existing };
    }
  });

  Product.findOne = async (q) => {
    const p = prodStore.get(q?.id) || null;
    return p ? { ...p } : null;
  };
  Product.findOneAndUpdate = async (filter, update) => {
    const p = prodStore.get(filter.id);
    if (!p || (filter.stock && p.stock < filter.stock.$gte)) return null;
    p.stock += update?.$inc?.stock || 0;
    return { ...p };
  };
  Product.updateOne = async (filter, update) => {
    const p = prodStore.get(filter.id);
    if (!p) return { matchedCount: 0, modifiedCount: 0 };
    if (update?.$inc?.stock) p.stock += update.$inc.stock;
    return { matchedCount: 1, modifiedCount: 1 };
  };
  Coupon.findOne = async (q) => {
    const c = couponStore.get(String(q?.code || "").toUpperCase());
    return c && (!q.status || c.status === q.status) ? { ...c } : null;
  };
  Coupon.findOneAndUpdate = async (filter, update) => {
    const c = couponStore.get(filter.code);
    if (!c) return null;
    if (update?.$inc?.uses) c.uses += update.$inc.uses;
    return { ...c };
  };
  Coupon.updateOne = async () => ({ matchedCount: 1, modifiedCount: 1 });
  RollbackFailure.create = async (d) => d;

  CheckoutIntent.create = async (doc) => {
    const saved = { ...doc, _id: `intent524_${doc.razorpayOrderId}` };
    intentStore.set(doc.razorpayOrderId, saved);
    return saved;
  };
  CheckoutIntent.findOne = (q) => {
    const exec = async () => {
      for (const it of intentStore.values()) {
        if (matchesMongoFilter(it, q)) return { ...it, customerSnapshot: { ...(it.customerSnapshot || {}) } };
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  CheckoutIntent.findOneAndUpdate = async (filter, update) => {
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        Object.assign(it, update?.$set || {});
        return { ...it, customerSnapshot: { ...(it.customerSnapshot || {}) } };
      }
    }
    return null;
  };
  CheckoutIntent.updateOne = async (filter, update) => {
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        Object.assign(it, update?.$set || {});
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };

  Order.find = (q) => {
    const exec = async () =>
      Array.from(orderStore.values())
        .filter((o) => matchesMongoFilter(o, q))
        .map((o) => ({ ...o }));
    const p = exec();
    const chain = {
      sort: () => chain,
      limit: () => chain,
      lean: () => p,
      then: (res, rej) => p.then(res, rej)
    };
    return chain;
  };
  Order.findOne = (q) => {
    const exec = async () => {
      for (const o of orderStore.values()) {
        if (matchesMongoFilter(o, q)) return { ...o };
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  Order.findOneAndUpdate = (filter, update) => {
    orderFindOneAndUpdateCount += 1;
    const exec = async () => {
      for (const o of orderStore.values()) {
        if (matchesMongoFilter(o, filter)) {
          Object.assign(o, update?.$set || {});
          return { ...o };
        }
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  Order.updateOne = async (filter, update) => {
    const o = orderStore.get(filter.id);
    if (o) Object.assign(o, update?.$set || {});
    return { matchedCount: o ? 1 : 0, modifiedCount: o ? 1 : 0 };
  };
  Order.create = async (doc) => {
    for (const o of orderStore.values()) {
      if (doc.razorpayPaymentId && o.razorpayPaymentId === doc.razorpayPaymentId) {
        const err = new Error("E11000 duplicate payment");
        err.code = 11000;
        err.keyPattern = { razorpayPaymentId: 1 };
        throw err;
      }
      if (doc.idempotencyKey && o.idempotencyKey === doc.idempotencyKey) {
        const err = new Error("E11000 duplicate idempotencyKey");
        err.code = 11000;
        err.keyPattern = { idempotencyKey: 1 };
        throw err;
      }
    }
    const saved = { ...doc, _id: `ord524_${doc.id}` };
    orderStore.set(doc.id, saved);
    return { toObject: () => ({ ...saved }) };
  };

  _setRazorpayFactory(() => ({
    orders: {
      create: async (opts) => {
        rzpOrderSeq += 1;
        return { id: `order_524_${rzpOrderSeq}`, amount: opts.amount, currency: opts.currency };
      }
    },
    payments: {
      fetch: async (payId) => {
        const rzpOrderId = String(payId).replace(/^pay_524_/, "");
        const it = intentStore.get(rzpOrderId);
        return {
          id: payId,
          order_id: rzpOrderId,
          amount: it ? it.expectedAmountPaise : 200000,
          currency: "INR",
          status: "captured"
        };
      }
    }
  }));

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  const callJson = (method, urlPath, body = null, headers = {}) =>
    new Promise((resolve, reject) => {
      const payload = body !== null ? JSON.stringify(body) : null;
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: urlPath,
          method,
          headers: {
            ...(payload !== null ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
            ...headers
          }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => { raw += c; });
          res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: JSON.parse(raw || "{}") }));
        }
      );
      req.on("error", reject);
      if (payload !== null) req.write(payload);
      req.end();
    });

  const signRzp = (ordId, payId) =>
    crypto.createHmac("sha256", "rzp_secret_524").update(`${ordId}|${payId}`).digest("hex");
  const signWh = (payloadObj) =>
    crypto.createHmac("sha256", "rzp_webhook_524").update(JSON.stringify(payloadObj)).digest("hex");

  try {
    shiprocketConfig.resetTokenCache();
    const custAToken = signToken({ _id: custA, role: "customer", email: "custa524@vmind.in" });
    const custBToken = signToken({ _id: custB, role: "customer", email: "custb524@vmind.in" });
    const adminToken = signToken({ _id: adminId, role: "admin", email: "admin524@vmind.in" });

    // Seed Guest Order with email colliding with custA, plus Customer A Order with email colliding with custB
    const guestSharedOrder = {
      id: "VM-524-GUEST1",
      user: null,
      customer: "Guest Victim",
      email: "custa524@vmind.in",
      phone: "+91 9888888888",
      address: "42 Private Villa, C-Scheme",
      city: "Jaipur, Rajasthan",
      state: "Rajasthan",
      pincode: "302001",
      items: [{ productId: "sku-524", name: "Privacy Hardened Jacket", size: "M", qty: 1, price: 2000 }],
      subtotal: 2000,
      total: 2000,
      status: "Processing",
      shipmentStatus: "In Transit",
      paymentStatus: "Paid",
      paymentId: "pay_secret_guest_1",
      razorpayOrderId: "order_secret_guest_1",
      razorpayPaymentId: "pay_secret_guest_1",
      razorpaySignature: "sig_secret_guest_1",
      inventoryRestored: false,
      awb: "AWB524PRIV",
      shiprocket: {
        orderId: 52401,
        shipmentId: 52402,
        awb: "AWB524PRIV",
        courierName: "Delhivery Air",
        trackingEvents: [
          { date: "2026-12-29 10:00", status: "In Transit", activity: "Arrived at Jaipur Secret Hub", location: "Jaipur Hub 42" }
        ]
      }
    };
    orderStore.set(guestSharedOrder.id, { ...guestSharedOrder });

    const custAOrder = {
      id: "VM-524-CUSTA1",
      user: custA,
      customer: "Cust A 524",
      email: "custb524@vmind.in", // Intentional email collision with custB
      phone: "+91 9777777777",
      address: "77 CustA Mansion, Malviya Nagar",
      city: "Jaipur, Rajasthan",
      pincode: "302017",
      items: [{ productId: "sku-524", name: "Privacy Hardened Jacket", size: "L", qty: 2, price: 2000 }],
      subtotal: 4000,
      total: 4000,
      status: "Processing",
      shipmentStatus: "Not Created",
      paymentStatus: "Paid",
      paymentId: "pay_secret_custa_1",
      razorpayOrderId: "order_secret_custa_1",
      razorpayPaymentId: "pay_secret_custa_1",
      inventoryRestored: false
    };
    orderStore.set(custAOrder.id, { ...custAOrder });

    // 1. Customer A cannot access a guest order by matching email
    const custAMy = await callJson("GET", "/api/orders/my", null, { Authorization: `Bearer ${custAToken}` });
    assert.equal(custAMy.status, 200);
    assert.equal(custAMy.body.orders.some((o) => o.id === "VM-524-GUEST1"), false);
    assert.equal(custAMy.body.orders.some((o) => o.id === "VM-524-CUSTA1"), true);

    const custAMe = await callJson("GET", "/api/auth/me", null, { Authorization: `Bearer ${custAToken}` });
    assert.equal(custAMe.status, 200);
    assert.equal(custAMe.body.user.recentOrders.some((o) => o.id === "VM-524-GUEST1"), false);

    // 2. Unverified newly registered account cannot claim an unowned guest order by email
    orderStore.set("VM-524-VICTIM", {
      id: "VM-524-VICTIM",
      user: null,
      customer: "Real Guest",
      email: "guestvictim@example.com",
      phone: "+91 9666666666",
      address: "9 Victim Lane",
      city: "Jaipur",
      items: [{ productId: "sku-524", name: "Privacy Hardened Jacket", size: "M", qty: 1, price: 2000 }],
      subtotal: 2000,
      total: 2000,
      status: "Processing",
      shipmentStatus: "Not Created",
      paymentStatus: "Paid",
      inventoryRestored: false
    });
    const attackerReg = await callJson("POST", "/api/auth/register", {
      name: "Email Claimer",
      email: "guestvictim@example.com",
      password: "Password123!"
    });
    assert.equal(attackerReg.status, 201);
    assert.deepEqual(attackerReg.body.user.recentOrders, []);
    const attackerMy = await callJson("GET", "/api/orders/my", null, { Authorization: `Bearer ${attackerReg.body.token}` });
    assert.equal(attackerMy.status, 200);
    assert.equal(attackerMy.body.count, 0);

    // Profile email cannot be hijacked via PUT /api/auth/profile
    const profUpdate = await callJson(
      "PUT",
      "/api/auth/profile",
      { name: "Changed Name", email: "custa524@vmind.in" },
      { Authorization: `Bearer ${custBToken}` }
    );
    assert.equal(profUpdate.status, 200);
    assert.equal(profUpdate.body.user.email, "custb524@vmind.in");

    // 3. Customer B cannot access Customer A's order (even with email collision)
    const custBMy = await callJson("GET", "/api/orders/my", null, { Authorization: `Bearer ${custBToken}` });
    assert.equal(custBMy.status, 200);
    assert.equal(custBMy.body.orders.some((o) => o.id === "VM-524-CUSTA1"), false);
    const custBRecCustA = await callJson(
      "GET",
      "/api/payments/razorpay/reconcile?paymentId=pay_secret_custa_1",
      null,
      { Authorization: `Bearer ${custBToken}` }
    );
    assert.equal(custBRecCustA.status, 403);

    // 4 & 5 & 6. Customer B and email-colliding attackers cannot cancel Customer A or guest orders; ZERO side effects
    const stockBeforeUnauth = prodStore.get("sku-524").stock;
    srFetchCallCount = 0;
    orderFindOneAndUpdateCount = 0;

    const cancelCustBOnCustA = await callJson(
      "PATCH",
      "/api/orders/VM-524-CUSTA1/cancel",
      { reason: "Cross customer cancel" },
      { Authorization: `Bearer ${custBToken}` }
    );
    assert.equal(cancelCustBOnCustA.status, 403);

    const cancelEmailMatchOnGuest = await callJson(
      "PATCH",
      "/api/orders/VM-524-GUEST1/cancel",
      { reason: "Email match hijack" },
      { Authorization: `Bearer ${custAToken}` }
    );
    assert.equal(cancelEmailMatchOnGuest.status, 403);

    const cancelUnverifiedReg = await callJson(
      "PATCH",
      "/api/orders/VM-524-VICTIM/cancel",
      { reason: "Unverified reg hijack" },
      { Authorization: `Bearer ${attackerReg.body.token}` }
    );
    assert.equal(cancelUnverifiedReg.status, 403);

    assert.equal(orderStore.get("VM-524-CUSTA1").status, "Processing");
    assert.equal(orderStore.get("VM-524-CUSTA1").paymentStatus, "Paid");
    assert.equal(orderStore.get("VM-524-CUSTA1").inventoryRestored, false);
    assert.equal(orderStore.get("VM-524-VICTIM").status, "Processing");
    assert.equal(prodStore.get("sku-524").stock, stockBeforeUnauth);
    assert.equal(orderFindOneAndUpdateCount, 0);
    assert.equal(srFetchCallCount, 0);

    // 7 & 8. Legitimate customer cancellation and Admin cancellation remain functional
    const custAOwnCancel = await callJson(
      "PATCH",
      "/api/orders/VM-524-CUSTA1/cancel",
      { reason: "Changed mind" },
      { Authorization: `Bearer ${custAToken}` }
    );
    assert.equal(custAOwnCancel.status, 200);
    assert.equal(orderStore.get("VM-524-CUSTA1").status, "Cancelled");
    assert.equal(orderStore.get("VM-524-CUSTA1").paymentStatus, "Refunded");
    assert.equal(prodStore.get("sku-524").stock, stockBeforeUnauth + 2);

    const adminCancelVictim = await callJson(
      "PATCH",
      "/api/orders/VM-524-VICTIM/cancel",
      { reason: "Admin cancel" },
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(adminCancelVictim.status, 200);
    assert.equal(orderStore.get("VM-524-VICTIM").status, "Cancelled");
    assert.equal(prodStore.get("sku-524").stock, stockBeforeUnauth + 3);

    // 9 & 11. Guest snapshot integrity + redacted /verify response without reconcileToken
    const guestOrderInit = await callJson("POST", "/api/payments/razorpay/order", {
      firstName: "Trusted",
      lastName: "Guest",
      email: "trusted-guest@example.com",
      phone: "9111111111",
      address: "100 Original Guest Rd",
      apartment: "Apt 4A",
      city: "Udaipur",
      state: "Rajasthan",
      pincode: "313001",
      items: [{ productId: "sku-524", qty: 1 }]
    });
    assert.equal(guestOrderInit.status, 200);
    const gOrdId = guestOrderInit.body.razorpayOrder.id;
    const gPayId = `pay_524_${gOrdId}`;

    // Attempt tampered pincode rejection first
    const badPinVerify = await callJson("POST", "/api/payments/razorpay/verify", {
      razorpay_order_id: gOrdId,
      razorpay_payment_id: gPayId,
      razorpay_signature: signRzp(gOrdId, gPayId),
      orderData: {
        customer: "Attacker Name",
        email: "attacker@evil.com",
        address: "666 Evil St",
        city: "Mumbai",
        pincode: "400001"
      }
    });
    assert.equal(badPinVerify.status, 400);

    // Caller without reconcileToken sends tampered delivery details alongside valid Razorpay callback params
    const noTokVerify = await callJson("POST", "/api/payments/razorpay/verify", {
      razorpay_order_id: gOrdId,
      razorpay_payment_id: gPayId,
      razorpay_signature: signRzp(gOrdId, gPayId),
      orderData: {
        customer: "Attacker Overwrite",
        email: "attacker@evil.com",
        phone: "0000000000",
        address: "999 Hijack St",
        apartment: "Penthouse 99",
        city: "Delhi",
        state: "Delhi",
        pincode: "313001"
      }
    });
    assert.equal(noTokVerify.status, 201);
    assert.equal(noTokVerify.body.order.piiRedacted, true);
    assert.equal(noTokVerify.body.order.customer, undefined);
    assert.equal(noTokVerify.body.order.email, undefined);
    assert.equal(noTokVerify.body.order.phone, undefined);
    assert.equal(noTokVerify.body.order.address, undefined);
    assert.equal(noTokVerify.body.order.items, undefined);
    assert.equal(noTokVerify.body.order.razorpaySignature, undefined);
    assert.equal(noTokVerify.body.order.trackingToken, undefined);

    // Persisted Order retained original CheckoutIntent customerSnapshot, NOT tampered orderData
    const persistedGuestOrd = orderStore.get(noTokVerify.body.order.id);
    assert.equal(persistedGuestOrd.customer, "Trusted Guest");
    assert.equal(persistedGuestOrd.email, "trusted-guest@example.com");
    assert.equal(persistedGuestOrd.phone, "9111111111");
    assert.match(persistedGuestOrd.address, /^100 Original Guest Rd, Apt 4A, Udaipur, Rajasthan - 313001$/);
    assert.equal(persistedGuestOrd.user, null);

    // 10. Authenticated checkout orderData tampering cannot overwrite trusted CheckoutIntent snapshot
    const authInit = await callJson(
      "POST",
      "/api/payments/razorpay/order",
      {
        customer: "Cust A Authoritative",
        email: "custa524@vmind.in",
        phone: "9222222222",
        address: "55 Auth Avenue",
        apartment: "Suite 2",
        city: "Jodhpur",
        state: "Rajasthan",
        pincode: "342001",
        items: [{ productId: "sku-524", qty: 1 }]
      },
      { Authorization: `Bearer ${custAToken}` }
    );
    assert.equal(authInit.status, 200);
    const aOrdId = authInit.body.razorpayOrder.id;
    const aPayId = `pay_524_${aOrdId}`;
    const authTamperVerify = await callJson(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: aOrdId,
        razorpay_payment_id: aPayId,
        razorpay_signature: signRzp(aOrdId, aPayId),
        reconcileToken: authInit.body.reconcileToken,
        orderData: {
          customer: "Spoofed Name",
          email: "spoof@evil.com",
          phone: "1111111111",
          address: "1 Spoof St",
          apartment: "Floor 1",
          city: "Kolkata"
        }
      },
      { Authorization: `Bearer ${custAToken}` }
    );
    assert.equal(authTamperVerify.status, 201);
    assert.equal(authTamperVerify.body.order.customer, "Cust A Authoritative");
    assert.equal(authTamperVerify.body.order.email, "custa524@vmind.in");
    assert.equal(authTamperVerify.body.order.phone, "9222222222");
    assert.match(authTamperVerify.body.order.address, /^55 Auth Avenue, Suite 2, Jodhpur, Rajasthan - 342001$/);

    // 12 & 13. Valid reconcileToken retrieves full guest Order on replay/reconcile; invalid & expired tokens rejected/redacted
    const validTokReplay = await callJson("POST", "/api/payments/razorpay/verify", {
      razorpay_order_id: gOrdId,
      razorpay_payment_id: gPayId,
      razorpay_signature: signRzp(gOrdId, gPayId),
      reconcileToken: guestOrderInit.body.reconcileToken
    });
    assert.equal(validTokReplay.status, 200);
    assert.equal(validTokReplay.body.idempotent, true);
    assert.equal(validTokReplay.body.order.piiRedacted, undefined);
    assert.equal(validTokReplay.body.order.email, "trusted-guest@example.com");
    assert.ok(validTokReplay.body.order.trackingToken);

    const recValid = await callJson(
      "GET",
      `/api/payments/razorpay/reconcile?razorpayOrderId=${gOrdId}`,
      null,
      { "X-Reconcile-Token": guestOrderInit.body.reconcileToken }
    );
    assert.equal(recValid.status, 200);
    assert.equal(recValid.body.order.email, "trusted-guest@example.com");

    // Wrong token on /verify replay redacts PII; wrong/expired token on /reconcile returns 401
    const badTokReplay = await callJson("POST", "/api/payments/razorpay/verify", {
      razorpay_order_id: gOrdId,
      razorpay_payment_id: gPayId,
      razorpay_signature: signRzp(gOrdId, gPayId),
      reconcileToken: "wrong_token_value"
    });
    assert.equal(badTokReplay.status, 200);
    assert.equal(badTokReplay.body.order.piiRedacted, true);
    assert.equal(badTokReplay.body.order.email, undefined);

    const recInvalid = await callJson(
      "GET",
      `/api/payments/razorpay/reconcile?razorpayOrderId=${gOrdId}&reconcileToken=wrong_token`
    );
    assert.equal(recInvalid.status, 401);

    intentStore.get(gOrdId).reconcileTokenExpiresAt = new Date(Date.now() - 1000);
    const recExpired = await callJson(
      "GET",
      `/api/payments/razorpay/reconcile?razorpayOrderId=${gOrdId}`,
      null,
      { "X-Reconcile-Token": guestOrderInit.body.reconcileToken }
    );
    assert.equal(recExpired.status, 401);

    // Demo/unconfigured guest /verify without valid reconcileToken fails closed with 403
    delete process.env.RAZORPAY_KEY_ID;
    delete process.env.RAZORPAY_KEY_SECRET;
    process.env.ALLOW_RAZORPAY_DEMO = "true";
    const demoInit = await callJson("POST", "/api/payments/razorpay/order", {
      firstName: "Demo",
      lastName: "Guest",
      email: "demo524@example.com",
      address: "5 Demo St",
      city: "Jaipur",
      pincode: "302012",
      items: [{ productId: "sku-524", qty: 1 }]
    });
    assert.equal(demoInit.status, 200);
    const demoUnauthorized = await callJson("POST", "/api/payments/razorpay/verify", {
      razorpay_order_id: demoInit.body.razorpayOrder.id,
      razorpay_payment_id: "pay_demo_unauth",
      razorpay_signature: "demo_test_signature"
    });
    assert.equal(demoUnauthorized.status, 403);
    const demoAuthorized = await callJson("POST", "/api/payments/razorpay/verify", {
      razorpay_order_id: demoInit.body.razorpayOrder.id,
      razorpay_payment_id: "pay_demo_auth",
      razorpay_signature: "demo_test_signature",
      reconcileToken: demoInit.body.reconcileToken
    });
    assert.equal(demoAuthorized.status, 201);
    assert.equal(demoAuthorized.body.order.email, "demo524@example.com");

    // 14. Webhook and verify preserve identical authoritative CheckoutIntent snapshot
    process.env.RAZORPAY_KEY_ID = "rzp_test_524";
    process.env.RAZORPAY_KEY_SECRET = "rzp_secret_524";
    const whInit = await callJson("POST", "/api/payments/razorpay/order", {
      firstName: "Trusted",
      lastName: "Guest",
      email: "trusted-guest@example.com",
      phone: "9111111111",
      address: "100 Original Guest Rd",
      apartment: "Apt 4A",
      city: "Udaipur",
      state: "Rajasthan",
      pincode: "313001",
      items: [{ productId: "sku-524", qty: 1 }]
    });
    const whOrdId = whInit.body.razorpayOrder.id;
    const whPayId = `pay_524_${whOrdId}`;
    const whPayload = {
      event: "payment.captured",
      payload: { payment: { entity: { id: whPayId, order_id: whOrdId, amount: 200000, currency: "INR", status: "captured" } } }
    };
    const whRecovered = await callJson("POST", "/api/payments/razorpay/webhook", whPayload, { "x-razorpay-signature": signWh(whPayload) });
    assert.equal(whRecovered.status, 200);
    const whOrder = orderStore.get(whRecovered.body.orderId);
    assert.equal(whOrder.customer, persistedGuestOrd.customer);
    assert.equal(whOrder.email, persistedGuestOrd.email);
    assert.equal(whOrder.phone, persistedGuestOrd.phone);
    assert.equal(whOrder.address, persistedGuestOrd.address);
    assert.equal(whOrder.user, null);

    // 15. Tracking privacy: public endpoint leaks zero PII and hides location/origin/destination without trackingToken
    const anonTrack = await callJson("GET", "/api/orders/track/VM-524-GUEST1", null, { "X-Forwarded-For": "198.51.100.10" });
    assert.equal(anonTrack.status, 200);
    assert.equal(anonTrack.body.tracking.detailsRestricted, true);
    assert.equal(anonTrack.body.tracking.email, undefined);
    assert.equal(anonTrack.body.tracking.phone, undefined);
    assert.equal(anonTrack.body.tracking.customer, undefined);
    assert.equal(anonTrack.body.tracking.address, undefined);
    assert.equal(anonTrack.body.tracking.paymentStatus, undefined);
    assert.equal(anonTrack.body.tracking.origin, undefined);
    assert.equal(anonTrack.body.tracking.destination, undefined);
    assert.equal(anonTrack.body.tracking.trackingEvents.length, 1);
    assert.equal(anonTrack.body.tracking.trackingEvents[0].location, undefined);

    const gTrackToken = signOrderTrackingToken(guestSharedOrder);
    const tokTrack = await callJson(
      "GET",
      `/api/orders/track/VM-524-GUEST1?token=${encodeURIComponent(gTrackToken)}`,
      null,
      { "X-Forwarded-For": "198.51.100.11" }
    );
    assert.equal(tokTrack.status, 200);
    assert.equal(tokTrack.body.tracking.detailsRestricted, undefined);
    assert.equal(tokTrack.body.tracking.destination, "Jaipur, Rajasthan");
    assert.equal(tokTrack.body.tracking.trackingEvents[0].location, "Jaipur Hub 42");
    assert.equal(tokTrack.body.tracking.email, undefined);
    assert.equal(tokTrack.body.tracking.address, undefined);

    // 16. Tracking endpoint enforces stricter per-IP rate limit behind single-hop proxy (max 30 / 15 min)
    const prevTrustProxy = app.get("trust proxy");
    app.set("trust proxy", 1);
    try {
      for (let i = 0; i < 30; i += 1) {
        const okHit = await callJson("GET", "/api/orders/track/VM-524-GUEST1", null, { "X-Forwarded-For": "198.51.100.55" });
        assert.equal(okHit.status, 200);
        assert.equal(okHit.headers["x-ratelimit-limit"], "30");
      }
      const throttledHit = await callJson("GET", "/api/orders/track/VM-524-GUEST1", null, { "X-Forwarded-For": "198.51.100.55" });
      assert.equal(throttledHit.status, 429);
      assert.ok(throttledHit.headers["retry-after"]);
    } finally {
      app.set("trust proxy", prevTrustProxy);
    }
  } finally {
    User.findById = orig.userFindById;
    User.findOne = orig.userFindOne;
    User.create = orig.userCreate;
    User.findByIdAndUpdate = orig.userFindByIdAndUpdate;
    Order.find = orig.orderFind;
    Order.findOne = orig.orderFindOne;
    Order.findOneAndUpdate = orig.orderFindOneAndUpdate;
    Order.updateOne = orig.orderUpdateOne;
    Order.create = orig.orderCreate;
    Product.findOne = orig.prodFindOne;
    Product.findOneAndUpdate = orig.prodFindOneAndUpdate;
    Product.updateOne = orig.prodUpdateOne;
    Coupon.findOne = orig.couponFindOne;
    Coupon.findOneAndUpdate = orig.couponFindOneAndUpdate;
    Coupon.updateOne = orig.couponUpdateOne;
    CheckoutIntent.create = orig.intentCreate;
    CheckoutIntent.findOne = orig.intentFindOne;
    CheckoutIntent.findOneAndUpdate = orig.intentFindOneAndUpdate;
    CheckoutIntent.updateOne = orig.intentUpdateOne;
    RollbackFailure.create = orig.rbCreate;
    global.fetch = orig.globalFetch;
    shiprocketConfig.resetTokenCache();
    _resetRazorpayFactory();
    clearIdempotencyStore();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((r) => server.close(r));
  }
});

test("Phase 5.26 Security Remediation — M1 Hydration Session, M2 Expiring Tracking Token, L2 Sync Auth/Cooldown, M3 Anti-Spoof Rate Limit & L1 Idempotency Context", async () => {
  const {
    buildCheckoutFingerprint,
    persistCheckoutRecoverySession,
    readCheckoutRecoverySession,
    clearCheckoutRecoverySession,
    reconcileHydratedCheckoutSession,
    resolveReconcileTokenForOrder,
    storeGuestTrackingToken,
    readGuestTrackingToken
  } = await import("../../frontend/src/utils/api.js");
  const User = require("../models/User");
  const Order = require("../models/Order");
  const Product = require("../models/Product");
  const Coupon = require("../models/Coupon");
  const CheckoutIntent = require("../models/CheckoutIntent");
  const RollbackFailure = require("../models/RollbackFailure");
  const shiprocketConfig = require("../config/shiprocket");
  const {
    signOrderTrackingToken,
    verifyOrderTrackingToken,
    TRACKING_TOKEN_TTL_MS
  } = require("../utils/orderHelper");
  const { resolveTrustProxySetting } = require("../middleware/security");
  const { _setRazorpayFactory, _resetRazorpayFactory } = require("../routes/paymentRoutes");
  const { clearIdempotencyStore } = require("../middleware/idempotency");

  // -------------------------------------------------------------------------
  // M1: Frontend tab-scoped sessionStorage recovery helpers (offline storage double)
  // -------------------------------------------------------------------------
  const makeMockSessionStorage = () => {
    const map = new Map();
    return {
      getItem: (k) => (map.has(k) ? map.get(k) : null),
      setItem: (k, v) => map.set(k, String(v)),
      removeItem: (k) => map.delete(k)
    };
  };

  const tabStorage = makeMockSessionStorage();
  const fpA = buildCheckoutFingerprint({
    total: 2000,
    subtotal: 2000,
    shippingMethod: "standard",
    discountCode: "",
    pincode: "302012",
    cartLength: 1
  });

  // 1a. Reload while CartContext is still hydrating (early empty phase never clears storage)
  persistCheckoutRecoverySession(
    {
      reconcileToken: "rtok_526_A",
      razorpayOrderId: "order_526_A",
      pricingFingerprint: fpA,
      pendingVerification: null
    },
    tabStorage
  );
  assert.equal(Boolean(readCheckoutRecoverySession(tabStorage)?.reconcileToken), true);

  // 1b. Reload finishes hydrating with populated cart -> restores reconcileToken & order binding cleanly
  const hydratedOk = reconcileHydratedCheckoutSession({
    hydratedFingerprint: fpA,
    explicitStorage: tabStorage
  });
  assert.equal(hydratedOk.restored, true);
  assert.equal(hydratedOk.session.reconcileToken, "rtok_526_A");
  assert.equal(hydratedOk.session.razorpayOrderId, "order_526_A");

  // 1c. Reload with changed pincode -> fingerprint mismatch clears stale token automatically
  const fpChangedPin = buildCheckoutFingerprint({
    total: 2000,
    subtotal: 2000,
    shippingMethod: "standard",
    discountCode: "",
    pincode: "110001",
    cartLength: 1
  });
  const pinMismatch = reconcileHydratedCheckoutSession({
    hydratedFingerprint: fpChangedPin,
    explicitStorage: tabStorage
  });
  assert.equal(pinMismatch.restored, false);
  assert.equal(pinMismatch.cleared, true);
  assert.equal(readCheckoutRecoverySession(tabStorage), null);

  // 1d. Reload with different checkout intent rejects & clears mismatched token
  persistCheckoutRecoverySession(
    {
      reconcileToken: "rtok_526_B",
      razorpayOrderId: "order_526_B",
      pricingFingerprint: fpA,
      pendingVerification: null
    },
    tabStorage
  );
  assert.equal(resolveReconcileTokenForOrder("order_526_OTHER", "", tabStorage), "");
  assert.equal(resolveReconcileTokenForOrder("order_526_B", "", tabStorage), "rtok_526_B");
  const intentMismatch = reconcileHydratedCheckoutSession({
    hydratedFingerprint: fpA,
    expectedOrderId: "order_526_OTHER",
    explicitStorage: tabStorage
  });
  assert.equal(intentMismatch.restored, false);
  assert.equal(intentMismatch.cleared, true);

  // 1e. Transient network error preserves token & pendingVerification across reload; payment retry still holds token
  persistCheckoutRecoverySession(
    {
      reconcileToken: "rtok_526_RETRY",
      razorpayOrderId: "order_526_RETRY",
      pricingFingerprint: fpA,
      pendingVerification: {
        razorpay_order_id: "order_526_RETRY",
        razorpay_payment_id: "pay_526_RETRY",
        razorpay_signature: "sig_526_RETRY",
        isTimeout: true,
        message: "Verification request timed out."
      }
    },
    tabStorage
  );
  const restoredPending = reconcileHydratedCheckoutSession({
    hydratedFingerprint: fpA,
    expectedOrderId: "order_526_RETRY",
    explicitStorage: tabStorage
  });
  assert.equal(restoredPending.restored, true);
  assert.equal(restoredPending.session.pendingVerification.razorpay_payment_id, "pay_526_RETRY");

  // 1f. Successful checkout cleanup removes recovery session cleanly
  clearCheckoutRecoverySession(tabStorage);
  assert.equal(readCheckoutRecoverySession(tabStorage), null);

  // Guest tracking token tab storage round-trip (URL-free)
  storeGuestTrackingToken("vm-526-trk1", "tok_value_526", tabStorage);
  assert.equal(readGuestTrackingToken("VM-526-TRK1", tabStorage), "tok_value_526");

  // -------------------------------------------------------------------------
  // M2 / M3 / L2 / L1: Backend route-level security tests
  // -------------------------------------------------------------------------
  const orig = {
    userFindById: User.findById,
    orderFind: Order.find,
    orderFindOne: Order.findOne,
    orderFindOneAndUpdate: Order.findOneAndUpdate,
    orderUpdateOne: Order.updateOne,
    orderCreate: Order.create,
    prodFindOne: Product.findOne,
    prodFindOneAndUpdate: Product.findOneAndUpdate,
    prodUpdateOne: Product.updateOne,
    couponFindOne: Coupon.findOne,
    intentCreate: CheckoutIntent.create,
    intentFindOne: CheckoutIntent.findOne,
    intentFindOneAndUpdate: CheckoutIntent.findOneAndUpdate,
    intentUpdateOne: CheckoutIntent.updateOne,
    rbCreate: RollbackFailure.create,
    globalFetch: global.fetch
  };

  const savedEnv = {
    NODE_ENV: process.env.NODE_ENV,
    JWT_SECRET: process.env.JWT_SECRET,
    RAZORPAY_KEY_ID: process.env.RAZORPAY_KEY_ID,
    RAZORPAY_KEY_SECRET: process.env.RAZORPAY_KEY_SECRET,
    SHIPROCKET_ENABLED: process.env.SHIPROCKET_ENABLED,
    SHIPROCKET_EMAIL: process.env.SHIPROCKET_EMAIL,
    SHIPROCKET_PASSWORD: process.env.SHIPROCKET_PASSWORD,
    TRUST_PROXY: process.env.TRUST_PROXY,
    RENDER: process.env.RENDER
  };

  // M3: trust proxy resolver behavior
  assert.equal(resolveTrustProxySetting({}), false);
  assert.equal(resolveTrustProxySetting({ RENDER: "true" }), false);
  assert.equal(resolveTrustProxySetting({ TRUST_PROXY: "1" }), 1);
  assert.equal(resolveTrustProxySetting({ TRUST_PROXY: "false", RENDER: "true" }), false);

  process.env.NODE_ENV = "test";
  process.env.JWT_SECRET = "vmind_test_secret_526_min_32_characters";
  process.env.RAZORPAY_KEY_ID = "rzp_test_526";
  process.env.RAZORPAY_KEY_SECRET = "rzp_secret_526";
  process.env.SHIPROCKET_ENABLED = "true";
  process.env.SHIPROCKET_EMAIL = "sr526@vmind.in";
  process.env.SHIPROCKET_PASSWORD = "sr_password_526";

  const custA = "674000000000000000000541";
  const adminId = "674000000000000000000542";
  const users = new Map([
    [custA, { _id: custA, email: "custa526@vmind.in", role: "customer", name: "Cust A 526" }],
    [adminId, { _id: adminId, email: "admin526@vmind.in", role: "admin", name: "Admin 526" }]
  ]);
  const prodStore = new Map([
    ["sku-526", { id: "sku-526", name: "Harden Tee", price: 1200, stock: 20, sizes: ["M"], primaryImage: "/products/sku-01/image_1.jpg" }]
  ]);
  const orderStore = new Map();
  const intentStore = new Map();
  let srTrackAwbCalls = 0;
  let dbOrderFindOneCalls = 0;

  global.fetch = async (url) => {
    const u = String(url);
    const mk = (status, data) => ({
      ok: status >= 200 && status < 300,
      status,
      json: async () => data,
      text: async () => JSON.stringify(data)
    });
    if (u.endsWith("/auth/login")) {
      return mk(200, { token: "mock_sr_jwt_526" });
    }
    if (u.includes("/courier/track/awb/")) {
      srTrackAwbCalls += 1;
      return mk(200, {
        tracking_data: {
          shipment_status: 6,
          etd: "2026-12-31",
          shipment_track: [{ courier_name: "Delhivery", current_status: "In Transit" }],
          shipment_track_activities: [
            { date: "2026-12-30 09:00", status: "In Transit", activity: "Left Origin Facility", location: "Jaipur Hub 99" }
          ]
        }
      });
    }
    return mk(404, { message: "unhandled" });
  };

  User.findById = (id) => ({ lean: async () => users.get(String(id)) || null });
  Product.findOne = async (q) => (prodStore.get(q?.id) ? { ...prodStore.get(q.id) } : null);
  Product.findOneAndUpdate = async (filter, update) => {
    const p = prodStore.get(filter.id);
    if (!p || (filter.stock && p.stock < filter.stock.$gte)) return null;
    p.stock += update?.$inc?.stock || 0;
    return { ...p };
  };
  Product.updateOne = async () => ({ matchedCount: 1, modifiedCount: 1 });
  Coupon.findOne = async () => null;
  RollbackFailure.create = async (d) => d;

  CheckoutIntent.create = async (doc) => {
    const saved = { ...doc, _id: `intent526_${doc.razorpayOrderId}` };
    intentStore.set(doc.razorpayOrderId, saved);
    return saved;
  };
  CheckoutIntent.findOne = (q) => {
    const exec = async () => {
      for (const it of intentStore.values()) {
        if (matchesMongoFilter(it, q)) return { ...it, customerSnapshot: { ...(it.customerSnapshot || {}) } };
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  CheckoutIntent.findOneAndUpdate = async (filter, update) => {
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        Object.assign(it, update?.$set || {});
        return { ...it, customerSnapshot: { ...(it.customerSnapshot || {}) } };
      }
    }
    return null;
  };
  CheckoutIntent.updateOne = async (filter, update) => {
    for (const it of intentStore.values()) {
      if (matchesMongoFilter(it, filter)) {
        Object.assign(it, update?.$set || {});
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };

  const wrapSaveableOrder = (doc) => {
    const clone = { ...doc };
    clone.save = async () => {
      const saved = { ...clone };
      delete saved.save;
      orderStore.set(saved.id, saved);
      return clone;
    };
    clone.toObject = () => {
      const plain = { ...clone };
      delete plain.save;
      return plain;
    };
    return clone;
  };

  Order.find = (q) => {
    const exec = async () => Array.from(orderStore.values()).filter((o) => matchesMongoFilter(o, q)).map((o) => ({ ...o }));
    const p = exec();
    const chain = { sort: () => chain, limit: () => chain, lean: () => p, then: (res, rej) => p.then(res, rej) };
    return chain;
  };
  Order.findOne = (q) => {
    dbOrderFindOneCalls += 1;
    const exec = async () => {
      for (const o of orderStore.values()) {
        if (matchesMongoFilter(o, q)) return wrapSaveableOrder(o);
      }
      return null;
    };
    const p = exec();
    return { lean: () => p.then((d) => (d ? d.toObject() : null)), then: (res, rej) => p.then(res, rej) };
  };
  Order.findOneAndUpdate = async (filter, update) => {
    for (const o of orderStore.values()) {
      if (matchesMongoFilter(o, filter)) {
        for (const [k, v] of Object.entries(update?.$set || {})) {
          if (k.startsWith("shiprocket.")) {
            o.shiprocket = o.shiprocket || {};
            o.shiprocket[k.slice("shiprocket.".length)] = v;
          } else {
            o[k] = v;
          }
        }
        return wrapSaveableOrder(o);
      }
    }
    return null;
  };
  Order.updateOne = async (filter, update) => {
    for (const o of orderStore.values()) {
      if (matchesMongoFilter(o, filter)) {
        for (const [k, v] of Object.entries(update?.$set || {})) {
          if (k.startsWith("shiprocket.")) {
            o.shiprocket = o.shiprocket || {};
            o.shiprocket[k.slice("shiprocket.".length)] = v;
          } else {
            o[k] = v;
          }
        }
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };
  Order.create = async (doc) => {
    const saved = { ...doc, _id: `ord526_${doc.id}` };
    orderStore.set(doc.id, saved);
    return { toObject: () => ({ ...saved }) };
  };

  _setRazorpayFactory(() => ({
    orders: {
      create: async (opts) => ({ id: "order_526_l1", amount: opts.amount, currency: opts.currency })
    },
    payments: {
      fetch: async (payId) => ({ id: payId, order_id: "order_526_l1", amount: 120000, currency: "INR", status: "captured" })
    }
  }));

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  const callJson = (method, urlPath, body = null, headers = {}) =>
    new Promise((resolve, reject) => {
      const payload = body !== null ? JSON.stringify(body) : null;
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: urlPath,
          method,
          headers: {
            ...(payload !== null ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
            ...headers
          }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => { raw += c; });
          res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: JSON.parse(raw || "{}") }));
        }
      );
      req.on("error", reject);
      if (payload !== null) req.write(payload);
      req.end();
    });

  try {
    shiprocketConfig.resetTokenCache();
    clearIdempotencyStore();
    const custAToken = signToken({ _id: custA, role: "customer", email: "custa526@vmind.in" });
    const adminToken = signToken({ _id: adminId, role: "admin", email: "admin526@vmind.in" });

    // M2 unit checks on expiring HMAC tracking tokens
    const ordA = {
      id: "VM-526-A",
      user: null,
      email: "guest526a@example.com",
      city: "Jaipur",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      awb: "AWB526A",
      shiprocket: { awb: "AWB526A", trackingEvents: [], lastTrackingSyncAt: null }
    };
    const ordB = {
      id: "VM-526-B",
      user: custA,
      email: "custa526@vmind.in",
      city: "Delhi",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      awb: "AWB526B",
      shiprocket: { awb: "AWB526B", trackingEvents: [], lastTrackingSyncAt: null }
    };
    orderStore.set(ordA.id, ordA);
    orderStore.set(ordB.id, ordB);

    const tokA = signOrderTrackingToken(ordA);
    assert.equal(TRACKING_TOKEN_TTL_MS > 0, true);
    assert.equal(verifyOrderTrackingToken(ordA, tokA), true);
    assert.equal(verifyOrderTrackingToken(ordB, tokA), false);
    assert.equal(verifyOrderTrackingToken(ordA, "malformed"), false);
    assert.equal(verifyOrderTrackingToken(ordA, `${Date.now() + 5000}.0000`), false);
    const flipped = tokA.slice(0, -1) + (tokA.endsWith("a") ? "b" : "a");
    assert.equal(verifyOrderTrackingToken(ordA, flipped), false);
    const expiredTokA = signOrderTrackingToken(ordA, { ttlMs: 1000, nowMs: Date.now() - 5000 });
    assert.equal(verifyOrderTrackingToken(ordA, expiredTokA), false);
    const prevSecret = process.env.JWT_SECRET;
    process.env.JWT_SECRET = "rotated_new_secret_526_min_32_characters";
    assert.equal(verifyOrderTrackingToken(ordA, tokA), false);
    process.env.JWT_SECRET = prevSecret;

    // L2: Unauthenticated /track request does NOT trigger Shiprocket external sync!
    srTrackAwbCalls = 0;
    const unauthTrack = await callJson("GET", "/api/orders/track/VM-526-A");
    assert.equal(unauthTrack.status, 200);
    assert.equal(unauthTrack.body.tracking.detailsRestricted, true);
    assert.equal(srTrackAwbCalls, 0);

    // Cross-order token via HTTP is rejected -> remains restricted & zero sync
    const crossOrderTrack = await callJson("GET", "/api/orders/track/AWB526B", null, {
      "X-Tracking-Token": tokA
    });
    assert.equal(crossOrderTrack.status, 200);
    assert.equal(crossOrderTrack.body.tracking.detailsRestricted, true);
    assert.equal(crossOrderTrack.body.tracking.destination, undefined);
    assert.equal(srTrackAwbCalls, 0);

    // Expired token via HTTP stays restricted & triggers zero sync
    const expiredTrackRes = await callJson("GET", "/api/orders/track/VM-526-A", null, {
      "X-Tracking-Token": expiredTokA
    });
    assert.equal(expiredTrackRes.status, 200);
    assert.equal(expiredTrackRes.body.tracking.detailsRestricted, true);
    assert.equal(srTrackAwbCalls, 0);

    // Valid trackingToken triggers Shiprocket sync ONCE, then cooldown suppresses redundant external sync
    const authTokTrack1 = await callJson("GET", "/api/orders/track/AWB526A", null, {
      "X-Tracking-Token": tokA
    });
    assert.equal(authTokTrack1.status, 200);
    assert.equal(authTokTrack1.body.tracking.detailsRestricted, undefined);
    assert.equal(authTokTrack1.body.tracking.destination, "Jaipur");
    assert.equal(authTokTrack1.body.tracking.trackingEvents[0].location, "Jaipur Hub 99");
    assert.equal(srTrackAwbCalls, 1);

    const authTokTrack2 = await callJson("GET", "/api/orders/track/VM-526-A", null, {
      "X-Tracking-Token": tokA
    });
    assert.equal(authTokTrack2.status, 200);
    assert.equal(srTrackAwbCalls, 1);

    // Authenticated customer owner (no trackingToken) triggers sync; admin forced route forces sync even during cooldown
    const ownerTrackRes = await callJson("GET", "/api/orders/track/VM-526-B", null, {
      Authorization: `Bearer ${custAToken}`
    });
    assert.equal(ownerTrackRes.status, 200);
    assert.equal(ownerTrackRes.body.tracking.destination, "Delhi");
    assert.equal(srTrackAwbCalls, 2);

    const adminForceSync = await callJson("POST", "/api/shipping/orders/VM-526-A/track", {}, {
      Authorization: `Bearer ${adminToken}`
    });
    assert.equal(adminForceSync.status, 200);
    assert.equal(srTrackAwbCalls, 3);

    // L1: Idempotency authorization context prevents redacted guest cache from poisoning valid reconcileToken retry
    process.env.SHIPROCKET_ENABLED = "false";
    const initL1 = await callJson("POST", "/api/payments/razorpay/order", {
      firstName: "L1",
      lastName: "Guest",
      email: "l1guest@example.com",
      phone: "9333333333",
      address: "1 L1 Lane",
      city: "Jaipur",
      pincode: "302012",
      items: [{ productId: "sku-526", qty: 1 }]
    });
    assert.equal(initL1.status, 200);
    const sigL1 = crypto.createHmac("sha256", "rzp_secret_526").update("order_526_l1|pay_526_l1").digest("hex");

    const unauthIdemCall = await callJson(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: "order_526_l1",
        razorpay_payment_id: "pay_526_l1",
        razorpay_signature: sigL1
      },
      { "X-Idempotency-Key": "shared_l1_key" }
    );
    assert.equal(unauthIdemCall.status, 201);
    assert.equal(unauthIdemCall.body.order.piiRedacted, true);
    assert.equal(unauthIdemCall.body.order.email, undefined);

    const authIdemRetry = await callJson(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: "order_526_l1",
        razorpay_payment_id: "pay_526_l1",
        razorpay_signature: sigL1,
        reconcileToken: initL1.body.reconcileToken
      },
      { "X-Idempotency-Key": "shared_l1_key" }
    );
    assert.equal(authIdemRetry.status, 200);
    assert.equal(authIdemRetry.body.order.piiRedacted, undefined);
    assert.equal(authIdemRetry.body.order.email, "l1guest@example.com");

    const unauthReplay = await callJson(
      "POST",
      "/api/payments/razorpay/verify",
      {
        razorpay_order_id: "order_526_l1",
        razorpay_payment_id: "pay_526_l1",
        razorpay_signature: sigL1
      },
      { "X-Idempotency-Key": "shared_l1_key" }
    );
    assert.equal(unauthReplay.status, 201);
    assert.equal(unauthReplay.body.idempotent, true);
    assert.equal(unauthReplay.body.order.piiRedacted, true);
    assert.equal(unauthReplay.body.order.email, undefined);

    // M3: Direct Express (trust proxy === false) ignores rotating spoofed X-Forwarded-For & blocks at 30 before DB
    assert.equal(app.get("trust proxy"), false);
    let hit429 = null;
    for (let i = 0; i < 35; i += 1) {
      dbOrderFindOneCalls = 0;
      const res = await callJson("GET", "/api/orders/track/VM-526-A", null, {
        "X-Forwarded-For": `203.0.113.${10 + i}`
      });
      if (res.status === 429) {
        hit429 = { res, dbOrderFindOneCalls };
        break;
      }
      assert.equal(res.status, 200);
    }
    assert.ok(hit429, "Spoofed X-Forwarded-For rotation must still trigger 429 when trust proxy is false");
    assert.equal(hit429.dbOrderFindOneCalls, 0);
  } finally {
    User.findById = orig.userFindById;
    Order.find = orig.orderFind;
    Order.findOne = orig.orderFindOne;
    Order.findOneAndUpdate = orig.orderFindOneAndUpdate;
    Order.updateOne = orig.orderUpdateOne;
    Order.create = orig.orderCreate;
    Product.findOne = orig.prodFindOne;
    Product.findOneAndUpdate = orig.prodFindOneAndUpdate;
    Product.updateOne = orig.prodUpdateOne;
    Coupon.findOne = orig.couponFindOne;
    CheckoutIntent.create = orig.intentCreate;
    CheckoutIntent.findOne = orig.intentFindOne;
    CheckoutIntent.findOneAndUpdate = orig.intentFindOneAndUpdate;
    CheckoutIntent.updateOne = orig.intentUpdateOne;
    RollbackFailure.create = orig.rbCreate;
    global.fetch = orig.globalFetch;
    shiprocketConfig.resetTokenCache();
    _resetRazorpayFactory();
    clearIdempotencyStore();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((r) => server.close(r));
  }
});

test("Phase 5.28 Targeted Hardening — Cart SKU/Variant Fingerprint, Atomic Tracking Sync Concurrency, Strict Trust Proxy & IPv6 Rate-Limit Normalization", async () => {
  const {
    buildCheckoutFingerprint,
    persistCheckoutRecoverySession,
    reconcileHydratedCheckoutSession
  } = await import("../../frontend/src/utils/api.js");
  const Order = require("../models/Order");
  const shiprocketConfig = require("../config/shiprocket");
  const { syncOrderTrackingFromShiprocket } = require("../utils/shippingHelper");
  const {
    resolveTrustProxySetting,
    normalizeRateLimitIp,
    createRateLimiter
  } = require("../middleware/security");
  const { signOrderTrackingToken } = require("../utils/orderHelper");

  // -------------------------------------------------------------------------
  // 1. Pure helper tests: Checkout Fingerprint SKU/Variant/Order invariance
  // -------------------------------------------------------------------------
  const fpItemA = buildCheckoutFingerprint({
    items: [{ productId: "sku-01", size: "M", quantity: 1, price: 1499 }],
    total: 1499,
    subtotal: 1499,
    shippingMethod: "standard",
    discountCode: "",
    pincode: "302012"
  });
  // Swapping equal-priced SKU (sku-02 same price & qty) changes fingerprint
  const fpItemB = buildCheckoutFingerprint({
    items: [{ productId: "sku-02", size: "M", quantity: 1, price: 1499 }],
    total: 1499,
    subtotal: 1499,
    shippingMethod: "standard",
    discountCode: "",
    pincode: "302012"
  });
  // Swapping variant/size on same SKU (M -> L) changes fingerprint
  const fpSizeL = buildCheckoutFingerprint({
    items: [{ productId: "sku-01", size: "L", quantity: 1, price: 1499 }],
    total: 1499,
    subtotal: 1499,
    shippingMethod: "standard",
    discountCode: "",
    pincode: "302012"
  });
  assert.notEqual(fpItemA, fpItemB);
  assert.notEqual(fpItemA, fpSizeL);

  // Deterministic ordering across item array orderings
  const fpMulti1 = buildCheckoutFingerprint({
    items: [
      { productId: "sku-02", size: "L", quantity: 1, price: 999 },
      { productId: "sku-01", size: "M", quantity: 2, price: 500 }
    ],
    total: 1999,
    subtotal: 1999,
    pincode: "302012"
  });
  const fpMulti2 = buildCheckoutFingerprint({
    items: [
      { productId: "sku-01", size: "M", quantity: 2, price: 500 },
      { productId: "sku-02", size: "L", quantity: 1, price: 999 }
    ],
    total: 1999,
    subtotal: 1999,
    pincode: "302012"
  });
  assert.equal(fpMulti1, fpMulti2);

  // Reload with swapped equal-priced SKU invalidates stored recovery session
  const storageMap = new Map();
  const mockStorage = {
    getItem: (k) => (storageMap.has(k) ? storageMap.get(k) : null),
    setItem: (k, v) => storageMap.set(k, String(v)),
    removeItem: (k) => storageMap.delete(k)
  };
  persistCheckoutRecoverySession(
    {
      reconcileToken: "rtok_528_sku",
      razorpayOrderId: "order_528_sku",
      pricingFingerprint: fpItemA,
      pendingVerification: null
    },
    mockStorage
  );
  const invalidated = reconcileHydratedCheckoutSession({
    hydratedFingerprint: fpItemB,
    explicitStorage: mockStorage
  });
  assert.equal(invalidated.restored, false);
  assert.equal(invalidated.cleared, true);
  assert.equal(storageMap.size, 0);

  // -------------------------------------------------------------------------
  // 2. Trust Proxy strict validation & IPv6 rate-limit normalization
  // -------------------------------------------------------------------------
  assert.equal(resolveTrustProxySetting({}), false);
  assert.equal(resolveTrustProxySetting({ RENDER: "true" }), false);
  assert.equal(resolveTrustProxySetting({ TRUST_PROXY: "false" }), false);
  assert.equal(resolveTrustProxySetting({ TRUST_PROXY: "0" }), false);
  assert.equal(resolveTrustProxySetting({ TRUST_PROXY: "1" }), 1);
  assert.equal(resolveTrustProxySetting({ TRUST_PROXY: "loopback" }), "loopback");
  assert.throws(() => resolveTrustProxySetting({ TRUST_PROXY: "true" }), /TRUST_PROXY='true'/);
  assert.throws(() => resolveTrustProxySetting({ TRUST_PROXY: "yes" }), /TRUST_PROXY='true'/);
  assert.throws(() => resolveTrustProxySetting({ TRUST_PROXY: "99" }), /1\.\.5/);
  assert.throws(() => resolveTrustProxySetting({ TRUST_PROXY: "evil_string" }), /Invalid TRUST_PROXY/);

  // IPv4-mapped unwrap & IPv6 /64 prefix grouping
  assert.equal(normalizeRateLimitIp("::ffff:198.51.100.4"), "198.51.100.4");
  assert.equal(normalizeRateLimitIp("2001:db8:85a3:0:1111:2222:3333:4444"), "2001:0db8:85a3:0000::/64");
  assert.equal(normalizeRateLimitIp("2001:db8:85a3::9999"), "2001:0db8:85a3:0000::/64");

  const ipv6Limiter = createRateLimiter({ windowMs: 60000, max: 2, message: "Too many IPv6 requests" });
  const runLimitReq = (ipVal) => {
    let code = 200;
    const req = { ip: ipVal, socket: { remoteAddress: ipVal }, headers: {}, app: { get: () => 1 } };
    const res = {
      setHeader() {},
      status(c) { code = c; return this; },
      json() { return this; }
    };
    ipv6Limiter(req, res, () => {});
    return code;
  };
  assert.equal(runLimitReq("2001:db8:abcd:12::1"), 200);
  assert.equal(runLimitReq("2001:db8:abcd:12::ff99"), 200);
  assert.equal(runLimitReq("2001:db8:abcd:12::dead:beef"), 429);

  // -------------------------------------------------------------------------
  // 3. Shiprocket tracking sync concurrency & scoped update isolation
  // -------------------------------------------------------------------------
  const origOrder = {
    findOne: Order.findOne,
    findOneAndUpdate: Order.findOneAndUpdate,
    updateOne: Order.updateOne,
    globalFetch: global.fetch
  };
  const savedSrEnv = {
    SHIPROCKET_ENABLED: process.env.SHIPROCKET_ENABLED,
    SHIPROCKET_EMAIL: process.env.SHIPROCKET_EMAIL,
    SHIPROCKET_PASSWORD: process.env.SHIPROCKET_PASSWORD,
    JWT_SECRET: process.env.JWT_SECRET
  };
  process.env.SHIPROCKET_ENABLED = "true";
  process.env.SHIPROCKET_EMAIL = "sr528@vmind.in";
  process.env.SHIPROCKET_PASSWORD = "sr_pass_528";
  process.env.JWT_SECRET = "vmind_test_secret_528_min_32_characters";

  // Verify schema explicitly declares the tracking sync fields (so mongoose strict mode persists them)
  assert.ok(Order.schema.path("shiprocket.lastTrackingSyncAt"));
  assert.ok(Order.schema.path("shiprocket.trackingSyncLockKey"));
  assert.ok(Order.schema.path("shiprocket.trackingSyncExpiresAt"));

  const orders = new Map();
  let saveCalls = 0;
  let trackAwbCalls = 0;
  let failNextTrack = false;

  const wrapDoc = (o) => ({
    ...o,
    shiprocket: { ...(o.shiprocket || {}) },
    async save() {
      saveCalls += 1;
      throw new Error("syncOrderTrackingFromShiprocket must NOT call whole-doc orderDoc.save()");
    }
  });

  Order.findOne = (q) => {
    const exec = async () => {
      for (const o of orders.values()) {
        if (matchesMongoFilter(o, q)) return wrapDoc(o);
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  Order.findOneAndUpdate = async (filter, update) => {
    for (const o of orders.values()) {
      if (matchesMongoFilter(o, filter)) {
        for (const [k, v] of Object.entries(update?.$set || {})) {
          if (k.startsWith("shiprocket.")) {
            o.shiprocket = o.shiprocket || {};
            o.shiprocket[k.slice("shiprocket.".length)] = v;
          } else {
            o[k] = v;
          }
        }
        return wrapDoc(o);
      }
    }
    return null;
  };
  Order.updateOne = async (filter, update) => {
    for (const o of orders.values()) {
      if (matchesMongoFilter(o, filter)) {
        for (const [k, v] of Object.entries(update?.$set || {})) {
          if (k.startsWith("shiprocket.")) {
            o.shiprocket = o.shiprocket || {};
            o.shiprocket[k.slice("shiprocket.".length)] = v;
          } else {
            o[k] = v;
          }
        }
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };

  global.fetch = async (url) => {
    const u = String(url);
    const mk = (status, data) => ({
      ok: status >= 200 && status < 300,
      status,
      json: async () => data
    });
    if (u.endsWith("/auth/login")) return mk(200, { token: "sr_tok_528" });
    if (u.includes("/courier/track/awb/")) {
      trackAwbCalls += 1;
      await new Promise((r) => setTimeout(r, 25));
      if (failNextTrack) {
        return mk(502, { message: "Upstream Shiprocket glitch" });
      }
      return mk(200, {
        tracking_data: {
          shipment_status: 6,
          etd: "2026-12-31",
          shipment_track: [{ courier_name: "BlueDart", current_status: "In Transit" }],
          shipment_track_activities: [
            { date: "2026-12-30 11:00", status: "In Transit", activity: "Arrived", location: "Jaipur" }
          ]
        }
      });
    }
    return mk(404, {});
  };

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  const getTrack = (id, headers = {}) =>
    new Promise((resolve, reject) => {
      http
        .get({ hostname: "127.0.0.1", port, path: `/api/orders/track/${encodeURIComponent(id)}`, headers }, (res) => {
          let raw = "";
          res.on("data", (c) => { raw += c; });
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw) }));
        })
        .on("error", reject);
    });

  try {
    shiprocketConfig.resetTokenCache();
    orders.set("VM-528-CONC", {
      id: "VM-528-CONC",
      user: null,
      email: "conc528@example.com",
      city: "Jaipur",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      awb: "AWB528C",
      shiprocket: {
        orderId: 52801,
        shipmentId: 52802,
        awb: "AWB528C",
        bookingLockKey: "active-sr-booking-lock",
        lockOperation: "pickup",
        pendingOperation: "pickup",
        trackingEvents: [],
        lastTrackingSyncAt: null,
        trackingSyncLockKey: "",
        trackingSyncExpiresAt: null
      }
    });

    const tok528 = signOrderTrackingToken(orders.get("VM-528-CONC"));

    // 5 concurrent authorized cache-miss tracking requests -> ONLY 1 trackByAwb call runs, 0 save() calls, bookingLockKey untouched!
    const prevProxy528 = app.get("trust proxy");
    app.set("trust proxy", 1);
    let results;
    try {
      results = await Promise.all(
        Array.from({ length: 5 }, () =>
          getTrack("VM-528-CONC", { "X-Tracking-Token": tok528, "X-Forwarded-For": "198.51.100.77" })
        )
      );
    } finally {
      app.set("trust proxy", prevProxy528);
    }
    for (const r of results) {
      assert.equal(r.status, 200);
    }
    assert.equal(trackAwbCalls, 1);
    assert.equal(saveCalls, 0);
    assert.equal(orders.get("VM-528-CONC").shiprocket.bookingLockKey, "active-sr-booking-lock");
    assert.equal(orders.get("VM-528-CONC").shiprocket.pendingOperation, "pickup");
    assert.equal(orders.get("VM-528-CONC").shiprocket.trackingSyncLockKey, "");

    // Transient sync failure releases trackingSyncLockKey without advancing lastTrackingSyncAt
    orders.set("VM-528-ERR", {
      id: "VM-528-ERR",
      user: null,
      email: "err528@example.com",
      city: "Jaipur",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      awb: "AWB528ERR",
      shiprocket: { awb: "AWB528ERR", trackingEvents: [], lastTrackingSyncAt: null, trackingSyncLockKey: "" }
    });
    failNextTrack = true;
    await assert.rejects(() => syncOrderTrackingFromShiprocket(orders.get("VM-528-ERR")));
    assert.equal(orders.get("VM-528-ERR").shiprocket.trackingSyncLockKey, "");
    assert.equal(orders.get("VM-528-ERR").shiprocket.lastTrackingSyncAt, null);
    failNextTrack = false;
    await syncOrderTrackingFromShiprocket(orders.get("VM-528-ERR"));
    assert.equal(Boolean(orders.get("VM-528-ERR").shiprocket.lastTrackingSyncAt), true);
  } finally {
    Order.findOne = origOrder.findOne;
    Order.findOneAndUpdate = origOrder.findOneAndUpdate;
    Order.updateOne = origOrder.updateOne;
    global.fetch = origOrder.globalFetch;
    shiprocketConfig.resetTokenCache();
    for (const [k, v] of Object.entries(savedSrEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((r) => server.close(r));
  }
});

test("Phase 5.29 Audit Remediation: checkout fingerprint tuple isolation and Shiprocket stale-worker/cancellation fencing", async () => {
  const { buildCheckoutFingerprint } = await import("../../frontend/src/utils/api.js");
  const { syncOrderTrackingFromShiprocket } = require("../utils/shippingHelper");
  const shiprocketConfig = require("../config/shiprocket");
  const Order = require("../models/Order");

  // 1. Fingerprint tuple anti-collision & edge cases
  const fpColonA = buildCheckoutFingerprint({
    items: [{ productId: "sku-01:M", size: "L", quantity: 1, price: 1499 }],
    total: 1499,
    subtotal: 1499,
    cartLength: 1
  });
  const fpColonB = buildCheckoutFingerprint({
    items: [{ productId: "sku-01", size: "M:L", quantity: 1, price: 1499 }],
    total: 1499,
    subtotal: 1499,
    cartLength: 1
  });
  assert.notEqual(fpColonA, fpColonB);

  const fpZeroQty = buildCheckoutFingerprint({
    items: [{ productId: "sku-01", size: "M", quantity: 0, price: 1499 }],
    total: 0,
    subtotal: 0,
    cartLength: 1
  });
  const fpOneQty = buildCheckoutFingerprint({
    items: [{ productId: "sku-01", size: "M", quantity: 1, price: 1499 }],
    total: 0,
    subtotal: 0,
    cartLength: 1
  });
  assert.notEqual(fpZeroQty, fpOneQty);

  const fpMissingIdA = buildCheckoutFingerprint({
    items: [{ itemKey: "legacy-alpha-M", name: "Alpha Tee", size: "M", quantity: 1, price: 999 }],
    total: 999,
    subtotal: 999,
    cartLength: 1
  });
  const fpMissingIdB = buildCheckoutFingerprint({
    items: [{ itemKey: "legacy-beta-M", name: "Beta Tee", size: "M", quantity: 1, price: 999 }],
    total: 999,
    subtotal: 999,
    cartLength: 1
  });
  assert.notEqual(fpMissingIdA, fpMissingIdB);

  const fpOrder1 = buildCheckoutFingerprint({
    items: [
      { productId: "sku-02", size: "L", quantity: 1, price: 1999 },
      { productId: "sku-01", size: "S", quantity: 2, price: 999 }
    ],
    total: 3997,
    subtotal: 3997,
    cartLength: 2
  });
  const fpOrder2 = buildCheckoutFingerprint({
    items: [
      { productId: "sku-01", size: "S", quantity: 2, price: 999 },
      { productId: "sku-02", size: "L", quantity: 1, price: 1999 }
    ],
    total: 3997,
    subtotal: 3997,
    cartLength: 2
  });
  assert.equal(fpOrder1, fpOrder2);

  // 2. Shiprocket stale tracking worker fencing & cancellation protection
  const origOrder = {
    findOneAndUpdate: Order.findOneAndUpdate,
    updateOne: Order.updateOne,
    globalFetch: global.fetch
  };
  const savedSrEnv = {
    SHIPROCKET_ENABLED: process.env.SHIPROCKET_ENABLED,
    SHIPROCKET_EMAIL: process.env.SHIPROCKET_EMAIL,
    SHIPROCKET_PASSWORD: process.env.SHIPROCKET_PASSWORD
  };
  process.env.SHIPROCKET_ENABLED = "true";
  process.env.SHIPROCKET_EMAIL = "sr529@vmind.in";
  process.env.SHIPROCKET_PASSWORD = "sr_pass_529";
  shiprocketConfig.resetTokenCache();

  const orders = new Map();
  let trackRelease1 = null;
  let trackRelease2 = null;
  let trackMode = "normal";

  const applyUpdate = (o, update) => {
    for (const [k, v] of Object.entries(update?.$set || {})) {
      if (k.startsWith("shiprocket.")) {
        o.shiprocket = o.shiprocket || {};
        o.shiprocket[k.slice("shiprocket.".length)] = v;
      } else {
        o[k] = v;
      }
    }
  };

  Order.findOneAndUpdate = async (filter, update) => {
    for (const o of orders.values()) {
      if (matchesMongoFilter(o, filter)) {
        applyUpdate(o, update);
        return { ...o, shiprocket: { ...(o.shiprocket || {}) } };
      }
    }
    return null;
  };
  Order.updateOne = async (filter, update) => {
    for (const o of orders.values()) {
      if (matchesMongoFilter(o, filter)) {
        applyUpdate(o, update);
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };

  try {
    let staleRaceFirstHit = true;
    let staleErrorHit = false;
    global.fetch = async (url) => {
      const u = String(url);
      const mk = (status, data) => ({
        ok: status >= 200 && status < 300,
        status,
        json: async () => data
      });
      if (u.endsWith("/auth/login")) return mk(200, { token: "sr_tok_529" });
      if (u.includes("/courier/track/awb/")) {
        if (trackMode === "stale_race" && u.includes("AWB529STALE") && staleRaceFirstHit) {
          staleRaceFirstHit = false;
          await new Promise((res) => { trackRelease1 = res; });
          return mk(200, {
            tracking_data: {
              shipment_status: 6,
              shipment_track: [{ courier_name: "Stale Courier", current_status: "Shipped", etd: "2027-01-05" }],
              shipment_track_activities: [{ activity: "Stale event", date: "2027-01-01" }]
            }
          });
        }
        if (trackMode === "stale_error" && u.includes("AWB529ERRF")) {
          if (!staleErrorHit) {
            staleErrorHit = true;
            await new Promise((res) => { trackRelease2 = res; });
          }
          return mk(502, { message: "Delayed transient failure" });
        }
        if (trackMode === "cancel_midflight" && u.includes("AWB529MID")) {
          const ord = orders.get("VM-529-CANCEL");
          ord.shiprocket.pendingOperation = "cancel";
          ord.shiprocket.lockOperation = "order_cancel";
          return mk(200, {
            tracking_data: {
              shipment_status: 6,
              shipment_track: [{ courier_name: "Delhivery", current_status: "In Transit" }],
              shipment_track_activities: [{ activity: "In Transit", date: "2027-01-02" }]
            }
          });
        }
        return mk(200, {
          tracking_data: {
            shipment_status: 7,
            shipment_track: [{ courier_name: "Fresh Courier", current_status: "Delivered", etd: "2027-01-02" }],
            shipment_track_activities: [{ activity: "Fresh delivered", date: "2027-01-02" }]
          }
        });
      }
      return mk(404, {});
    };

    // Case A: Expired worker 1 loses lease to worker 2 -> late commit does not overwrite worker 2
    orders.set("VM-529-STALE", {
      id: "VM-529-STALE",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      awb: "AWB529STALE",
      shiprocket: { awb: "AWB529STALE", courierName: "", trackingEvents: [], lastTrackingSyncAt: null, trackingSyncLockKey: "" }
    });
    trackMode = "stale_race";
    const w1 = syncOrderTrackingFromShiprocket(
      { ...orders.get("VM-529-STALE"), shiprocket: { ...orders.get("VM-529-STALE").shiprocket } },
      { force: true }
    );
    while (!trackRelease1) await new Promise((r) => setTimeout(r, 5));
    // Simulate lease expiry while worker 1 is stalled
    orders.get("VM-529-STALE").shiprocket.trackingSyncExpiresAt = new Date(Date.now() - 1000);
    // Worker 2 acquires lock and finishes first
    const w2Res = await syncOrderTrackingFromShiprocket(
      { ...orders.get("VM-529-STALE"), shiprocket: { ...orders.get("VM-529-STALE").shiprocket } },
      { force: true }
    );
    assert.equal(w2Res.shipmentStatus, "Delivered");
    assert.equal(orders.get("VM-529-STALE").shiprocket.courierName, "Fresh Courier");
    // Now worker 1 resumes and tries to commit stale data
    trackRelease1();
    const w1Res = await w1;
    assert.deepEqual(w1Res, { skipped: true, reason: "concurrent_terminal_or_lease_lost" });
    assert.equal(orders.get("VM-529-STALE").shiprocket.courierName, "Fresh Courier");
    assert.equal(orders.get("VM-529-STALE").status, "Delivered");
    assert.equal(orders.get("VM-529-STALE").shiprocket.trackingSyncLockKey, "");

    // Case B: Worker 2 expires -> Worker 3 takes active lock -> Worker 2 fails and must NOT clear Worker 3 lock
    orders.set("VM-529-ERRFENCE", {
      id: "VM-529-ERRFENCE",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      awb: "AWB529ERRF",
      shiprocket: { awb: "AWB529ERRF", trackingEvents: [], lastTrackingSyncAt: null, trackingSyncLockKey: "" }
    });
    trackMode = "stale_error";
    const wErr = syncOrderTrackingFromShiprocket(orders.get("VM-529-ERRFENCE"), { force: true });
    while (!trackRelease2) await new Promise((r) => setTimeout(r, 5));
    orders.get("VM-529-ERRFENCE").shiprocket.trackingSyncLockKey = "newer-worker-lock";
    orders.get("VM-529-ERRFENCE").shiprocket.trackingSyncExpiresAt = new Date(Date.now() + 60000);
    trackRelease2();
    await assert.rejects(() => wErr);
    assert.equal(orders.get("VM-529-ERRFENCE").shiprocket.trackingSyncLockKey, "newer-worker-lock");

    // Case C: Pre-check skips when order cancellation lock is active
    const cancelSkip = await syncOrderTrackingFromShiprocket({
      id: "VM-529-PRE-CANCEL",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      awb: "AWB529C1",
      shiprocket: { awb: "AWB529C1", pendingOperation: "cancel", lockOperation: "order_cancel" }
    }, { force: true });
    assert.deepEqual(cancelSkip, { skipped: true, reason: "cancellation_in_progress" });

    // Case D: Mid-flight cancellation claim blocks tracking commit from promoting order to Shipped
    orders.set("VM-529-CANCEL", {
      id: "VM-529-CANCEL",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      awb: "AWB529MID",
      shiprocket: { awb: "AWB529MID", courierName: "", trackingEvents: [], lastTrackingSyncAt: null, trackingSyncLockKey: "" }
    });
    trackMode = "cancel_midflight";
    const midRes = await syncOrderTrackingFromShiprocket(orders.get("VM-529-CANCEL"), { force: true });
    assert.deepEqual(midRes, { skipped: true, reason: "concurrent_terminal_or_lease_lost" });
    assert.equal(orders.get("VM-529-CANCEL").status, "Processing");
  } finally {
    Order.findOneAndUpdate = origOrder.findOneAndUpdate;
    Order.updateOne = origOrder.updateOne;
    global.fetch = origOrder.globalFetch;
    shiprocketConfig.resetTokenCache();
    for (const [k, v] of Object.entries(savedSrEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
});

test("Phase 5.30 Audit Remediation: trackByAwb auth-retry bound, active-worker overlap fencing, and Cancelled webhook guards", async () => {
  const http = require("node:http");
  const Order = require("../models/Order");
  const shiprocketConfig = require("../config/shiprocket");
  const {
    TRACKING_SYNC_LOCK_MS,
    applyTrackingUpdateToOrder,
    syncOrderTrackingFromShiprocket
  } = require("../utils/shippingHelper");
  const { buildCheckoutFingerprint } = await import("../../frontend/src/utils/api.js");

  // 1. Lease duration exceeds worst-case 75s/90s trackByAwb runtime
  assert.ok(TRACKING_SYNC_LOCK_MS >= 105 * 1000, `Expected TRACKING_SYNC_LOCK_MS >= 105000, got ${TRACKING_SYNC_LOCK_MS}`);

  // 2. Fingerprint distinguishes same-name missing-ID items via distinct slug
  const fpSlugA = buildCheckoutFingerprint({
    items: [{ slug: "heavyweight-tee-onyx", name: "Heavyweight Tee", size: "M", quantity: 1, price: 1499 }],
    total: 1499,
    subtotal: 1499,
    cartLength: 1
  });
  const fpSlugB = buildCheckoutFingerprint({
    items: [{ slug: "heavyweight-tee-ivory", name: "Heavyweight Tee", size: "M", quantity: 1, price: 1499 }],
    total: 1499,
    subtotal: 1499,
    cartLength: 1
  });
  assert.notEqual(fpSlugA, fpSlugB);

  // 3. applyTrackingUpdateToOrder never overwrites Cancelled or in-flight cancel state
  const cancelledMemOrder = {
    id: "VM-530-MEM-CANCEL",
    status: "Cancelled",
    shipmentStatus: "Cancelled",
    shiprocket: { courierName: "" }
  };
  applyTrackingUpdateToOrder(cancelledMemOrder, {
    shipmentStatus: "Delivered",
    courierName: "BlueDart"
  });
  assert.equal(cancelledMemOrder.status, "Cancelled");
  assert.equal(cancelledMemOrder.shipmentStatus, "Cancelled");

  const savedSrEnv = {
    SHIPROCKET_ENABLED: process.env.SHIPROCKET_ENABLED,
    SHIPROCKET_EMAIL: process.env.SHIPROCKET_EMAIL,
    SHIPROCKET_PASSWORD: process.env.SHIPROCKET_PASSWORD,
    SHIPROCKET_WEBHOOK_TOKEN: process.env.SHIPROCKET_WEBHOOK_TOKEN
  };
  process.env.SHIPROCKET_ENABLED = "true";
  process.env.SHIPROCKET_EMAIL = "sr530@vmind.in";
  process.env.SHIPROCKET_PASSWORD = "sr_pass_530";
  process.env.SHIPROCKET_WEBHOOK_TOKEN = "sr_wh_530_secret";
  shiprocketConfig.resetTokenCache();

  const orig = {
    findOne: Order.findOne,
    findOneAndUpdate: Order.findOneAndUpdate,
    updateOne: Order.updateOne,
    globalFetch: global.fetch
  };

  const orders = new Map();
  let loginCalls = 0;
  let trackAttempt = 0;
  let w1Release = null;
  let w2Release = null;

  const applySet = (doc, update) => {
    for (const [k, v] of Object.entries(update?.$set || {})) {
      if (k.startsWith("shiprocket.")) {
        doc.shiprocket = doc.shiprocket || {};
        doc.shiprocket[k.slice("shiprocket.".length)] = v;
      } else {
        doc[k] = v;
      }
    }
    for (const [k, spec] of Object.entries(update?.$push || {})) {
      const each = Array.isArray(spec?.$each) ? spec.$each : [spec];
      if (k.startsWith("shiprocket.")) {
        doc.shiprocket = doc.shiprocket || {};
        const field = k.slice("shiprocket.".length);
        const cur = Array.isArray(doc.shiprocket[field]) ? doc.shiprocket[field] : [];
        let nextArr = [...cur, ...each];
        if (typeof spec?.$slice === "number" && spec.$slice < 0) nextArr = nextArr.slice(spec.$slice);
        doc.shiprocket[field] = nextArr;
      }
    }
  };

  let flipToCancelledBeforeAtomic = false;
  Order.findOne = (q) => {
    const exec = async () => {
      for (const o of orders.values()) {
        if (matchesMongoFilter(o, q)) {
          const snapshot = { ...o, shiprocket: { ...(o.shiprocket || {}) } };
          if (flipToCancelledBeforeAtomic && o.id === "VM-530-WH-RACE") {
            o.status = "Cancelled";
            o.shipmentStatus = "Cancelled";
          }
          return snapshot;
        }
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  Order.findOneAndUpdate = async (filter, update) => {
    for (const o of orders.values()) {
      if (matchesMongoFilter(o, filter)) {
        applySet(o, update);
        return { ...o, shiprocket: { ...(o.shiprocket || {}) } };
      }
    }
    return null;
  };
  Order.updateOne = async (filter, update) => {
    for (const o of orders.values()) {
      if (matchesMongoFilter(o, filter)) {
        applySet(o, update);
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };

  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();

  const postWebhook = (payload) =>
    new Promise((resolve, reject) => {
      const body = JSON.stringify(payload);
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: "/api/shipping/webhook",
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(body),
            "x-api-key": "sr_wh_530_secret"
          }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => (raw += c));
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw || "{}") }));
        }
      );
      req.on("error", reject);
      req.write(body);
      req.end();
    });

  try {
    // 4. Verify 401 refresh + transient GET retry does NOT perform a 3rd redundant /auth/login
    global.fetch = async (url) => {
      const u = String(url);
      const mk = (s, d) => ({ ok: s >= 200 && s < 300, status: s, json: async () => d });
      if (u.endsWith("/auth/login")) {
        loginCalls += 1;
        return mk(200, { token: `sr_tok_530_${loginCalls}` });
      }
      if (u.includes("AWB530AUTHRETRY")) {
        trackAttempt += 1;
        if (trackAttempt === 1) return mk(401, { message: "Expired token" });
        if (trackAttempt === 2) return mk(502, { message: "Transient upstream timeout/502" });
        return mk(200, {
          tracking_data: {
            shipment_status: 6,
            shipment_track: [{ courier_name: "BlueDart", current_status: "In Transit" }],
            shipment_track_activities: [{ activity: "In Transit", date: "2027-01-03" }]
          }
        });
      }
      if (u.includes("AWB530OVERLAP")) {
        if (!w1Release) {
          await new Promise((res) => { w1Release = res; });
          return mk(200, {
            tracking_data: {
              shipment_status: 6,
              shipment_track: [{ courier_name: "Expired Stale", current_status: "In Transit" }],
              shipment_track_activities: [{ activity: "Expired event", date: "2027-01-01" }]
            }
          });
        }
        await new Promise((res) => { w2Release = res; });
        return mk(200, {
          tracking_data: {
            shipment_status: 7,
            shipment_track: [{ courier_name: "Active Winner", current_status: "Delivered" }],
            shipment_track_activities: [{ activity: "Winner event", date: "2027-01-04" }]
          }
        });
      }
      return mk(404, {});
    };

    const retryTrackRes = await shiprocketConfig.trackByAwb("AWB530AUTHRETRY");
    assert.equal(retryTrackRes.shipmentStatus, "In Transit");
    // Initial login (1) + 401 refresh login (1) = 2 total (NOT 3 on transient GET retry)
    assert.equal(loginCalls, 2);

    // 5. Active overlap race: W1 expires -> W2 still holds active key2 -> W1 tries to commit mid-flight -> rejected cleanly -> W2 commits
    orders.set("VM-530-OVERLAP", {
      id: "VM-530-OVERLAP",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      awb: "AWB530OVERLAP",
      shiprocket: { awb: "AWB530OVERLAP", courierName: "", trackingEvents: [], lastTrackingSyncAt: null, trackingSyncLockKey: "" }
    });
    const w1Promise = syncOrderTrackingFromShiprocket(orders.get("VM-530-OVERLAP"), { force: true });
    while (!w1Release) await new Promise((r) => setTimeout(r, 5));
    const key1 = orders.get("VM-530-OVERLAP").shiprocket.trackingSyncLockKey;
    assert.ok(key1);
    orders.get("VM-530-OVERLAP").shiprocket.trackingSyncExpiresAt = new Date(Date.now() - 1000);

    const w2Promise = syncOrderTrackingFromShiprocket({ ...orders.get("VM-530-OVERLAP") }, { force: true });
    while (!w2Release) await new Promise((r) => setTimeout(r, 5));
    const key2 = orders.get("VM-530-OVERLAP").shiprocket.trackingSyncLockKey;
    assert.notEqual(key2, key1);

    // Release expired W1 while W2 is still in flight holding key2
    w1Release();
    const w1Result = await w1Promise;
    assert.deepEqual(w1Result, { skipped: true, reason: "concurrent_terminal_or_lease_lost" });
    assert.equal(orders.get("VM-530-OVERLAP").shiprocket.trackingSyncLockKey, key2);
    assert.equal(orders.get("VM-530-OVERLAP").status, "Processing");

    // Now W2 finishes and commits
    w2Release();
    const w2Result = await w2Promise;
    assert.equal(w2Result.shipmentStatus, "Delivered");
    assert.equal(orders.get("VM-530-OVERLAP").shiprocket.courierName, "Active Winner");
    assert.equal(orders.get("VM-530-OVERLAP").shiprocket.trackingSyncLockKey, "");

    // 6. Shiprocket webhook cancellation & terminal-status guards
    orders.set("VM-530-WH-CANCELLED", {
      id: "VM-530-WH-CANCELLED",
      status: "Cancelled",
      shipmentStatus: "Cancelled",
      awb: "AWB530WH1",
      shiprocket: { awb: "AWB530WH1", processedWebhookKeys: [] }
    });
    const whCancelled = await postWebhook({ awb: "AWB530WH1", current_status: "Delivered", current_status_id: 7 });
    assert.equal(whCancelled.status, 200);
    assert.equal(whCancelled.body.ignored, true);
    assert.equal(whCancelled.body.reason, "terminal_cancelled");
    assert.equal(orders.get("VM-530-WH-CANCELLED").status, "Cancelled");

    orders.set("VM-530-WH-LOCK", {
      id: "VM-530-WH-LOCK",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      awb: "AWB530WH2",
      shiprocket: { awb: "AWB530WH2", pendingOperation: "cancel", lockOperation: "order_cancel", processedWebhookKeys: [] }
    });
    const whLocked = await postWebhook({ awb: "AWB530WH2", current_status: "In Transit", current_status_id: 6 });
    assert.equal(whLocked.status, 200);
    assert.equal(whLocked.body.ignored, true);
    assert.equal(whLocked.body.reason, "cancellation_in_progress");
    assert.equal(orders.get("VM-530-WH-LOCK").status, "Processing");

    orders.set("VM-530-WH-RACE", {
      id: "VM-530-WH-RACE",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      awb: "AWB530WH3",
      shiprocket: { awb: "AWB530WH3", processedWebhookKeys: [] }
    });
    flipToCancelledBeforeAtomic = true;
    const whRace = await postWebhook({ awb: "AWB530WH3", current_status: "Delivered", current_status_id: 7 });
    assert.equal(whRace.status, 200);
    assert.equal(whRace.body.ignored, true);
    assert.equal(whRace.body.reason, "concurrent_terminal_or_cancellation");
    assert.equal(orders.get("VM-530-WH-RACE").status, "Cancelled");
  } finally {
    Order.findOne = orig.findOne;
    Order.findOneAndUpdate = orig.findOneAndUpdate;
    Order.updateOne = orig.updateOne;
    global.fetch = orig.globalFetch;
    shiprocketConfig.resetTokenCache();
    for (const [k, v] of Object.entries(savedSrEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((r) => server.close(r));
  }
});

test("Phase 5.31 Concurrency Audit: monotonic status, concurrent duplicate/out-of-order webhooks, tracking+webhook race, and cancelled booking guards", async () => {
  const http = require("node:http");
  const mongoose = require("mongoose");
  const Order = require("../models/Order");
  const User = require("../models/User");
  const shiprocketConfig = require("../config/shiprocket");
  const {
    shouldApplyShipmentStatusUpdate,
    getRegressionBlockingStatuses,
    applyTrackingUpdateToOrder,
    acquireShiprocketLock,
    syncOrderTrackingFromShiprocket
  } = require("../utils/shippingHelper");

  // 1. Pure monotonic rules
  assert.equal(shouldApplyShipmentStatusUpdate("AWB Assigned", "In Transit"), true);
  assert.equal(shouldApplyShipmentStatusUpdate("Out for Delivery", "In Transit"), false);
  assert.equal(shouldApplyShipmentStatusUpdate("Delivered", "In Transit"), false);
  assert.equal(shouldApplyShipmentStatusUpdate("Delivered", "Out for Delivery"), false);
  assert.equal(shouldApplyShipmentStatusUpdate("Cancelled", "Delivered"), false);
  assert.ok(getRegressionBlockingStatuses("In Transit").includes("Out for Delivery"));
  assert.ok(getRegressionBlockingStatuses("In Transit").includes("Delivered"));
  assert.ok(getRegressionBlockingStatuses("In Transit").includes("Cancelled"));

  const ofdMem = {
    id: "VM-531-MEM",
    status: "Shipped",
    shipmentStatus: "Out for Delivery",
    shiprocket: { courierName: "Delhivery" }
  };
  applyTrackingUpdateToOrder(ofdMem, { shipmentStatus: "In Transit", courierName: "Older" });
  assert.equal(ofdMem.shipmentStatus, "Out for Delivery");
  assert.equal(ofdMem.shiprocket.courierName, "Delhivery");

  const savedEnv = {
    SHIPROCKET_ENABLED: process.env.SHIPROCKET_ENABLED,
    SHIPROCKET_EMAIL: process.env.SHIPROCKET_EMAIL,
    SHIPROCKET_PASSWORD: process.env.SHIPROCKET_PASSWORD,
    SHIPROCKET_WEBHOOK_TOKEN: process.env.SHIPROCKET_WEBHOOK_TOKEN,
    JWT_SECRET: process.env.JWT_SECRET
  };
  process.env.SHIPROCKET_ENABLED = "true";
  process.env.SHIPROCKET_EMAIL = "sr531@vmind.in";
  process.env.SHIPROCKET_PASSWORD = "sr_pass_531";
  process.env.SHIPROCKET_WEBHOOK_TOKEN = "sr_wh_531_secret";
  process.env.JWT_SECRET = "vmind_test_secret_531_min_32_characters";
  shiprocketConfig.resetTokenCache();

  const orig = {
    findOne: Order.findOne,
    findOneAndUpdate: Order.findOneAndUpdate,
    updateOne: Order.updateOne,
    userFindById: User.findById,
    globalFetch: global.fetch
  };

  const orders = new Map();
  let trackRelease = null;

  const applySet = (doc, update) => {
    for (const [k, v] of Object.entries(update?.$set || {})) {
      if (k.startsWith("shiprocket.")) {
        doc.shiprocket = doc.shiprocket || {};
        doc.shiprocket[k.slice("shiprocket.".length)] = v;
      } else {
        doc[k] = v;
      }
    }
    for (const [k, spec] of Object.entries(update?.$push || {})) {
      const each = Array.isArray(spec?.$each) ? spec.$each : [spec];
      if (k.startsWith("shiprocket.")) {
        doc.shiprocket = doc.shiprocket || {};
        const field = k.slice("shiprocket.".length);
        const cur = Array.isArray(doc.shiprocket[field]) ? doc.shiprocket[field] : [];
        let nextArr = [...cur, ...each];
        if (typeof spec?.$slice === "number" && spec.$slice < 0) nextArr = nextArr.slice(spec.$slice);
        doc.shiprocket[field] = nextArr;
      }
    }
  };

  Order.findOne = (q) => {
    const exec = async () => {
      for (const o of orders.values()) {
        if (matchesMongoFilter(o, q)) {
          return { ...o, shiprocket: { ...(o.shiprocket || {}) } };
        }
      }
      return null;
    };
    const p = exec();
    return { lean: () => p, then: (res, rej) => p.then(res, rej) };
  };
  Order.findOneAndUpdate = async (filter, update) => {
    for (const o of orders.values()) {
      if (matchesMongoFilter(o, filter)) {
        applySet(o, update);
        return { ...o, shiprocket: { ...(o.shiprocket || {}) } };
      }
    }
    return null;
  };
  Order.updateOne = async (filter, update) => {
    for (const o of orders.values()) {
      if (matchesMongoFilter(o, filter)) {
        applySet(o, update);
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };

  const adminId531 = new mongoose.Types.ObjectId().toString();
  User.findById = (id) => ({
    lean: async () =>
      String(id) === adminId531
        ? { _id: adminId531, email: "admin531@vmind.in", role: "admin" }
        : null
  });
  const adminToken = signToken(
    { _id: adminId531, email: "admin531@vmind.in", role: "admin" },
    "1h"
  );
  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();

  const callLocal = (method, urlPath, payload = {}, headers = {}) =>
    new Promise((resolve, reject) => {
      const body = JSON.stringify(payload);
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: urlPath,
          method,
          headers: {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(body),
            ...headers
          }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => (raw += c));
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw || "{}") }));
        }
      );
      req.on("error", reject);
      req.write(body);
      req.end();
    });

  try {
    global.fetch = async (url) => {
      const u = String(url);
      const mk = (s, d) => ({ ok: s >= 200 && s < 300, status: s, json: async () => d });
      if (u.endsWith("/auth/login")) return mk(200, { token: "sr_tok_531" });
      if (u.includes("AWB531RACE")) {
        await new Promise((res) => { trackRelease = res; });
        return mk(200, {
          tracking_data: {
            shipment_status: 6,
            shipment_track: [{ courier_name: "BlueDart", current_status: "In Transit" }],
            shipment_track_activities: [{ activity: "Stale In Transit", date: "2027-01-01" }]
          }
        });
      }
      return mk(500, { message: "Should not call external Shiprocket for cancelled order" });
    };

    // 2. Cancelled booking lock & routes reject before calling Shiprocket
    orders.set("VM-531-CANCELLED", {
      id: "VM-531-CANCELLED",
      status: "Cancelled",
      shipmentStatus: "Cancelled",
      awb: "AWB531C",
      shiprocket: { orderId: 7711, shipmentId: 8811, awb: "" }
    });
    assert.equal(await acquireShiprocketLock("VM-531-CANCELLED", "assign_awb"), null);
    for (const ep of ["assign-awb", "pickup", "label", "manifest"]) {
      const r = await callLocal(
        "POST",
        `/api/shipping/orders/VM-531-CANCELLED/${ep}`,
        {},
        { Authorization: `Bearer ${adminToken}` }
      );
      assert.equal(r.status, 400, `Expected 400 on /${ep} for Cancelled order`);
    }

    // 3. Concurrent duplicate webhook deliveries: only 1 mutates, 2nd returns duplicate:true cleanly
    orders.set("VM-531-DUPWH", {
      id: "VM-531-DUPWH",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      awb: "AWB531DUP",
      shiprocket: { awb: "AWB531DUP", processedWebhookKeys: [] }
    });
    const dupPayload = {
      awb: "AWB531DUP",
      current_status: "Out For Delivery",
      current_status_id: 17,
      current_timestamp: "2027-01-05 10:00:00",
      courier_name: "Delhivery"
    };
    const [wh1, wh2] = await Promise.all([
      callLocal("POST", "/api/shipping/webhook", dupPayload, { "x-api-key": "sr_wh_531_secret" }),
      callLocal("POST", "/api/shipping/webhook", dupPayload, { "x-api-key": "sr_wh_531_secret" })
    ]);
    assert.equal(wh1.status, 200);
    assert.equal(wh2.status, 200);
    assert.equal([Boolean(wh1.body.duplicate), Boolean(wh2.body.duplicate)].filter(Boolean).length, 1);
    assert.equal(orders.get("VM-531-DUPWH").shiprocket.processedWebhookKeys.length, 1);
    assert.equal(orders.get("VM-531-DUPWH").shipmentStatus, "Out for Delivery");

    // 4. Out-of-order delayed webhook ("In Transit") cannot regress "Out for Delivery" or "Delivered"
    const oldWh = await callLocal(
      "POST",
      "/api/shipping/webhook",
      {
        awb: "AWB531DUP",
        current_status: "In Transit",
        current_status_id: 6,
        current_timestamp: "2027-01-03 08:00:00",
        courier_name: "Old Courier"
      },
      { "x-api-key": "sr_wh_531_secret" }
    );
    assert.equal(oldWh.status, 200);
    assert.equal(oldWh.body.ignored, true);
    assert.equal(oldWh.body.reason, "stale_status_regression");
    assert.equal(orders.get("VM-531-DUPWH").shipmentStatus, "Out for Delivery");
    assert.equal(orders.get("VM-531-DUPWH").shiprocket.courierName, "Delhivery");

    // 5. Scenario 10: Tracking worker ("In Transit") + Webhook ("Delivered") concurrency race
    orders.set("VM-531-RACE10", {
      id: "VM-531-RACE10",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      awb: "AWB531RACE",
      shiprocket: {
        awb: "AWB531RACE",
        courierName: "",
        trackingEvents: [],
        lastTrackingSyncAt: null,
        trackingSyncLockKey: "",
        processedWebhookKeys: []
      }
    });
    const trkPromise = syncOrderTrackingFromShiprocket(
      { ...orders.get("VM-531-RACE10"), shiprocket: { ...orders.get("VM-531-RACE10").shiprocket } },
      { force: true }
    );
    while (!trackRelease) await new Promise((r) => setTimeout(r, 5));

    // Webhook commits Delivered while tracking call is still in flight
    const delivWh = await callLocal(
      "POST",
      "/api/shipping/webhook",
      {
        awb: "AWB531RACE",
        current_status: "Delivered",
        current_status_id: 7,
        current_timestamp: "2027-01-06 16:00:00",
        courier_name: "Winner Express",
        scans: [{ date: "2027-01-06", status: "Delivered", activity: "Delivered to buyer" }]
      },
      { "x-api-key": "sr_wh_531_secret" }
    );
    assert.equal(delivWh.status, 200);
    assert.equal(delivWh.body.shipmentStatus, "Delivered");

    // Now stale In Transit tracking worker resumes & attempts commit
    trackRelease();
    const trkRes = await trkPromise;
    assert.deepEqual(trkRes, { skipped: true, reason: "concurrent_terminal_or_lease_lost" });
    assert.equal(orders.get("VM-531-RACE10").status, "Delivered");
    assert.equal(orders.get("VM-531-RACE10").shipmentStatus, "Delivered");
    assert.equal(orders.get("VM-531-RACE10").shiprocket.courierName, "Winner Express");
    assert.equal(orders.get("VM-531-RACE10").shiprocket.trackingEvents[0].activity, "Delivered to buyer");
    assert.equal(orders.get("VM-531-RACE10").shiprocket.trackingSyncLockKey, "");
  } finally {
    Order.findOne = orig.findOne;
    Order.findOneAndUpdate = orig.findOneAndUpdate;
    Order.updateOne = orig.updateOne;
    User.findById = orig.userFindById;
    global.fetch = orig.globalFetch;
    shiprocketConfig.resetTokenCache();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((r) => server.close(r));
  }
});

test("Phase 5.32 Webhook Deduplication Atomicity & Admin Status Override Safety", async () => {
  const http = require("node:http");
  const mongoose = require("mongoose");
  const Order = require("../models/Order");
  const Product = require("../models/Product");
  const User = require("../models/User");
  const shiprocketConfig = require("../config/shiprocket");
  const { syncOrderTrackingFromShiprocket } = require("../utils/shippingHelper");

  const savedEnv = {
    SHIPROCKET_ENABLED: process.env.SHIPROCKET_ENABLED,
    SHIPROCKET_EMAIL: process.env.SHIPROCKET_EMAIL,
    SHIPROCKET_PASSWORD: process.env.SHIPROCKET_PASSWORD,
    SHIPROCKET_WEBHOOK_TOKEN: process.env.SHIPROCKET_WEBHOOK_TOKEN,
    JWT_SECRET: process.env.JWT_SECRET
  };
  process.env.SHIPROCKET_ENABLED = "true";
  process.env.SHIPROCKET_EMAIL = "sr532@vmind.in";
  process.env.SHIPROCKET_PASSWORD = "sr_pass_532";
  process.env.SHIPROCKET_WEBHOOK_TOKEN = "sr_wh_532_secret";
  process.env.JWT_SECRET = "vmind_test_secret_532_min_32_characters";
  shiprocketConfig.resetTokenCache();

  const orig = {
    findOne: Order.findOne,
    findOneAndUpdate: Order.findOneAndUpdate,
    updateOne: Order.updateOne,
    prodUpdateOne: Product.updateOne,
    userFindById: User.findById,
    globalFetch: global.fetch
  };

  const orders = new Map();
  const prodStock = new Map([["sku-532", 4]]);
  let pauseWebhookAfterFindOne = false;
  let releaseBothFindOnes = null;
  let pausedReaders = 0;
  let trackRelease = null;

  const applyMutation = (doc, update) => {
    for (const [k, v] of Object.entries(update?.$set || {})) {
      if (k.startsWith("shiprocket.")) {
        doc.shiprocket = doc.shiprocket || {};
        doc.shiprocket[k.slice("shiprocket.".length)] = v;
      } else {
        doc[k] = v;
      }
    }
    for (const [k, spec] of Object.entries(update?.$push || {})) {
      const each = Array.isArray(spec?.$each) ? spec.$each : [spec];
      if (k.startsWith("shiprocket.")) {
        doc.shiprocket = doc.shiprocket || {};
        const field = k.slice("shiprocket.".length);
        const cur = Array.isArray(doc.shiprocket[field]) ? doc.shiprocket[field] : [];
        let nextArr = [...cur, ...each];
        if (typeof spec?.$slice === "number" && spec.$slice < 0) nextArr = nextArr.slice(spec.$slice);
        doc.shiprocket[field] = nextArr;
      }
    }
  };

  const cloneDoc = (o) => ({
    ...o,
    shiprocket: {
      ...(o.shiprocket || {}),
      processedWebhookKeys: Array.isArray(o.shiprocket?.processedWebhookKeys)
        ? [...o.shiprocket.processedWebhookKeys]
        : []
    },
    toObject() {
      return cloneDoc(this);
    }
  });

  Order.findOne = (q) => {
    const exec = async () => {
      let found = null;
      for (const o of orders.values()) {
        if (matchesMongoFilter(o, q)) {
          found = cloneDoc(o);
          break;
        }
      }
      if (found && pauseWebhookAfterFindOne && found.id === "VM-532-DISTINCT") {
        pausedReaders += 1;
        if (pausedReaders < 2) {
          await new Promise((res) => { releaseBothFindOnes = res; });
        } else if (releaseBothFindOnes) {
          releaseBothFindOnes();
          releaseBothFindOnes = null;
        }
      }
      return found;
    };
    const p = exec();
    return {
      lean: async () => p,
      then: (res, rej) => p.then(res, rej)
    };
  };
  Order.findOneAndUpdate = (filter, update) => {
    const exec = async () => {
      for (const o of orders.values()) {
        if (matchesMongoFilter(o, filter)) {
          applyMutation(o, update);
          return cloneDoc(o);
        }
      }
      return null;
    };
    const p = exec();
    return {
      lean: async () => p,
      then: (res, rej) => p.then(res, rej)
    };
  };
  Order.updateOne = async (filter, update) => {
    for (const o of orders.values()) {
      if (matchesMongoFilter(o, filter)) {
        applyMutation(o, update);
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };
  Product.updateOne = async (filter, update) => {
    if (filter.id && prodStock.has(filter.id) && update?.$inc?.stock) {
      prodStock.set(filter.id, prodStock.get(filter.id) + update.$inc.stock);
      return { matchedCount: 1, modifiedCount: 1 };
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };

  const adminId532 = new mongoose.Types.ObjectId().toString();
  User.findById = (id) => ({
    lean: async () =>
      String(id) === adminId532
        ? { _id: adminId532, email: "admin532@vmind.in", role: "admin" }
        : null
  });
  const adminToken = signToken(
    { _id: adminId532, email: "admin532@vmind.in", role: "admin" },
    "1h"
  );

  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();

  const callLocal = (method, urlPath, payload = {}, headers = {}) =>
    new Promise((resolve, reject) => {
      const body = JSON.stringify(payload);
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: urlPath,
          method,
          headers: {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(body),
            ...headers
          }
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => (raw += c));
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw || "{}") }));
        }
      );
      req.on("error", reject);
      req.write(body);
      req.end();
    });

  try {
    global.fetch = async (url) => {
      const u = String(url);
      const mk = (s, d) => ({ ok: s >= 200 && s < 300, status: s, json: async () => d });
      if (u.endsWith("/auth/login")) return mk(200, { token: "sr_tok_532" });
      if (u.includes("AWB532TRK")) {
        await new Promise((res) => { trackRelease = res; });
        return mk(200, {
          tracking_data: {
            shipment_status: 6,
            shipment_track: [{ courier_name: "Stale Courier", current_status: "In Transit" }],
            shipment_track_activities: [{ activity: "In Transit", date: "2027-01-01" }]
          }
        });
      }
      if (u.endsWith("/orders/cancel")) return mk(200, { message: "Cancelled" });
      return mk(200, { tracking_data: { shipment_status: 6, shipment_track: [], shipment_track_activities: [] } });
    };

    // 1. Concurrent DISTINCT webhooks both retain their deduplication keys (no $set overwrite loss)
    orders.set("VM-532-DISTINCT", {
      id: "VM-532-DISTINCT",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      awb: "AWB532DIST",
      shiprocket: {
        awb: "AWB532DIST",
        processedWebhookKeys: Array.from({ length: 49 }, (_, i) => `old_key_${i}`)
      }
    });
    pauseWebhookAfterFindOne = true;
    const [whDist1, whDist2] = await Promise.all([
      callLocal(
        "POST",
        "/api/shipping/webhook",
        { awb: "AWB532DIST", current_status: "Pickup Scheduled", current_status_id: 3, current_timestamp: "2027-02-01T10:00:00Z" },
        { "x-api-key": "sr_wh_532_secret" }
      ),
      callLocal(
        "POST",
        "/api/shipping/webhook",
        { awb: "AWB532DIST", current_status: "In Transit", current_status_id: 6, current_timestamp: "2027-02-01T11:00:00Z" },
        { "x-api-key": "sr_wh_532_secret" }
      )
    ]);
    pauseWebhookAfterFindOne = false;
    assert.equal(whDist1.status, 200);
    assert.equal(whDist2.status, 200);
    const savedKeys = orders.get("VM-532-DISTINCT").shiprocket.processedWebhookKeys;
    // Bounded at <= 50 entries via $slice: -50, and BOTH new event keys are preserved (dropping only 1 oldest key)
    assert.equal(savedKeys.length, 50);
    assert.equal(savedKeys.includes("old_key_0"), false);
    assert.equal(savedKeys.includes("old_key_1"), true);

    // Replaying BOTH distinct webhooks must report duplicate: true for both!
    const rep1 = await callLocal(
      "POST",
      "/api/shipping/webhook",
      { awb: "AWB532DIST", current_status: "Pickup Scheduled", current_status_id: 3, current_timestamp: "2027-02-01T10:00:00Z" },
      { "x-api-key": "sr_wh_532_secret" }
    );
    const rep2 = await callLocal(
      "POST",
      "/api/shipping/webhook",
      { awb: "AWB532DIST", current_status: "In Transit", current_status_id: 6, current_timestamp: "2027-02-01T11:00:00Z" },
      { "x-api-key": "sr_wh_532_secret" }
    );
    assert.equal(rep1.body.duplicate, true);
    assert.equal(rep2.body.duplicate, true);

    // 2. Admin manual Delivered vs in-flight tracking + post-override sync + delayed webhook
    orders.set("VM-532-DELIV", {
      id: "VM-532-DELIV",
      status: "Shipped",
      shipmentStatus: "AWB Assigned",
      awb: "AWB532TRK",
      shiprocket: { awb: "AWB532TRK", trackingEvents: [], trackingSyncLockKey: "", processedWebhookKeys: [] }
    });
    const inFlightTrack = syncOrderTrackingFromShiprocket(cloneDoc(orders.get("VM-532-DELIV")), { force: true });
    while (!trackRelease) await new Promise((r) => setTimeout(r, 5));
    assert.ok(orders.get("VM-532-DELIV").shiprocket.trackingSyncLockKey);

    const adminDeliv = await callLocal(
      "PATCH",
      "/api/orders/VM-532-DELIV/status",
      { status: "Delivered" },
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(adminDeliv.status, 200);
    assert.equal(adminDeliv.body.order.status, "Delivered");
    assert.equal(orders.get("VM-532-DELIV").shiprocket.trackingSyncLockKey, "");

    // In-flight tracking worker resumes -> rejected cleanly
    trackRelease();
    const lateTrackRes = await inFlightTrack;
    assert.deepEqual(lateTrackRes, { skipped: true, reason: "concurrent_terminal_or_lease_lost" });
    assert.equal(orders.get("VM-532-DELIV").status, "Delivered");
    assert.equal(orders.get("VM-532-DELIV").shipmentStatus, "AWB Assigned");

    // Forced post-override sync skips terminal Delivered order
    const forcedAfterDeliv = await syncOrderTrackingFromShiprocket(cloneDoc(orders.get("VM-532-DELIV")), { force: true });
    assert.deepEqual(forcedAfterDeliv, { skipped: true, reason: "terminal_status" });

    // Delayed In Transit webhook ignores terminal Delivered order
    const whAfterDeliv = await callLocal(
      "POST",
      "/api/shipping/webhook",
      { awb: "AWB532TRK", current_status: "In Transit", current_status_id: 6 },
      { "x-api-key": "sr_wh_532_secret" }
    );
    assert.equal(whAfterDeliv.status, 200);
    assert.equal(whAfterDeliv.body.ignored, true);
    assert.equal(whAfterDeliv.body.reason, "terminal_delivered");

    // 3. Admin Delivered/Shipped blocked while cancellation lock/reconciliation active (409)
    orders.set("VM-532-CANBLOCK", {
      id: "VM-532-CANBLOCK",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      cancellationState: "cancel_pending_provider",
      shiprocket: { pendingOperation: "cancel", lockOperation: "order_cancel" }
    });
    const blockedDeliv = await callLocal(
      "PATCH",
      "/api/orders/VM-532-CANBLOCK/status",
      { status: "Delivered" },
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(blockedDeliv.status, 409);

    // 4. Admin Cancelled vs webhook & tracking
    orders.set("VM-532-ADMINCAN", {
      id: "VM-532-ADMINCAN",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      awb: "AWB532ACAN",
      paymentStatus: "Paid",
      items: [{ productId: "sku-532", name: "Test Tee", size: "M", qty: 1, price: 999 }],
      shiprocket: { awb: "AWB532ACAN", processedWebhookKeys: [] }
    });
    const adminCan = await callLocal(
      "PATCH",
      "/api/orders/VM-532-ADMINCAN/status",
      { status: "Cancelled" },
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(adminCan.status, 200);
    assert.equal(adminCan.body.order.status, "Cancelled");
    const whAfterCan = await callLocal(
      "POST",
      "/api/shipping/webhook",
      { awb: "AWB532ACAN", current_status: "Delivered", current_status_id: 7 },
      { "x-api-key": "sr_wh_532_secret" }
    );
    assert.equal(whAfterCan.body.ignored, true);
    assert.equal(whAfterCan.body.reason, "terminal_cancelled");
    const trkAfterCan = await syncOrderTrackingFromShiprocket(cloneDoc(orders.get("VM-532-ADMINCAN")), { force: true });
    assert.deepEqual(trkAfterCan, { skipped: true, reason: "terminal_status" });
  } finally {
    Order.findOne = orig.findOne;
    Order.findOneAndUpdate = orig.findOneAndUpdate;
    Order.updateOne = orig.updateOne;
    Product.updateOne = orig.prodUpdateOne;
    User.findById = orig.userFindById;
    global.fetch = orig.globalFetch;
    shiprocketConfig.resetTokenCache();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((r) => server.close(r));
  }
});

test("Phase 5.34 Remediation: Delivered booking guards, admin lease conflict, tracking precedence, webhook consistency, and cross-instance label/manifest locks", async () => {
  const http = require("node:http");
  const mongoose = require("mongoose");
  const Order = require("../models/Order");
  const User = require("../models/User");
  const shiprocketConfig = require("../config/shiprocket");
  const { acquireShiprocketLock } = require("../utils/shippingHelper");

  const savedEnv = {
    SHIPROCKET_ENABLED: process.env.SHIPROCKET_ENABLED,
    SHIPROCKET_EMAIL: process.env.SHIPROCKET_EMAIL,
    SHIPROCKET_PASSWORD: process.env.SHIPROCKET_PASSWORD,
    SHIPROCKET_WEBHOOK_TOKEN: process.env.SHIPROCKET_WEBHOOK_TOKEN,
    JWT_SECRET: process.env.JWT_SECRET
  };
  process.env.SHIPROCKET_ENABLED = "true";
  process.env.SHIPROCKET_EMAIL = "sr534@vmind.in";
  process.env.SHIPROCKET_PASSWORD = "sr_pass_534";
  process.env.SHIPROCKET_WEBHOOK_TOKEN = "sr_wh_534_secret";
  process.env.JWT_SECRET = "vmind_test_secret_534_min_32_characters";
  shiprocketConfig.resetTokenCache();

  const orig = {
    findOne: Order.findOne,
    findOneAndUpdate: Order.findOneAndUpdate,
    updateOne: Order.updateOne,
    userFindById: User.findById,
    globalFetch: global.fetch
  };

  const orders = new Map();
  let externalProviderCalls = 0;
  let labelCalls = 0;
  let manifestCalls = 0;
  let labelRelease = null;
  let manifestRelease = null;
  let failLabelTimeout = false;
  let failManifestTimeout = false;
  let raceDeliverOnLock = false;

  const applyMutation = (doc, update) => {
    for (const [k, v] of Object.entries(update?.$set || {})) {
      if (k.startsWith("shiprocket.")) {
        doc.shiprocket = doc.shiprocket || {};
        doc.shiprocket[k.slice("shiprocket.".length)] = v;
      } else {
        doc[k] = v;
      }
    }
    for (const [k, spec] of Object.entries(update?.$push || {})) {
      const each = Array.isArray(spec?.$each) ? spec.$each : [spec];
      if (k.startsWith("shiprocket.")) {
        doc.shiprocket = doc.shiprocket || {};
        const field = k.slice("shiprocket.".length);
        const cur = Array.isArray(doc.shiprocket[field]) ? doc.shiprocket[field] : [];
        let nextArr = [...cur, ...each];
        if (typeof spec?.$slice === "number" && spec.$slice < 0) nextArr = nextArr.slice(spec.$slice);
        doc.shiprocket[field] = nextArr;
      }
    }
  };

  const cloneDoc = (o) => ({
    ...o,
    shiprocket: {
      ...(o.shiprocket || {}),
      processedWebhookKeys: Array.isArray(o.shiprocket?.processedWebhookKeys)
        ? [...o.shiprocket.processedWebhookKeys]
        : [],
      trackingEvents: Array.isArray(o.shiprocket?.trackingEvents)
        ? [...o.shiprocket.trackingEvents]
        : []
    },
    toObject() {
      return cloneDoc(this);
    }
  });

  Order.findOne = (q) => {
    const exec = async () => {
      for (const o of orders.values()) {
        if (matchesMongoFilter(o, q)) {
          const snap = cloneDoc(o);
          if (raceDeliverOnLock && o.id === "VM-534-RACE-DELIV") {
            o.status = "Delivered";
          }
          return snap;
        }
      }
      return null;
    };
    const p = exec();
    return { lean: async () => p, then: (res, rej) => p.then(res, rej) };
  };
  Order.findOneAndUpdate = (filter, update) => {
    const exec = async () => {
      for (const o of orders.values()) {
        if (matchesMongoFilter(o, filter)) {
          applyMutation(o, update);
          return cloneDoc(o);
        }
      }
      return null;
    };
    const p = exec();
    return { lean: async () => p, then: (res, rej) => p.then(res, rej) };
  };
  Order.updateOne = async (filter, update) => {
    for (const o of orders.values()) {
      if (matchesMongoFilter(o, filter)) {
        applyMutation(o, update);
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };

  const adminId534 = new mongoose.Types.ObjectId().toString();
  User.findById = (id) => ({
    lean: async () =>
      String(id) === adminId534 ? { _id: adminId534, email: "admin534@vmind.in", role: "admin" } : null
  });
  const adminToken = signToken({ _id: adminId534, email: "admin534@vmind.in", role: "admin" }, "1h");

  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();

  const callLocal = (method, urlPath, payload = null, headers = {}) =>
    new Promise((resolve, reject) => {
      const body = payload !== null ? JSON.stringify(payload) : null;
      const reqHeaders = { ...headers };
      if (body !== null) {
        reqHeaders["Content-Type"] = "application/json";
        reqHeaders["Content-Length"] = Buffer.byteLength(body);
      }
      const req = http.request({ hostname: "127.0.0.1", port, path: urlPath, method, headers: reqHeaders }, (res) => {
        let raw = "";
        res.on("data", (c) => (raw += c));
        res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(raw || "{}") }));
      });
      req.on("error", reject);
      if (body !== null) req.write(body);
      req.end();
    });

  try {
    global.fetch = async (url) => {
      const u = String(url);
      const mk = (s, d) => ({ ok: s >= 200 && s < 300, status: s, json: async () => d });
      if (u.endsWith("/auth/login")) return mk(200, { token: "sr_tok_534" });
      externalProviderCalls += 1;
      if (u.endsWith("/courier/generate/label")) {
        labelCalls += 1;
        if (labelRelease === "pause") {
          await new Promise((res) => { labelRelease = res; });
        }
        if (failLabelTimeout) {
          const err = new Error("aborted");
          err.name = "AbortError";
          throw err;
        }
        return mk(200, { label_url: `https://sr.mock/label-${labelCalls}.pdf`, label_created: true });
      }
      if (u.endsWith("/manifests/generate")) {
        manifestCalls += 1;
        if (manifestRelease === "pause") {
          await new Promise((res) => { manifestRelease = res; });
        }
        if (failManifestTimeout) {
          const err = new Error("aborted");
          err.name = "AbortError";
          throw err;
        }
        return mk(200, { manifest_url: `https://sr.mock/manifest-${manifestCalls}.pdf`, status: 1 });
      }
      return mk(500, { message: "Unexpected provider call" });
    };

    // 1. All five booking endpoints reject Delivered orders even if shipmentStatus is non-Delivered
    orders.set("VM-534-DELIV-CREATE", {
      id: "VM-534-DELIV-CREATE",
      status: "Delivered",
      shipmentStatus: "Not Created",
      paymentStatus: "Paid",
      shiprocket: { bookingLockKey: "" }
    });
    orders.set("VM-534-DELIV-AWB", {
      id: "VM-534-DELIV-AWB",
      status: "Delivered",
      shipmentStatus: "Created",
      paymentStatus: "Paid",
      shiprocket: { orderId: 4001, shipmentId: 5001, awb: "" }
    });
    orders.set("VM-534-DELIV-BOOKED", {
      id: "VM-534-DELIV-BOOKED",
      status: "Delivered",
      shipmentStatus: "AWB Assigned",
      awb: "AWB534D",
      paymentStatus: "Paid",
      shiprocket: { orderId: 4002, shipmentId: 5002, awb: "AWB534D" }
    });
    assert.equal(
      (await callLocal("POST", "/api/shipping/orders/VM-534-DELIV-CREATE/create", {}, { Authorization: `Bearer ${adminToken}` })).status,
      400
    );
    assert.equal(
      (await callLocal("POST", "/api/shipping/orders/VM-534-DELIV-AWB/assign-awb", {}, { Authorization: `Bearer ${adminToken}` })).status,
      400
    );
    for (const ep of ["pickup", "label", "manifest"]) {
      assert.equal(
        (await callLocal("POST", `/api/shipping/orders/VM-534-DELIV-BOOKED/${ep}`, {}, { Authorization: `Bearer ${adminToken}` })).status,
        400
      );
    }
    assert.equal(externalProviderCalls, 0);

    // 2 & 3. acquireShiprocketLock refuses Delivered orders & atomic filter catches concurrent Delivered race
    assert.equal(await acquireShiprocketLock("VM-534-DELIV-BOOKED", "assign_awb"), null);
    orders.set("VM-534-RACE-DELIV", {
      id: "VM-534-RACE-DELIV",
      status: "Processing",
      shipmentStatus: "Created",
      shiprocket: { bookingLockKey: "" }
    });
    raceDeliverOnLock = true;
    assert.equal(await acquireShiprocketLock("VM-534-RACE-DELIV", "create"), null);
    raceDeliverOnLock = false;

    // 4 & 5 & 6 & 7. Admin Shipped/Delivered conflicts with active create/pickup locks, allows expired locks cleanly, and preserves cancel protection
    const futureExpiry = new Date(Date.now() + 60 * 1000);
    const pastExpiry = new Date(Date.now() - 60 * 1000);

    orders.set("VM-534-ACT-CREATE", {
      id: "VM-534-ACT-CREATE",
      status: "Processing",
      shipmentStatus: "Not Created",
      shiprocket: { bookingLockKey: "create-live-1", lockOperation: "create", lockExpiresAt: futureExpiry }
    });
    assert.equal(
      (await callLocal("PATCH", "/api/orders/VM-534-ACT-CREATE/status", { status: "Shipped" }, { Authorization: `Bearer ${adminToken}` })).status,
      409
    );

    orders.set("VM-534-ACT-PICKUP", {
      id: "VM-534-ACT-PICKUP",
      status: "Shipped",
      shipmentStatus: "AWB Assigned",
      shiprocket: { bookingLockKey: "pickup-live-1", lockOperation: "pickup", lockExpiresAt: futureExpiry }
    });
    assert.equal(
      (await callLocal("PATCH", "/api/orders/VM-534-ACT-PICKUP/status", { status: "Delivered" }, { Authorization: `Bearer ${adminToken}` })).status,
      409
    );

    orders.set("VM-534-EXP-LOCK", {
      id: "VM-534-EXP-LOCK",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      shiprocket: { bookingLockKey: "stale-pickup-1", lockOperation: "pickup", lockExpiresAt: pastExpiry }
    });
    const expAdminOk = await callLocal(
      "PATCH",
      "/api/orders/VM-534-EXP-LOCK/status",
      { status: "Delivered" },
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(expAdminOk.status, 200);
    assert.equal(expAdminOk.body.order.status, "Delivered");
    // Does not clobber bookingLockKey shortcut
    assert.equal(orders.get("VM-534-EXP-LOCK").shiprocket.bookingLockKey, "stale-pickup-1");

    orders.set("VM-534-CAN-LOCK", {
      id: "VM-534-CAN-LOCK",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      cancellationState: "cancel_pending_provider",
      shiprocket: { bookingLockKey: "order_cancel-1", lockOperation: "order_cancel", pendingOperation: "cancel", lockExpiresAt: futureExpiry }
    });
    assert.equal(
      (await callLocal("PATCH", "/api/orders/VM-534-CAN-LOCK/status", { status: "Delivered" }, { Authorization: `Bearer ${adminToken}` })).status,
      409
    );

    // 8 & 9. Customer tracking terminal display precedence (manual Delivered vs courier-confirmed vs Cancelled)
    const prevTrust534 = app.get("trust proxy");
    app.set("trust proxy", 1);
    const trackHeaders = { "X-Forwarded-For": "198.51.100.234" };
    let manualTrack;
    let confTrack;
    let canTrack;
    try {
      orders.set("VM-534-TRK-MANUAL", {
        id: "VM-534-TRK-MANUAL",
        status: "Delivered",
        shipmentStatus: "AWB Assigned",
        awb: "AWB534TM",
        estimatedDelivery: "2027-01-10",
        shiprocket: { awb: "AWB534TM", courierName: "Delhivery" }
      });
      manualTrack = await callLocal("GET", "/api/orders/track/VM-534-TRK-MANUAL", null, trackHeaders);

      orders.set("VM-534-TRK-CONFIRMED", {
        id: "VM-534-TRK-CONFIRMED",
        status: "Delivered",
        shipmentStatus: "Delivered",
        awb: "AWB534TC",
        shiprocket: { awb: "AWB534TC", courierName: "BlueDart" }
      });
      confTrack = await callLocal("GET", "/api/orders/track/VM-534-TRK-CONFIRMED", null, trackHeaders);

      orders.set("VM-534-TRK-CANCEL", {
        id: "VM-534-TRK-CANCEL",
        status: "Cancelled",
        shipmentStatus: "AWB Assigned",
        awb: "AWB534TCAN",
        shiprocket: { awb: "AWB534TCAN", courierName: "BlueDart" }
      });
      canTrack = await callLocal("GET", "/api/orders/track/VM-534-TRK-CANCEL", null, trackHeaders);
    } finally {
      app.set("trust proxy", prevTrust534);
    }
    assert.equal(manualTrack.status, 200);
    assert.equal(manualTrack.body.tracking.status, "Delivered (Completed by Store)");
    assert.equal(manualTrack.body.tracking.rawStatus, "Delivered");
    assert.equal(manualTrack.body.tracking.shipmentStatus, "AWB Assigned");
    assert.equal(manualTrack.body.tracking.courierName, "Delhivery");
    assert.equal(manualTrack.body.tracking.estimatedDelivery, "Delivered");
    assert.equal(confTrack.status, 200);
    assert.equal(confTrack.body.tracking.status, "Delivered (BlueDart)");
    assert.equal(canTrack.status, 200);
    assert.equal(canTrack.body.tracking.status, "Order Cancelled");
    assert.equal(canTrack.body.tracking.rawStatus, "Cancelled");

    // 10, 11, 12. Webhook identifier matching, single identifier, and conflicting identifiers
    orders.set("VM-534-WH-A", {
      id: "VM-534-WH-A",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      awb: "AWB534WHA",
      shiprocket: { orderId: 91011, awb: "AWB534WHA", processedWebhookKeys: [] }
    });
    orders.set("VM-534-WH-B", {
      id: "VM-534-WH-B",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      awb: "AWB534WHB",
      shiprocket: { orderId: 91012, awb: "AWB534WHB", processedWebhookKeys: [] }
    });

    // Matching multiple identifiers succeeds
    const whMatchAll = await callLocal(
      "POST",
      "/api/shipping/webhook",
      { awb: "AWB534WHA", sr_order_id: 91011, order_id: "VM-534-WH-A", current_status: "Pickup Scheduled", current_status_id: 3 },
      { "x-api-key": "sr_wh_534_secret" }
    );
    assert.equal(whMatchAll.status, 200);
    assert.equal(whMatchAll.body.shipmentStatus, "Pickup Scheduled");

    // Single supported identifier (sr_order_id only) succeeds
    const whSingle = await callLocal(
      "POST",
      "/api/shipping/webhook",
      { sr_order_id: 91012, current_status: "In Transit", current_status_id: 6 },
      { "x-api-key": "sr_wh_534_secret" }
    );
    assert.equal(whSingle.status, 200);
    assert.equal(orders.get("VM-534-WH-B").shipmentStatus, "In Transit");

    // Conflicting identifiers (Order A AWB + Order B order_id) mutates NEITHER order
    const whConflictCross = await callLocal(
      "POST",
      "/api/shipping/webhook",
      { awb: "AWB534WHA", order_id: "VM-534-WH-B", current_status: "Delivered", current_status_id: 7 },
      { "x-api-key": "sr_wh_534_secret" }
    );
    assert.equal(whConflictCross.status, 200);
    assert.equal(whConflictCross.body.ignored, true);
    assert.equal(whConflictCross.body.reason, "conflicting_order_identifiers");
    assert.equal(orders.get("VM-534-WH-A").shipmentStatus, "Pickup Scheduled");
    assert.equal(orders.get("VM-534-WH-B").shipmentStatus, "In Transit");

    // Conflicting non-matching secondary field (Order A AWB + unknown mismatched sr_order_id) ignored safely
    const whConflictMismatch = await callLocal(
      "POST",
      "/api/shipping/webhook",
      { awb: "AWB534WHA", sr_order_id: 999999, current_status: "Delivered", current_status_id: 7 },
      { "x-api-key": "sr_wh_534_secret" }
    );
    assert.equal(whConflictMismatch.body.ignored, true);
    assert.equal(whConflictMismatch.body.reason, "conflicting_order_identifiers");
    assert.equal(orders.get("VM-534-WH-A").shipmentStatus, "Pickup Scheduled");

    // 13 & 14. Concurrent /label & /manifest requests cannot both acquire DB lease (cross-instance exclusion)
    orders.set("VM-534-LBL-CONC", {
      id: "VM-534-LBL-CONC",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      shiprocket: { orderId: 92001, shipmentId: 93001, bookingLockKey: "" }
    });
    labelCalls = 0;
    labelRelease = "pause";
    const lblP1 = callLocal("POST", "/api/shipping/orders/VM-534-LBL-CONC/label", {}, { Authorization: `Bearer ${adminToken}` });
    while (labelRelease === "pause" || typeof labelRelease !== "function") await new Promise((r) => setTimeout(r, 5));
    const lblP2 = await callLocal("POST", "/api/shipping/orders/VM-534-LBL-CONC/label", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(lblP2.status, 409);
    assert.equal(labelCalls, 1);
    labelRelease();
    const lbl1 = await lblP1;
    assert.equal(lbl1.status, 200);
    assert.equal(lbl1.body.labelUrl, "https://sr.mock/label-1.pdf");

    orders.set("VM-534-MAN-CONC", {
      id: "VM-534-MAN-CONC",
      status: "Processing",
      shipmentStatus: "Pickup Scheduled",
      shiprocket: { orderId: 92002, shipmentId: 93002, bookingLockKey: "" }
    });
    manifestCalls = 0;
    manifestRelease = "pause";
    const manP1 = callLocal("POST", "/api/shipping/orders/VM-534-MAN-CONC/manifest", {}, { Authorization: `Bearer ${adminToken}` });
    while (manifestRelease === "pause" || typeof manifestRelease !== "function") await new Promise((r) => setTimeout(r, 5));
    const manP2 = await callLocal("POST", "/api/shipping/orders/VM-534-MAN-CONC/manifest", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(manP2.status, 409);
    assert.equal(manifestCalls, 1);
    manifestRelease();
    const man1 = await manP1;
    assert.equal(man1.status, 200);
    assert.equal(man1.body.manifestUrl, "https://sr.mock/manifest-1.pdf");

    // 15. Stale /label and /manifest worker losing lease cannot commit or release newer lock
    orders.set("VM-534-LBL-STALE", {
      id: "VM-534-LBL-STALE",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      shiprocket: { orderId: 92003, shipmentId: 93003, bookingLockKey: "" }
    });
    labelRelease = "pause";
    const staleLblP = callLocal("POST", "/api/shipping/orders/VM-534-LBL-STALE/label", {}, { Authorization: `Bearer ${adminToken}` });
    while (labelRelease === "pause" || typeof labelRelease !== "function") await new Promise((r) => setTimeout(r, 5));
    orders.get("VM-534-LBL-STALE").shiprocket.bookingLockKey = "newer-label-owner";
    orders.get("VM-534-LBL-STALE").shiprocket.labelUrl = "https://sr.mock/newer-label.pdf";
    labelRelease();
    const staleLblRes = await staleLblP;
    assert.equal(staleLblRes.status, 409);
    assert.equal(orders.get("VM-534-LBL-STALE").shiprocket.bookingLockKey, "newer-label-owner");
    assert.equal(orders.get("VM-534-LBL-STALE").shiprocket.labelUrl, "https://sr.mock/newer-label.pdf");

    // 16. Ambiguous provider timeout on /label & /manifest refuses blind retry without forceRegenerate
    orders.set("VM-534-LBL-TMO", {
      id: "VM-534-LBL-TMO",
      status: "Processing",
      shipmentStatus: "AWB Assigned",
      shiprocket: { orderId: 92004, shipmentId: 93004, bookingLockKey: "" }
    });
    labelCalls = 0;
    labelRelease = null;
    failLabelTimeout = true;
    const lblTmo = await callLocal("POST", "/api/shipping/orders/VM-534-LBL-TMO/label", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(lblTmo.status, 504);
    assert.equal(lblTmo.body.recoverable, true);
    assert.equal(labelCalls, 1);
    assert.equal(orders.get("VM-534-LBL-TMO").shiprocket.operationState, "ambiguous_timeout");
    assert.equal(orders.get("VM-534-LBL-TMO").shiprocket.pendingOperation, "label");

    failLabelTimeout = false;
    const blindRetryLbl = await callLocal("POST", "/api/shipping/orders/VM-534-LBL-TMO/label", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(blindRetryLbl.status, 409);
    assert.equal(blindRetryLbl.body.ambiguousPendingOperation, "label");
    assert.equal(labelCalls, 1);

    const explicitForceLbl = await callLocal(
      "POST",
      "/api/shipping/orders/VM-534-LBL-TMO/label",
      { forceRegenerate: true },
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(explicitForceLbl.status, 200);
    assert.equal(labelCalls, 2);

    orders.set("VM-534-MAN-TMO", {
      id: "VM-534-MAN-TMO",
      status: "Processing",
      shipmentStatus: "Pickup Scheduled",
      shiprocket: { orderId: 92005, shipmentId: 93005, bookingLockKey: "" }
    });
    manifestCalls = 0;
    manifestRelease = null;
    failManifestTimeout = true;
    const manTmo = await callLocal("POST", "/api/shipping/orders/VM-534-MAN-TMO/manifest", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(manTmo.status, 504);
    assert.equal(manifestCalls, 1);
    failManifestTimeout = false;
    const blindRetryMan = await callLocal("POST", "/api/shipping/orders/VM-534-MAN-TMO/manifest", {}, { Authorization: `Bearer ${adminToken}` });
    assert.equal(blindRetryMan.status, 409);
    assert.equal(blindRetryMan.body.ambiguousPendingOperation, "manifest");
    assert.equal(manifestCalls, 1);
    const explicitForceMan = await callLocal(
      "POST",
      "/api/shipping/orders/VM-534-MAN-TMO/manifest",
      { forceRegenerate: true },
      { Authorization: `Bearer ${adminToken}` }
    );
    assert.equal(explicitForceMan.status, 200);
    assert.equal(manifestCalls, 2);
  } finally {
    Order.findOne = orig.findOne;
    Order.findOneAndUpdate = orig.findOneAndUpdate;
    Order.updateOne = orig.updateOne;
    User.findById = orig.userFindById;
    global.fetch = orig.globalFetch;
    shiprocketConfig.resetTokenCache();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise((r) => server.close(r));
  }
});

test("36. Phase 5.17: GET /api/auth/me recent orders preserve terminal Delivered and Cancelled status precedence", async () => {
  const Order = require("../models/Order");
  const User = require("../models/User");

  const origOrderFind = Order.find;
  const origUserFindById = User.findById;

  const customerId = "507f1f77bcf86cd799439099";
  const customerDoc = {
    _id: customerId,
    name: "Precedence Customer",
    email: "precedence@example.com",
    role: "customer",
    wishlist: [],
    addresses: []
  };

  let capturedFilter = null;
  const seededOrders = [
    {
      id: "VM-517-DELIV-STORE",
      user: customerId,
      date: "2026-12-30",
      total: 4200,
      status: "Delivered",
      shipmentStatus: "AWB Assigned",
      shiprocket: { courierName: "Delhivery" },
      awb: "AWB517S",
      items: [{ name: "Sculpted Blazer", qty: 1, price: 4200 }]
    },
    {
      id: "VM-517-DELIV-COURIER",
      user: customerId,
      date: "2026-12-29",
      total: 3100,
      status: "Delivered",
      shipmentStatus: "Delivered",
      shiprocket: { courierName: "BlueDart" },
      awb: "AWB517C",
      items: [{ name: "Draped Trouser", qty: 1, price: 3100 }]
    },
    {
      id: "VM-517-CANCELLED",
      user: customerId,
      date: "2026-12-28",
      total: 2500,
      status: "Cancelled",
      shipmentStatus: "AWB Assigned",
      shiprocket: { courierName: "Delhivery" },
      awb: "AWB517X",
      items: [{ name: "Silk Shirt", qty: 1, price: 2500 }]
    },
    {
      id: "VM-517-SHIPPED-FALLBACK",
      user: customerId,
      date: "2026-12-27",
      total: 1800,
      status: "Shipped",
      shipmentStatus: "Not Created",
      awb: "AWB517F",
      items: [{ name: "Linen Vest", qty: 1, price: 1800 }]
    },
    {
      id: "VM-517-PROC-SHIPMENT",
      user: customerId,
      date: "2026-12-26",
      total: 2900,
      status: "Processing",
      shipmentStatus: "In Transit",
      shiprocket: { courierName: "XpressBees" },
      awb: "AWB517P",
      items: [{ name: "Tailored Coat", qty: 1, price: 2900 }]
    }
  ];

  const server = await new Promise((resolve) => {
    const s = http.createServer(app);
    s.listen(0, "127.0.0.1", () => resolve(s));
  });

  try {
    User.findById = () => ({
      lean: async () => customerDoc
    });

    Order.find = (filter) => {
      capturedFilter = filter;
      return {
        sort: () => ({
          limit: () => ({
            lean: async () => seededOrders
          })
        })
      };
    };

    const port = server.address().port;
    const token = signToken(customerDoc);

    const res = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: "/api/auth/me",
          method: "GET",
          headers: { Authorization: `Bearer ${token}` }
        },
        (r) => {
          let raw = "";
          r.on("data", (chunk) => {
            raw += chunk;
          });
          r.on("end", () => {
            resolve({ status: r.statusCode, body: JSON.parse(raw) });
          });
        }
      );
      req.on("error", reject);
      req.end();
    });

    assert.equal(res.status, 200);
    assert.deepEqual(capturedFilter, { user: customerId });
    const orders = res.body.user.recentOrders;
    assert.equal(orders.length, 5);

    const byId = Object.fromEntries(orders.map((o) => [o.id, o]));
    assert.equal(byId["VM-517-DELIV-STORE"].status, "Delivered (Completed by Store)");
    assert.equal(byId["VM-517-DELIV-STORE"].rawStatus, "Delivered");
    assert.equal(byId["VM-517-DELIV-STORE"].shipmentStatus, "AWB Assigned");

    assert.equal(byId["VM-517-DELIV-COURIER"].status, "Delivered (BlueDart)");
    assert.equal(byId["VM-517-DELIV-COURIER"].rawStatus, "Delivered");

    assert.equal(byId["VM-517-CANCELLED"].status, "Order Cancelled");
    assert.equal(byId["VM-517-CANCELLED"].rawStatus, "Cancelled");
    assert.equal(byId["VM-517-CANCELLED"].shipmentStatus, "AWB Assigned");

    assert.equal(byId["VM-517-SHIPPED-FALLBACK"].status, "In Transit (AWB517F)");
    assert.equal(byId["VM-517-PROC-SHIPMENT"].status, "In Transit (XpressBees)");
  } finally {
    Order.find = origOrderFind;
    User.findById = origUserFindById;
    await new Promise((r) => server.close(r));
  }
});

test("37. Production hardening: exact vmind_fashion DB guard, DISABLE_SEED=true startup, no prod demo seed, and bootstrap-admin", async () => {
  const { validateStartupEnvironment } = require("../config/db");
  const { bootstrapProductionAdmin, hasCliPasswordArgument } = require("../scripts/bootstrap-admin");
  const { ensureDatabaseSeeded } = require("../seed");
  const User = require("../models/User");
  const Product = require("../models/Product");
  const Coupon = require("../models/Coupon");
  const Order = require("../models/Order");
  const Review = require("../models/Review");
  const StoreConfig = require("../models/StoreConfig");

  // 1. resolveMongoConfig exact vmind_fashion enforcement in production
  const validProd = resolveMongoConfig({
    DB_ENV: "production",
    MONGO_URI: "mongodb+srv://u:p@cluster.example.net/vmind_fashion?retryWrites=true"
  });
  assert.equal(validProd.configuredDbName, "vmind_fashion");

  for (const badUri of [
    "mongodb+srv://u:p@cluster.example.net/?retryWrites=true",
    "mongodb+srv://u:p@cluster.example.net/vmind_fashion_prod?retryWrites=true",
    "mongodb+srv://u:p@cluster.example.net/vmind_fashion_staging?retryWrites=true",
    "mongodb+srv://u:p@cluster.example.net/boss_mobile?retryWrites=true"
  ]) {
    assert.throws(
      () => resolveMongoConfig({ DB_ENV: "production", MONGO_URI: badUri }),
      /must target the exact database "vmind_fashion"/
    );
  }

  // Staging still works and rejects vmind_fashion
  const validStaging = resolveMongoConfig({
    DB_ENV: "staging",
    MONGO_URI_STAGING: "mongodb+srv://u:p@cluster.example.net/vmind_fashion_staging?retryWrites=true"
  });
  assert.equal(validStaging.configuredDbName, "vmind_fashion_staging");

  // 2. Startup validation requires NODE_ENV=production and DISABLE_SEED=true when DB_ENV=production
  assert.throws(
    () =>
      validateStartupEnvironment({
        DB_ENV: "production",
        NODE_ENV: "production",
        JWT_SECRET: "vmind_test_secret_min_32_characters_long_2026"
      }),
    /requires DISABLE_SEED=true/
  );
  const okProdStartup = validateStartupEnvironment({
    DB_ENV: "production",
    NODE_ENV: "production",
    DISABLE_SEED: "true",
    JWT_SECRET: "vmind_test_secret_min_32_characters_long_2026"
  });
  assert.equal(okProdStartup.isProduction, true);

  // Staging does not require DISABLE_SEED=true
  const okStagingStartup = validateStartupEnvironment({
    DB_ENV: "staging",
    NODE_ENV: "production",
    JWT_SECRET: "vmind_test_secret_min_32_characters_long_2026"
  });
  assert.equal(okStagingStartup.dbEnv, "staging");

  // 3. startServer skips seedDatabase in production regardless of mock
  let prodSeedCalled = false;
  await app.startServer({
    env: {
      NODE_ENV: "production",
      DB_ENV: "production",
      DISABLE_SEED: "true",
      JWT_SECRET: "vmind_test_secret_min_32_characters_long_2026"
    },
    validateStartup: validateStartupEnvironment,
    connect: async () => ({}),
    ensureOrderIndexes: async () => ({ status: "ready" }),
    seedDatabase: async () => {
      prodSeedCalled = true;
    },
    listen: async () => ({ close: () => {} }),
    exitOnFailure: false
  });
  assert.equal(prodSeedCalled, false);

  // 4. ensureDatabaseSeeded never creates demo products/coupons/orders/reviews in production
  const orig = {
    userFindOne: User.findOne,
    userCreate: User.create,
    prodCount: Product.countDocuments,
    couponCount: Coupon.countDocuments,
    orderCount: Order.countDocuments,
    reviewCount: Review.countDocuments,
    cfgFindOne: StoreConfig.findOne
  };
  const savedEnv = {
    NODE_ENV: process.env.NODE_ENV,
    DB_ENV: process.env.DB_ENV,
    DISABLE_SEED: process.env.DISABLE_SEED,
    ADMIN_SEED_PASSWORD: process.env.ADMIN_SEED_PASSWORD
  };
  try {
    let demoSeedTouched = false;
    User.findOne = async () => ({ _id: "existing-admin", role: "admin" });
    User.create = async () => ({});
    Product.countDocuments = async () => {
      demoSeedTouched = true;
      return 0;
    };
    Coupon.countDocuments = async () => {
      demoSeedTouched = true;
      return 0;
    };
    Order.countDocuments = async () => {
      demoSeedTouched = true;
      return 0;
    };
    Review.countDocuments = async () => {
      demoSeedTouched = true;
      return 0;
    };
    StoreConfig.findOne = async () => {
      demoSeedTouched = true;
      return null;
    };

    process.env.NODE_ENV = "production";
    process.env.DB_ENV = "production";
    delete process.env.DISABLE_SEED;
    process.env.ADMIN_SEED_PASSWORD = "Strong_Prod_Admin_Pass_2026!";

    const seedRes = await ensureDatabaseSeeded();
    assert.equal(seedRes.skippedDemoData, true);
    assert.equal(demoSeedTouched, false);
  } finally {
    User.findOne = orig.userFindOne;
    User.create = orig.userCreate;
    Product.countDocuments = orig.prodCount;
    Coupon.countDocuments = orig.couponCount;
    Order.countDocuments = orig.orderCount;
    Review.countDocuments = orig.reviewCount;
    StoreConfig.findOne = orig.cfgFindOne;
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }

  // 5. bootstrapProductionAdmin safety checks (zero DB connections)
  assert.equal(hasCliPasswordArgument(["--password=secret"]), true);
  assert.equal(hasCliPasswordArgument(["-p"]), true);

  const prodEnv = {
    NODE_ENV: "production",
    DB_ENV: "production",
    DISABLE_SEED: "true",
    JWT_SECRET: "vmind_test_secret_min_32_characters_long_2026",
    MONGO_URI: "mongodb+srv://u:p@cluster.example.net/vmind_fashion?retryWrites=true"
  };

  await assert.rejects(
    () => bootstrapProductionAdmin({ env: prodEnv, argv: ["--password=abcdefghijkl"] }),
    /command-line arguments/
  );
  await assert.rejects(
    () =>
      bootstrapProductionAdmin({
        env: { ...prodEnv, MONGO_URI: "mongodb+srv://u:p@cluster.example.net/wrong_db" },
        argv: []
      }),
    /must target the exact database "vmind_fashion"/
  );
  await assert.rejects(
    () =>
      bootstrapProductionAdmin({
        env: prodEnv,
        argv: [],
        promptPassword: async () => "short123"
      }),
    /at least 12 characters/
  );
  await assert.rejects(
    () =>
      bootstrapProductionAdmin({
        env: prodEnv,
        argv: [],
        promptPassword: async () => "Strong_Admin_Pass_2026!",
        connect: async () => ({ connection: { name: "vmind_fashion" } }),
        userModel: { findOne: async () => ({ _id: "adm1", role: "admin" }) },
        disconnect: async () => {}
      }),
    /already exists/
  );

  let createdAdminPayload = null;
  const bootRes = await bootstrapProductionAdmin({
    env: prodEnv,
    argv: [],
    promptPassword: async () => "Strong_Admin_Pass_2026!",
    connect: async () => ({ connection: { name: "vmind_fashion" } }),
    userModel: {
      findOne: async () => null,
      create: async (doc) => {
        createdAdminPayload = doc;
        return { _id: "adm_new_1", email: doc.email, role: doc.role };
      }
    },
    disconnect: async () => {}
  });
  assert.equal(bootRes.success, true);
  assert.equal(bootRes.database, "vmind_fashion");
  assert.equal(createdAdminPayload.role, "admin");
  assert.equal(createdAdminPayload.email, "admin@vmind.in");
});
