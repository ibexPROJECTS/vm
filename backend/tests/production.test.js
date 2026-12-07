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
const app = require("../server");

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
