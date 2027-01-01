const mongoose = require("mongoose");

let isConnected = false;
let activeDbEnv = null;

const ORDER_PAYMENT_INDEX_NAME = "razorpayPaymentId_partial_unique_v1";
let orderIndexState = {
  status: "idle",
  indexName: ORDER_PAYMENT_INDEX_NAME,
  schemaVerified: false,
  dbEnv: null,
  initializedAt: null,
  lastError: null
};
let inFlightOrderIndexInit = null;
let inFlightOrderIndexModelRef = null;

function sanitizeMongoErrorMessage(rawMessage) {
  return String(rawMessage || "Unknown MongoDB error")
    .replace(/mongodb(\+srv)?:\/\/[^\s@]+@/gi, "mongodb$1://[REDACTED]@")
    .replace(/([?&](?:password|passwd|pwd|secret|token|key)=)[^&\s]+/gi, "$1[REDACTED]")
    .replace(/\b(xox[a-zA-Z0-9-]+|sk_live_[a-zA-Z0-9]+|rzp_live_[a-zA-Z0-9]+)\b/g, "[REDACTED]");
}

function getOrderIndexStatus() {
  return {
    ...orderIndexState,
    lastError: orderIndexState.lastError ? { ...orderIndexState.lastError } : null
  };
}

function resetOrderIndexInitStateForTests() {
  orderIndexState = {
    status: "idle",
    indexName: ORDER_PAYMENT_INDEX_NAME,
    schemaVerified: false,
    dbEnv: null,
    initializedAt: null,
    lastError: null
  };
  inFlightOrderIndexInit = null;
  inFlightOrderIndexModelRef = null;
}

/**
 * Validate in-memory Order schema index definition for razorpayPaymentId_partial_unique_v1
 * without dropping indexes or issuing syncIndexes().
 */
function verifyOrderPaymentIndexSchemaDefinition(OrderModel) {
  const indexes = typeof OrderModel?.schema?.indexes === "function" ? OrderModel.schema.indexes() : [];
  const paymentIndexes = indexes.filter(
    ([fields]) => fields && Object.keys(fields).length === 1 && fields.razorpayPaymentId === 1
  );

  if (paymentIndexes.length !== 1) {
    throw new Error(
      `Expected exactly 1 razorpayPaymentId index on Order schema, found ${paymentIndexes.length}.`
    );
  }

  const [, opts] = paymentIndexes[0];
  const pfe = opts?.partialFilterExpression?.razorpayPaymentId;
  const hasExpectedPfe =
    pfe &&
    typeof pfe === "object" &&
    pfe.$type === "string" &&
    pfe.$gt === "" &&
    Object.keys(opts.partialFilterExpression).length === 1 &&
    Object.keys(pfe).length === 2;

  if (opts?.name !== ORDER_PAYMENT_INDEX_NAME || opts?.unique !== true || !hasExpectedPfe) {
    throw new Error(
      `Order payment index definition mismatch for ${ORDER_PAYMENT_INDEX_NAME}.`
    );
  }

  return true;
}

/**
 * Narrowly scoped, single-flight Order index initialization gate.
 * Explicitly awaits Order.init() (which reuses Mongoose's memoized $init) so startup
 * observes and surfaces Order index build failures without altering other models' autoIndex
 * or invoking destructive syncIndexes()/dropIndex().
 */
async function ensureOrderIndexesInitialized({ OrderModel = null, dbEnv = null, force = false } = {}) {
  const targetModel = OrderModel || require("../models/Order");
  const envLabel = String(dbEnv || activeDbEnv || process.env.DB_ENV || "unknown")
    .trim()
    .toLowerCase();

  if (
    !force &&
    orderIndexState.status === "ready" &&
    inFlightOrderIndexModelRef === targetModel
  ) {
    return getOrderIndexStatus();
  }

  if (!force && inFlightOrderIndexInit && inFlightOrderIndexModelRef === targetModel) {
    return inFlightOrderIndexInit;
  }

  inFlightOrderIndexModelRef = targetModel;
  orderIndexState = {
    status: "initializing",
    indexName: ORDER_PAYMENT_INDEX_NAME,
    schemaVerified: false,
    dbEnv: envLabel,
    initializedAt: null,
    lastError: null
  };

  inFlightOrderIndexInit = (async () => {
    try {
      verifyOrderPaymentIndexSchemaDefinition(targetModel);
      orderIndexState.schemaVerified = true;

      if (typeof targetModel?.init !== "function") {
        throw new Error("Order.init() is unavailable; cannot verify Order index initialization.");
      }

      await targetModel.init();

      orderIndexState = {
        status: "ready",
        indexName: ORDER_PAYMENT_INDEX_NAME,
        schemaVerified: true,
        dbEnv: envLabel,
        initializedAt: new Date().toISOString(),
        lastError: null
      };
      console.log(
        `[MongoDB] Order indexes initialized [${envLabel}] (${ORDER_PAYMENT_INDEX_NAME})`
      );
      return getOrderIndexStatus();
    } catch (error) {
      const sanitizedMsg = sanitizeMongoErrorMessage(error?.message);
      const safeErrorDetails = {
        name: error?.name || "Error",
        code: error?.code ?? null,
        codeName: error?.codeName || null,
        message: sanitizedMsg
      };
      orderIndexState = {
        status: "failed",
        indexName: ORDER_PAYMENT_INDEX_NAME,
        schemaVerified: orderIndexState.schemaVerified,
        dbEnv: envLabel,
        initializedAt: null,
        lastError: safeErrorDetails
      };
      inFlightOrderIndexInit = null;
      console.error(
        `[MongoDB] Order index initialization failed [${envLabel}] (${ORDER_PAYMENT_INDEX_NAME}):`,
        `${safeErrorDetails.name}${safeErrorDetails.code !== null ? ` [${safeErrorDetails.code}]` : ""}: ${sanitizedMsg}`
      );
      const surfacedError = new Error(sanitizedMsg);
      surfacedError.name = safeErrorDetails.name;
      if (safeErrorDetails.code !== null) surfacedError.code = safeErrorDetails.code;
      if (safeErrorDetails.codeName) surfacedError.codeName = safeErrorDetails.codeName;
      throw surfacedError;
    }
  })();

  return inFlightOrderIndexInit;
}

function isProductionRuntime(env = process.env) {
  const nodeEnv = String(env?.NODE_ENV || "").trim().toLowerCase();
  const dbEnv = String(env?.DB_ENV || "").trim().toLowerCase();
  return nodeEnv === "production" || dbEnv === "production";
}

/**
 * Validate production startup environment invariants cleanly without exposing secrets.
 */
function validateStartupEnvironment(env = process.env) {
  const nodeEnv = String(env?.NODE_ENV || "").trim().toLowerCase();
  const dbEnv = String(env?.DB_ENV || "").trim().toLowerCase();

  if (dbEnv === "production" && nodeEnv !== "production") {
    throw new Error(
      "FATAL: DB_ENV=production requires NODE_ENV=production so production security protections remain enforced."
    );
  }

  if (dbEnv === "production" && String(env?.DISABLE_SEED || "").trim().toLowerCase() !== "true") {
    throw new Error(
      "FATAL: DB_ENV=production requires DISABLE_SEED=true to prevent automatic seeding in production."
    );
  }

  if (isProductionRuntime(env) && (!env?.JWT_SECRET || String(env.JWT_SECRET).trim().length < 16)) {
    throw new Error(
      "FATAL: JWT_SECRET must be configured with at least 16 characters in production."
    );
  }

  return { nodeEnv: nodeEnv || "development", dbEnv, isProduction: isProductionRuntime(env) };
}

/**
 * Resolve the MongoDB URI strictly from DB_ENV without silent fallbacks
 * between staging and production environments.
 */
function resolveMongoConfig(env = process.env) {
  const rawDbEnv = env.DB_ENV ? String(env.DB_ENV).trim().toLowerCase() : "";

  if (!rawDbEnv) {
    throw new Error(
      'Missing required DB_ENV environment variable. Set DB_ENV="staging" or DB_ENV="production".'
    );
  }

  if (rawDbEnv !== "staging" && rawDbEnv !== "production") {
    throw new Error(
      `Invalid DB_ENV="${rawDbEnv}". Expected "staging" or "production".`
    );
  }

  const uriEnvVar = rawDbEnv === "staging" ? "MONGO_URI_STAGING" : "MONGO_URI";
  const mongoUri = env[uriEnvVar] ? String(env[uriEnvVar]).trim() : "";

  if (!mongoUri) {
    throw new Error(
      rawDbEnv === "staging"
        ? "Missing required MONGO_URI_STAGING environment variable for DB_ENV=staging. Refusing to fall back to the production database."
        : "Missing required MONGO_URI environment variable for DB_ENV=production."
    );
  }

  // Extract database path name safely without exposing credentials
  let configuredDbName = "";
  try {
    const normalized = mongoUri.replace(/^mongodb(\+srv)?:\/\//, "https://");
    const parsed = new URL(normalized);
    configuredDbName = parsed.pathname.replace(/^\/+/, "").split("/")[0] || "";
  } catch {
    configuredDbName = "";
  }

  if (rawDbEnv === "staging" && configuredDbName === "vmind_fashion") {
    throw new Error(
      'Safety check failed: MONGO_URI_STAGING points to production database "vmind_fashion" instead of "vmind_fashion_staging".'
    );
  }

  if (rawDbEnv === "production" && configuredDbName !== "vmind_fashion") {
    throw new Error(
      'Safety check failed: MONGO_URI for DB_ENV=production must target the exact database "vmind_fashion".'
    );
  }

  return {
    dbEnv: rawDbEnv,
    uriEnvVar,
    mongoUri,
    configuredDbName
  };
}

async function connectDB() {
  const { dbEnv, mongoUri } = resolveMongoConfig();

  if (isConnected && mongoose.connection.readyState === 1 && activeDbEnv === dbEnv) {
    return mongoose.connection;
  }

  try {
    const conn = await mongoose.connect(mongoUri, {
      serverSelectionTimeoutMS: 5000
    });
    isConnected = true;
    activeDbEnv = dbEnv;
    console.log(
      `MongoDB connected [${dbEnv}]: ${conn.connection.host}/${conn.connection.name}`
    );
    return conn;
  } catch (error) {
    console.error(`MongoDB connection error [${dbEnv}]:`, error.message);
    throw error;
  }
}

module.exports = connectDB;
module.exports.resolveMongoConfig = resolveMongoConfig;
module.exports.isProductionRuntime = isProductionRuntime;
module.exports.validateStartupEnvironment = validateStartupEnvironment;
module.exports.ORDER_PAYMENT_INDEX_NAME = ORDER_PAYMENT_INDEX_NAME;
module.exports.sanitizeMongoErrorMessage = sanitizeMongoErrorMessage;
module.exports.verifyOrderPaymentIndexSchemaDefinition = verifyOrderPaymentIndexSchemaDefinition;
module.exports.ensureOrderIndexesInitialized = ensureOrderIndexesInitialized;
module.exports.getOrderIndexStatus = getOrderIndexStatus;
module.exports.resetOrderIndexInitStateForTests = resetOrderIndexInitStateForTests;
