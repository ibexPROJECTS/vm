require("dotenv").config();
const mongoose = require("mongoose");
const connectDB = require("../config/db");
const { resolveMongoConfig, validateStartupEnvironment } = connectDB;
const User = require("../models/User");

const MIN_ADMIN_PASSWORD_LENGTH = 12;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function hasCliPasswordArgument(argv = []) {
  return argv.some((arg) => {
    const clean = String(arg || "").trim().toLowerCase();
    return (
      clean === "-p" ||
      clean === "--password" ||
      clean.startsWith("--password=") ||
      clean.startsWith("-p=")
    );
  });
}

function promptMaskedInput(question) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY) {
      reject(new Error("Interactive TTY is required for masked password entry."));
      return;
    }

    process.stdout.write(question);
    const stdin = process.stdin;
    const wasRaw = Boolean(stdin.isRaw);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");

    let value = "";

    const cleanup = () => {
      stdin.removeListener("data", onData);
      if (typeof stdin.setRawMode === "function") {
        stdin.setRawMode(wasRaw);
      }
      stdin.pause();
    };

    const onData = (chunk) => {
      const ch = String(chunk);
      if (ch === "\r" || ch === "\n") {
        cleanup();
        process.stdout.write("\n");
        resolve(value);
      } else if (ch === "\u0003") {
        cleanup();
        process.stdout.write("\n");
        reject(new Error("Bootstrap cancelled by user."));
      } else if (ch === "\u007f" || ch === "\b") {
        if (value.length > 0) {
          value = value.slice(0, -1);
          process.stdout.write("\b \b");
        }
      } else {
        value += ch;
        process.stdout.write("*");
      }
    };

    stdin.on("data", onData);
  });
}

/**
 * One-time production admin bootstrapper.
 * - Never runs automatically at server startup.
 * - Enforces NODE_ENV=production, DB_ENV=production, DISABLE_SEED=true, and exact DB "vmind_fashion".
 * - Rejects CLI password arguments; requires >= 12-char masked password.
 * - Refuses to overwrite or duplicate any existing admin account.
 * - Never creates demo products, coupons, orders, or reviews.
 */
async function bootstrapProductionAdmin({
  env = process.env,
  argv = process.argv.slice(2),
  email = "admin@vmind.in",
  name = "V-Mind Store Admin",
  promptPassword = promptMaskedInput,
  connect = connectDB,
  userModel = User,
  disconnect = () => mongoose.connection.close(false)
} = {}) {
  if (hasCliPasswordArgument(argv)) {
    throw new Error(
      "Refusing to accept admin password via command-line arguments. Use masked interactive input."
    );
  }

  const nodeEnv = String(env?.NODE_ENV || "").trim().toLowerCase();
  const dbEnv = String(env?.DB_ENV || "").trim().toLowerCase();
  if (nodeEnv !== "production" || dbEnv !== "production") {
    throw new Error(
      "Production admin bootstrap requires both NODE_ENV=production and DB_ENV=production."
    );
  }

  validateStartupEnvironment(env);

  const mongoCfg = resolveMongoConfig(env);
  if (mongoCfg.configuredDbName !== "vmind_fashion") {
    throw new Error(
      `Refusing bootstrap: expected exact database "vmind_fashion", got "${mongoCfg.configuredDbName || "unknown"}".`
    );
  }

  const cleanEmail = String(email || "").trim().toLowerCase();
  if (!EMAIL_REGEX.test(cleanEmail)) {
    throw new Error("Invalid admin email address.");
  }

  const password = await promptPassword("Enter production admin password (min 12 chars): ");
  if (typeof password !== "string" || password.length < MIN_ADMIN_PASSWORD_LENGTH) {
    throw new Error(
      `Admin password must be at least ${MIN_ADMIN_PASSWORD_LENGTH} characters long.`
    );
  }

  const confirmPassword = await promptPassword("Confirm production admin password: ");
  if (password !== confirmPassword) {
    throw new Error("Password confirmation does not match.");
  }

  const conn = await connect();
  const connectedDbName = conn?.connection?.name || conn?.name || mongoCfg.configuredDbName;
  if (connectedDbName !== "vmind_fashion") {
    throw new Error(
      `Connected database mismatch: expected "vmind_fashion", got "${connectedDbName}".`
    );
  }

  try {
    const existingAdmin = await userModel.findOne({
      $or: [{ email: cleanEmail }, { role: "admin" }]
    });
    if (existingAdmin) {
      throw new Error(
        "An administrator account already exists in vmind_fashion. Refusing to overwrite or duplicate."
      );
    }

    const created = await userModel.create({
      name: String(name || "V-Mind Store Admin").trim(),
      email: cleanEmail,
      phone: "",
      password,
      role: "admin",
      memberTier: "STORE ADMIN",
      joinedDate: new Date().toLocaleDateString("en-US", {
        month: "long",
        year: "numeric"
      })
    });

    return {
      success: true,
      id: created?._id ? created._id.toString() : "",
      email: created?.email || cleanEmail,
      role: created?.role || "admin",
      database: connectedDbName
    };
  } finally {
    await disconnect().catch(() => {});
  }
}

if (require.main === module) {
  bootstrapProductionAdmin()
    .then((res) => {
      console.log(`Production admin bootstrapped: ${res.email} (db: ${res.database})`);
      process.exit(0);
    })
    .catch((err) => {
      console.error("Production admin bootstrap failed:", err.message);
      process.exit(1);
    });
}

module.exports = {
  bootstrapProductionAdmin,
  hasCliPasswordArgument,
  MIN_ADMIN_PASSWORD_LENGTH
};
