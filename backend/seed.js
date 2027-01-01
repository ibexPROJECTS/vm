require("dotenv").config();
const connectDB = require("./config/db");
const { isProductionRuntime } = connectDB;
const User = require("./models/User");
const Product = require("./models/Product");
const Order = require("./models/Order");
const Coupon = require("./models/Coupon");
const Review = require("./models/Review");
const StoreConfig = require("./models/StoreConfig");
const {
  DEFAULT_NAV_LINKS,
  DEFAULT_HERO_BANNER,
  DEFAULT_CAMPAIGN_BANNER,
  DEFAULT_CATEGORY_SECTION,
  DEFAULT_SIZE_GUIDE,
  DEFAULT_STORE_SETTINGS,
  DEFAULT_PRODUCTS,
  DEFAULT_ORDERS,
  DEFAULT_COUPONS
} = require("./utils/seedDefaults");

async function ensureDatabaseSeeded({ force = false } = {}) {
  if (String(process.env.DISABLE_SEED || "").trim().toLowerCase() === "true") {
    return { skipped: true };
  }

  const isProd = isProductionRuntime(process.env);

  // 1. Seed Users (Admin + Demo VIP Customer)
  const adminEmail = "admin@vmind.in";
  const existingAdmin = await User.findOne({ email: adminEmail });
  if (!existingAdmin) {
    const envAdminPwd = String(process.env.ADMIN_SEED_PASSWORD || "").trim();
    if (isProd && envAdminPwd.length < 12) {
      throw new Error(
        "Production admin seed requires explicit ADMIN_SEED_PASSWORD (>= 12 chars); hardcoded fallback password is disabled in production."
      );
    }
    await User.create({
      name: "V-Mind Store Admin",
      email: adminEmail,
      phone: "",
      password: envAdminPwd || "VmindAdmin2026!",
      role: "admin",
      memberTier: "STORE ADMIN",
      joinedDate: "November 2026"
    });
  }

  const demoEmail = "arjun.sharma@vmind.in";
  const existingDemo = await User.findOne({ email: demoEmail });
  if (!existingDemo) {
    const envDemoPwd = String(process.env.DEMO_SEED_PASSWORD || "").trim();
    // Never seed a predictable hardcoded demo customer password in production
    if (!isProd || envDemoPwd.length >= 12) {
      await User.create({
        name: "Arjun Sharma",
        email: demoEmail,
        phone: "+91 98290 12345",
        password: envDemoPwd || "VmindLuxury2026!",
        role: "customer",
        memberTier: "ARCHIVE VIP",
        joinedDate: "November 2026",
        wishlist: ["sku-01", "sku-03"],
        addresses: [
          {
            label: "Studio Loft",
            firstName: "Arjun",
            lastName: "Sharma",
            phone: "+91 98290 12345",
            address: "B-42, Vaishali Nagar, Near Amrapali Circle",
            apartment: "Floor 3",
            city: "Jaipur",
            state: "Rajasthan",
            pincode: "302021",
            isDefault: true
          }
        ]
      });
    }
  }

  // Never seed demo products, coupons, orders, or reviews automatically in production
  if (isProd) {
    return { skippedDemoData: true };
  }

  // 2. Seed Products
  const productCount = await Product.countDocuments();
  if (force || productCount === 0) {
    for (const prod of DEFAULT_PRODUCTS) {
      await Product.findOneAndUpdate({ id: prod.id }, prod, { upsert: true, new: true });
    }
  }

  // 3. Seed Coupons
  const couponCount = await Coupon.countDocuments();
  if (force || couponCount === 0) {
    for (const coupon of DEFAULT_COUPONS) {
      await Coupon.findOneAndUpdate({ code: coupon.code }, coupon, { upsert: true, new: true });
    }
  }

  // 4. Seed Initial Orders
  const orderCount = await Order.countDocuments();
  if (force || orderCount === 0) {
    for (const ord of DEFAULT_ORDERS) {
      await Order.findOneAndUpdate({ id: ord.id }, ord, { upsert: true, new: true });
    }
  }

  // 5. Seed Store CMS Configs
  const configEntries = [
    { key: "hero_banner", data: DEFAULT_HERO_BANNER },
    { key: "campaign_banner", data: DEFAULT_CAMPAIGN_BANNER },
    { key: "category_section", data: DEFAULT_CATEGORY_SECTION },
    { key: "size_guide", data: DEFAULT_SIZE_GUIDE },
    { key: "nav_links", data: DEFAULT_NAV_LINKS },
    { key: "store_settings", data: DEFAULT_STORE_SETTINGS }
  ];

  for (const cfg of configEntries) {
    if (force) {
      await StoreConfig.findOneAndUpdate(
        { key: cfg.key },
        { key: cfg.key, data: cfg.data, updatedBy: "seed" },
        { upsert: true }
      );
    } else {
      const exists = await StoreConfig.findOne({ key: cfg.key });
      if (!exists) {
        await StoreConfig.create({ key: cfg.key, data: cfg.data, updatedBy: "seed" });
      }
    }
  }

  // 6. Seed Sample Verified Customer Reviews
  const reviewCount = await Review.countDocuments();
  if (force || reviewCount === 0) {
    const sampleReviews = [
      {
        productId: "sku-01",
        author: "Rohan Verma",
        email: "rohan@vmind.in",
        rating: 5,
        title: "Heavyweight fabric hits differently",
        comment: "The 240 GSM combed cotton drapes cleanly around the shoulders without feeling boxy in the wrong places. Zero shrinkage after cold wash.",
        sizePurchased: "L",
        verifiedPurchase: true
      },
      {
        productId: "sku-01",
        author: "Arjun Sharma",
        email: "arjun.sharma@vmind.in",
        rating: 5,
        title: "Best everyday black oversized tee",
        comment: "Collar ribbing stays crisp all day and the stitching around the drop shoulder feels super premium.",
        sizePurchased: "M",
        verifiedPurchase: true
      },
      {
        productId: "sku-02",
        author: "Kabir Mehta",
        email: "kabir@vmind.in",
        rating: 5,
        title: "Insane waffle texture",
        comment: "Breathable yet structured. Wore it through two flights and it barely creased.",
        sizePurchased: "L",
        verifiedPurchase: true
      },
      {
        productId: "sku-03",
        author: "Neha Rathore",
        email: "neha@vmind.in",
        rating: 5,
        title: "Worth every rupee for winter nights",
        comment: "The heavy fleece brushed interior is ultra soft and the silhouette sits right at the waist.",
        sizePurchased: "M",
        verifiedPurchase: true
      }
    ];
    for (const rev of sampleReviews) {
      await Review.findOneAndUpdate(
        { productId: rev.productId, author: rev.author },
        rev,
        { upsert: true, new: true }
      );
    }
  }
}

if (require.main === module) {
  (async () => {
    try {
      await connectDB();
      await ensureDatabaseSeeded({ force: true });
      console.log("Database seeded successfully for V-MIND FASHION.");
      process.exit(0);
    } catch (err) {
      console.error("Seed failed:", err);
      process.exit(1);
    }
  })();
}

module.exports = { ensureDatabaseSeeded };
