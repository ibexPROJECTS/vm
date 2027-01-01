const express = require("express");
const Product = require("../models/Product");
const Review = require("../models/Review");
const Order = require("../models/Order");
const StoreConfig = require("../models/StoreConfig");
const { protect, optionalAuth, requireAdmin } = require("../middleware/auth");
const { idempotencyGuard } = require("../middleware/idempotency");
const {
  validateCloudinaryAssetMetadata,
  isOwnedCloudinaryPublicId,
  safeDestroyCloudinaryAsset
} = require("../config/cloudinary");

const router = express.Router();

const ALLOWED_PRODUCT_FIELDS = [
  "name",
  "subtitle",
  "price",
  "originalPrice",
  "category",
  "collections",
  "isNew",
  "isBestseller",
  "isWinter",
  "isWaffle",
  "tag",
  "stock",
  "rating",
  "reviewsCount",
  "primaryImage",
  "primaryImagePublicId",
  "hoverImage",
  "hoverImagePublicId",
  "video",
  "videoPublicId",
  "gallery",
  "galleryMedia",
  "description",
  "fabric",
  "fit",
  "care",
  "colors",
  "sizes",
  "shippingWeightKg",
  "packageLengthCm",
  "packageBreadthCm",
  "packageHeightCm"
];

function extractProductCloudinaryAssets(productDoc) {
  if (!productDoc) return [];
  const assets = [];
  if (isOwnedCloudinaryPublicId(productDoc.primaryImagePublicId)) {
    assets.push({ publicId: productDoc.primaryImagePublicId, resourceType: "image" });
  }
  if (isOwnedCloudinaryPublicId(productDoc.hoverImagePublicId)) {
    assets.push({ publicId: productDoc.hoverImagePublicId, resourceType: "image" });
  }
  if (isOwnedCloudinaryPublicId(productDoc.videoPublicId)) {
    assets.push({ publicId: productDoc.videoPublicId, resourceType: "video" });
  }
  if (Array.isArray(productDoc.galleryMedia)) {
    for (const item of productDoc.galleryMedia) {
      if (item && isOwnedCloudinaryPublicId(item.publicId)) {
        assets.push({ publicId: item.publicId, resourceType: "image" });
      }
    }
  }
  return assets;
}

function buildSanitizedProductPayload(body = {}, existingDoc = null) {
  const payload = {};
  for (const field of ALLOWED_PRODUCT_FIELDS) {
    if (body[field] !== undefined) {
      if (
        ["shippingWeightKg", "packageLengthCm", "packageBreadthCm", "packageHeightCm"].includes(field)
      ) {
        if (body[field] === null || body[field] === "") {
          payload[field] = null;
        } else {
          const num = Number(body[field]);
          payload[field] = Number.isFinite(num) && num >= 0 ? num : null;
        }
      } else {
        payload[field] = body[field];
      }
    }
  }

  // Validate primary, hover, and video media pairs
  const nextPrimaryUrl =
    payload.primaryImage !== undefined
      ? payload.primaryImage
      : existingDoc?.primaryImage || "/products/sku-01/image_1.jpg";
  const nextPrimaryPid =
    payload.primaryImagePublicId !== undefined
      ? payload.primaryImagePublicId
      : payload.primaryImage !== undefined && payload.primaryImage !== existingDoc?.primaryImage
      ? ""
      : existingDoc?.primaryImagePublicId || "";

  const validatedPrimary = validateCloudinaryAssetMetadata({
    url: nextPrimaryUrl || "/products/sku-01/image_1.jpg",
    publicId: nextPrimaryPid,
    resourceType: "image"
  });
  payload.primaryImage = validatedPrimary.url || "/products/sku-01/image_1.jpg";
  payload.primaryImagePublicId = validatedPrimary.publicId;

  const hasHoverInput = payload.hoverImage !== undefined || payload.hoverImagePublicId !== undefined;
  const nextHoverUrl = hasHoverInput
    ? payload.hoverImage || payload.primaryImage
    : existingDoc?.hoverImage || payload.primaryImage;
  const nextHoverPid =
    payload.hoverImagePublicId !== undefined
      ? payload.hoverImagePublicId
      : payload.hoverImage !== undefined && payload.hoverImage !== existingDoc?.hoverImage
      ? ""
      : existingDoc?.hoverImagePublicId || "";

  const validatedHover = validateCloudinaryAssetMetadata({
    url: nextHoverUrl,
    publicId: nextHoverPid,
    resourceType: "image"
  });
  payload.hoverImage = validatedHover.url || payload.primaryImage;
  payload.hoverImagePublicId = validatedHover.publicId;

  if (payload.video !== undefined || payload.videoPublicId !== undefined) {
    const validatedVideo = validateCloudinaryAssetMetadata({
      url: payload.video !== undefined ? payload.video : existingDoc?.video || "",
      publicId:
        payload.videoPublicId !== undefined
          ? payload.videoPublicId
          : payload.video !== existingDoc?.video
          ? ""
          : existingDoc?.videoPublicId || "",
      resourceType: "video"
    });
    payload.video = validatedVideo.url;
    payload.videoPublicId = validatedVideo.publicId;
  }

  // Synchronize galleryMedia & gallery strings compatibly
  if (Array.isArray(payload.galleryMedia)) {
    const cleanGalleryMedia = [];
    const cleanGalleryUrls = [];
    for (const item of payload.galleryMedia) {
      if (!item || !item.url) continue;
      const validatedItem = validateCloudinaryAssetMetadata({
        url: item.url,
        publicId: item.publicId || "",
        resourceType: "image"
      });
      if (validatedItem.url) {
        cleanGalleryMedia.push({
          url: validatedItem.url,
          publicId: validatedItem.publicId
        });
        cleanGalleryUrls.push(validatedItem.url);
      }
    }
    payload.galleryMedia = cleanGalleryMedia;
    payload.gallery = cleanGalleryUrls.length > 0 ? cleanGalleryUrls : [payload.primaryImage];
  } else if (Array.isArray(payload.gallery)) {
    const cleanUrls = [];
    for (const url of payload.gallery) {
      if (!url) continue;
      const validatedUrl = validateCloudinaryAssetMetadata({
        url,
        publicId: "",
        resourceType: "image"
      });
      if (validatedUrl.url) cleanUrls.push(validatedUrl.url);
    }
    payload.gallery = cleanUrls.length > 0 ? cleanUrls : [payload.primaryImage];
    if (existingDoc?.galleryMedia && Array.isArray(existingDoc.galleryMedia)) {
      const existingByUrl = new Map(existingDoc.galleryMedia.map((m) => [m.url, m.publicId || ""]));
      payload.galleryMedia = payload.gallery.map((url) => ({
        url,
        publicId: existingByUrl.get(url) || ""
      }));
    }
  } else if (!existingDoc) {
    payload.gallery = [payload.primaryImage];
    payload.galleryMedia = [
      { url: payload.primaryImage, publicId: payload.primaryImagePublicId || "" }
    ];
  }

  return payload;
}

// GET /api/products
router.get("/", async (req, res) => {
  try {
    const { category, collection, minPrice, maxPrice, size, inStock, search, sort } = req.query;
    const query = {};

    const filterKey = collection || category;
    if (filterKey && filterKey !== "all") {
      if (filterKey === "top-wear") {
        query.category = { $in: ["t-shirts", "waffle-collection", "hoodies-jackets"] };
      } else if (filterKey === "jackets") {
        query.category = "hoodies-jackets";
      } else {
        query.$or = [{ category: filterKey }, { collections: filterKey }];
      }
    }

    if (minPrice || maxPrice) {
      query.price = {};
      const parsedMin = parseFloat(minPrice);
      const parsedMax = parseFloat(maxPrice);
      if (!Number.isNaN(parsedMin)) query.price.$gte = parsedMin;
      if (!Number.isNaN(parsedMax)) query.price.$lte = parsedMax;
    }

    if (size && size !== "all") {
      query.sizes = size.toUpperCase();
    }

    if (inStock === "true") {
      query.stock = { $gt: 0 };
    }

    if (search && search.trim()) {
      const regex = new RegExp(search.trim(), "i");
      const searchCond = [
        { name: regex },
        { category: regex },
        { subtitle: regex },
        { tag: regex },
        { id: regex }
      ];
      if (query.$or) {
        query.$and = [{ $or: query.$or }, { $or: searchCond }];
        delete query.$or;
      } else {
        query.$or = searchCond;
      }
    }

    let sortObj = { id: 1 };
    if (sort === "price-low") sortObj = { price: 1 };
    else if (sort === "price-high") sortObj = { price: -1 };
    else if (sort === "rating") sortObj = { rating: -1 };
    else if (sort === "newest") sortObj = { createdAt: -1 };

    const products = await Product.find(query).sort(sortObj).lean();
    return res.json({ success: true, count: products.length, products });
  } catch (error) {
    console.error("Get products error:", error);
    return res.status(500).json({ success: false, message: "Failed to fetch products." });
  }
});

// GET /api/products/:idOrSlug
router.get("/:idOrSlug", async (req, res) => {
  try {
    const { idOrSlug } = req.params;
    const product = await Product.findOne({
      $or: [{ id: idOrSlug }, { slug: idOrSlug }]
    }).lean();

    if (!product) {
      return res.status(404).json({ success: false, message: "Product not found." });
    }

    return res.json({ success: true, product });
  } catch (error) {
    console.error("Get single product error:", error);
    return res.status(500).json({ success: false, message: "Failed to fetch product." });
  }
});

// POST /api/products (Admin)
router.post("/", protect, requireAdmin, idempotencyGuard({ scope: "product_create" }), async (req, res) => {
  const cleanIdemKey = String(
    req.headers["x-idempotency-key"] || req.body?.idempotencyKey || ""
  ).trim();
  try {
    if (cleanIdemKey) {
      const existingByIdem = await Product.findOne({ idempotencyKey: cleanIdemKey }).lean();
      if (existingByIdem) {
        return res.status(200).json({ success: true, idempotent: true, product: existingByIdem });
      }
    }

    const body = req.body || {};
    if (!body.name || body.price === undefined) {
      return res.status(400).json({ success: false, message: "Product name and price are required." });
    }

    const sanitized = buildSanitizedProductPayload(body, null);

    const totalExisting = await Product.countDocuments();
    const id =
      (typeof body.id === "string" && body.id.trim()) ||
      `sku-${String(totalExisting + 1).padStart(2, "0")}-${Date.now().toString().slice(-3)}`;
    const baseSlug = String(sanitized.name)
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "");
    const slug =
      (typeof body.slug === "string" && body.slug.trim()) ||
      `${baseSlug}-${Date.now().toString().slice(-4)}`;

    const collections = Array.isArray(sanitized.collections) ? [...sanitized.collections] : [];
    if (sanitized.isNew && !collections.includes("new-arrivals")) collections.push("new-arrivals");
    if (sanitized.isBestseller && !collections.includes("best-sellers")) collections.push("best-sellers");

    const product = await Product.create({
      ...sanitized,
      id,
      slug,
      collections,
      ...(cleanIdemKey ? { idempotencyKey: cleanIdemKey } : {})
    });

    return res.status(201).json({ success: true, product: product.toObject() });
  } catch (error) {
    if (error?.code === 11000 && cleanIdemKey) {
      const existing = await Product.findOne({ idempotencyKey: cleanIdemKey }).lean();
      if (existing) {
        return res.status(200).json({ success: true, idempotent: true, product: existing });
      }
    }
    console.error("Create product error:", error);
    return res.status(error.statusCode || 500).json({
      success: false,
      message: error.statusCode ? error.message : "Failed to create product."
    });
  }
});

// PUT /api/products/:id (Admin)
router.put("/:id", protect, requireAdmin, async (req, res) => {
  try {
    const existing = await Product.findOne({
      $or: [{ id: req.params.id }, { slug: req.params.id }]
    }).lean();

    if (!existing) {
      return res.status(404).json({ success: false, message: "Product not found." });
    }

    const sanitizedUpdate = buildSanitizedProductPayload(req.body || {}, existing);
    const updated = await Product.findOneAndUpdate(
      { _id: existing._id },
      { $set: sanitizedUpdate },
      { new: true, runValidators: true }
    ).lean();

    // Safely clean up any replaced Cloudinary assets no longer present on this product or elsewhere
    const oldAssets = extractProductCloudinaryAssets(existing);
    const nextPublicIds = new Set(extractProductCloudinaryAssets(updated).map((a) => a.publicId));
    const removedAssets = oldAssets.filter((asset) => !nextPublicIds.has(asset.publicId));

    for (const asset of removedAssets) {
      await safeDestroyCloudinaryAsset(asset.publicId, {
        resourceType: asset.resourceType,
        ProductModel: Product,
        StoreConfigModel: StoreConfig,
        excludeProductId: existing.id
      });
    }

    return res.json({ success: true, product: updated });
  } catch (error) {
    return res.status(error.statusCode || 500).json({
      success: false,
      message: error.statusCode ? error.message : "Failed to update product."
    });
  }
});

// DELETE /api/products/:id (Admin)
router.delete("/:id", protect, requireAdmin, async (req, res) => {
  try {
    const deleted = await Product.findOneAndDelete({
      $or: [{ id: req.params.id }, { slug: req.params.id }]
    }).lean();

    if (!deleted) {
      return res.status(404).json({ success: false, message: "Product not found." });
    }

    const deletedAssets = extractProductCloudinaryAssets(deleted);
    for (const asset of deletedAssets) {
      await safeDestroyCloudinaryAsset(asset.publicId, {
        resourceType: asset.resourceType,
        ProductModel: Product,
        StoreConfigModel: StoreConfig
      });
    }

    return res.json({ success: true, message: "Product deleted", id: deleted.id });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Failed to delete product." });
  }
});

// GET /api/products/:idOrSlug/reviews - Public product reviews & rating breakdown
router.get("/:idOrSlug/reviews", async (req, res) => {
  try {
    const product = await Product.findOne({
      $or: [{ id: req.params.idOrSlug }, { slug: req.params.idOrSlug }]
    }).lean();

    if (!product) {
      return res.status(404).json({ success: false, message: "Product not found." });
    }

    const reviews = await Review.find({ productId: product.id })
      .sort({ createdAt: -1 })
      .lean();

    const breakdown = { 5: 0, 4: 0, 3: 0, 2: 0, 1: 0 };
    let sum = 0;
    for (const r of reviews) {
      const star = Math.min(5, Math.max(1, Math.round(r.rating)));
      breakdown[star] += 1;
      sum += r.rating;
    }

    const averageRating =
      reviews.length > 0 ? Number((sum / reviews.length).toFixed(1)) : product.rating || 4.8;

    return res.json({
      success: true,
      productId: product.id,
      count: reviews.length,
      averageRating,
      breakdown,
      reviews
    });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Failed to load reviews." });
  }
});

// POST /api/products/:idOrSlug/reviews - Submit customer review & recalculate product rating
router.post("/:idOrSlug/reviews", optionalAuth, async (req, res) => {
  try {
    const product = await Product.findOne({
      $or: [{ id: req.params.idOrSlug }, { slug: req.params.idOrSlug }]
    });

    if (!product) {
      return res.status(404).json({ success: false, message: "Product not found." });
    }

    const { author, email, rating, title = "", comment, sizePurchased = "L" } = req.body;
    const numRating = Number(rating);
    const reviewerName = (req.user?.name || author || "").trim();
    const reviewerEmail = (req.user?.email || email || "").trim().toLowerCase();

    if (!reviewerName || !comment || !comment.trim()) {
      return res.status(400).json({
        success: false,
        message: "Reviewer name and comment are required."
      });
    }
    if (Number.isNaN(numRating) || numRating < 1 || numRating > 5) {
      return res.status(400).json({
        success: false,
        message: "Rating must be between 1 and 5 stars."
      });
    }

    let verifiedPurchase = false;
    if (req.user || reviewerEmail) {
      const orderFilter = req.user
        ? { $or: [{ user: req.user._id }, { email: req.user.email }], "items.productId": product.id }
        : { email: reviewerEmail, "items.productId": product.id };
      const existingOrder = await Order.exists(orderFilter);
      verifiedPurchase = Boolean(existingOrder);
    }

    const review = await Review.create({
      productId: product.id,
      user: req.user ? req.user._id : null,
      author: reviewerName,
      email: reviewerEmail,
      rating: numRating,
      title: title.trim(),
      comment: comment.trim(),
      sizePurchased: sizePurchased || "L",
      verifiedPurchase
    });

    const stats = await Review.aggregate([
      { $match: { productId: product.id } },
      { $group: { _id: null, avg: { $avg: "$rating" }, count: { $sum: 1 } } }
    ]);

    if (stats.length > 0) {
      product.rating = Number(stats[0].avg.toFixed(1));
      product.reviewsCount = stats[0].count;
      await product.save();
    }

    return res.status(201).json({
      success: true,
      review: review.toObject(),
      averageRating: product.rating,
      reviewsCount: product.reviewsCount
    });
  } catch (error) {
    console.error("Create review error:", error);
    return res.status(500).json({ success: false, message: "Failed to submit review." });
  }
});

module.exports = router;
