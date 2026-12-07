const express = require("express");
const Product = require("../models/Product");
const Review = require("../models/Review");
const Order = require("../models/Order");
const { protect, optionalAuth, requireAdmin } = require("../middleware/auth");

const router = express.Router();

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
router.post("/", protect, requireAdmin, async (req, res) => {
  try {
    const body = req.body;
    if (!body.name || body.price === undefined) {
      return res.status(400).json({ success: false, message: "Product name and price are required." });
    }

    const totalExisting = await Product.countDocuments();
    const id = body.id || `sku-${String(totalExisting + 1).padStart(2, "0")}-${Date.now().toString().slice(-3)}`;
    const baseSlug = body.name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "");
    const slug = body.slug || `${baseSlug}-${Date.now().toString().slice(-4)}`;

    const collections = Array.isArray(body.collections) ? [...body.collections] : [];
    if (body.isNew && !collections.includes("new-arrivals")) collections.push("new-arrivals");
    if (body.isBestseller && !collections.includes("best-sellers")) collections.push("best-sellers");

    const primaryImage = body.primaryImage || "/products/sku-01/image_1.jpg";
    const product = await Product.create({
      ...body,
      id,
      slug,
      collections,
      primaryImage,
      hoverImage: body.hoverImage || primaryImage,
      gallery: Array.isArray(body.gallery) && body.gallery.length > 0 ? body.gallery : [primaryImage]
    });

    return res.status(201).json({ success: true, product: product.toObject() });
  } catch (error) {
    console.error("Create product error:", error);
    return res.status(500).json({ success: false, message: "Failed to create product." });
  }
});

// PUT /api/products/:id (Admin)
router.put("/:id", protect, requireAdmin, async (req, res) => {
  try {
    const updated = await Product.findOneAndUpdate(
      { $or: [{ id: req.params.id }, { slug: req.params.id }] },
      req.body,
      { new: true, runValidators: true }
    ).lean();

    if (!updated) {
      return res.status(404).json({ success: false, message: "Product not found." });
    }

    return res.json({ success: true, product: updated });
  } catch (error) {
    return res.status(500).json({ success: false, message: "Failed to update product." });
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
