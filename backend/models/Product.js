const mongoose = require("mongoose");

const productSchema = new mongoose.Schema(
  {
    id: {
      type: String,
      required: true,
      unique: true,
      trim: true
    },
    slug: {
      type: String,
      required: true,
      unique: true,
      trim: true
    },
    name: {
      type: String,
      required: [true, "Product name is required"],
      trim: true
    },
    subtitle: {
      type: String,
      default: "240 GSM Combed Cotton"
    },
    price: {
      type: Number,
      required: [true, "Price is required"],
      min: 0
    },
    originalPrice: {
      type: Number,
      default: null
    },
    category: {
      type: String,
      required: true,
      default: "t-shirts",
      trim: true
    },
    collections: {
      type: [String],
      default: ["new-arrivals"]
    },
    isNew: {
      type: Boolean,
      default: true
    },
    isBestseller: {
      type: Boolean,
      default: false
    },
    isWinter: {
      type: Boolean,
      default: false
    },
    isWaffle: {
      type: Boolean,
      default: false
    },
    tag: {
      type: String,
      default: ""
    },
    stock: {
      type: Number,
      default: 15,
      min: 0
    },
    rating: {
      type: Number,
      default: 4.9,
      min: 0,
      max: 5
    },
    reviewsCount: {
      type: Number,
      default: 1
    },
    primaryImage: {
      type: String,
      default: "/products/sku-01/image_1.jpg"
    },
    primaryImagePublicId: {
      type: String,
      default: ""
    },
    hoverImage: {
      type: String,
      default: "/products/sku-01/image_2.jpg"
    },
    hoverImagePublicId: {
      type: String,
      default: ""
    },
    video: {
      type: String,
      default: ""
    },
    videoPublicId: {
      type: String,
      default: ""
    },
    gallery: {
      type: [String],
      default: []
    },
    galleryMedia: {
      type: [
        {
          url: { type: String, required: true },
          publicId: { type: String, default: "" }
        }
      ],
      default: []
    },
    description: {
      type: String,
      default: ""
    },
    fabric: {
      type: String,
      default: "240 GSM 100% Combed Cotton"
    },
    fit: {
      type: String,
      default: "Relaxed Boxy Fit with Dropped Shoulder."
    },
    care: {
      type: String,
      default: "Machine wash cold inside out. Hang dry in shade."
    },
    colors: {
      type: [
        {
          name: String,
          hex: String
        }
      ],
      default: [{ name: "Signature Noir", hex: "#121216" }]
    },
    sizes: {
      type: [String],
      default: ["XS", "S", "M", "L", "XL", "XXL"]
    },
    shippingWeightKg: {
      type: Number,
      default: null,
      min: 0
    },
    packageLengthCm: {
      type: Number,
      default: null,
      min: 0
    },
    packageBreadthCm: {
      type: Number,
      default: null,
      min: 0
    },
    packageHeightCm: {
      type: Number,
      default: null,
      min: 0
    },
    idempotencyKey: {
      type: String,
      unique: true,
      sparse: true
    },
    appliedRollbackKeys: {
      type: [String],
      default: []
    }
  },
  {
    timestamps: true,
    suppressReservedKeysWarning: true
  }
);

module.exports = mongoose.model("Product", productSchema);
