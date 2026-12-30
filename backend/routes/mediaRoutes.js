const fs = require("fs");
const path = require("path");
const express = require("express");
const Product = require("../models/Product");
const StoreConfig = require("../models/StoreConfig");
const { protect, requireAdmin } = require("../middleware/auth");
const {
  getPublicCloudinaryStatus,
  generateSignedUploadParams,
  isOwnedCloudinaryPublicId,
  validateCloudinaryAssetMetadata,
  safeDestroyCloudinaryAsset
} = require("../config/cloudinary");

const router = express.Router();

function loadVideoManifestSafe() {
  const manifestPath = path.join(__dirname, "..", "..", "frontend", "src", "utils", "cloudinary_urls.json");
  try {
    if (!fs.existsSync(manifestPath)) return {};
    const raw = fs.readFileSync(manifestPath, "utf-8");
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

// GET /api/media/status (Admin) - Safe Cloudinary configuration & status without exposing secrets
router.get("/status", protect, requireAdmin, (req, res) => {
  const status = getPublicCloudinaryStatus();
  const videoManifest = loadVideoManifestSafe();

  return res.json({
    success: true,
    ...status,
    manifestVideoCount: Object.keys(videoManifest).length,
    videoManifest
  });
});

// POST /api/media/signature (Admin) - Generate short-lived signed upload params
router.post("/signature", protect, requireAdmin, (req, res) => {
  try {
    const { resourceType = "image", folder, format, mimeType, fileSize } = req.body || {};
    const signed = generateSignedUploadParams({
      resourceType,
      folder,
      format,
      mimeType,
      fileSize
    });

    return res.json({
      success: true,
      ...signed
    });
  } catch (error) {
    const status = error.statusCode || 500;
    return res.status(status).json({
      success: false,
      message: error.message || "Failed to generate Cloudinary upload signature."
    });
  }
});

// POST /api/media/validate (Admin) - Validate uploaded Cloudinary metadata before linking
router.post("/validate", protect, requireAdmin, (req, res) => {
  try {
    const { url, secureUrl, publicId, resourceType = "image", format, bytes, width, height } = req.body || {};
    const validated = validateCloudinaryAssetMetadata({
      url: secureUrl || url,
      publicId,
      resourceType
    });

    if (!validated.url || !validated.publicId) {
      return res.status(400).json({
        success: false,
        message: "Both secure URL and publicId are required."
      });
    }

    return res.json({
      success: true,
      asset: {
        url: validated.url,
        publicId: validated.publicId,
        resourceType: validated.resourceType,
        format: typeof format === "string" ? format : "",
        bytes: Number.isFinite(Number(bytes)) ? Number(bytes) : 0,
        width: Number.isFinite(Number(width)) ? Number(width) : 0,
        height: Number.isFinite(Number(height)) ? Number(height) : 0
      }
    });
  } catch (error) {
    return res.status(error.statusCode || 400).json({
      success: false,
      message: error.message || "Invalid Cloudinary asset metadata."
    });
  }
});

// DELETE /api/media/asset (Admin) - Safely delete unreferenced Cloudinary asset
router.delete("/asset", protect, requireAdmin, async (req, res) => {
  try {
    const publicId = String(req.body?.publicId || req.query?.publicId || "").trim();
    const resourceType = req.body?.resourceType || req.query?.resourceType || "image";

    if (!isOwnedCloudinaryPublicId(publicId)) {
      return res.status(400).json({
        success: false,
        message: "Only managed Cloudinary assets inside allowed vmind folders can be deleted."
      });
    }

    const result = await safeDestroyCloudinaryAsset(publicId, {
      resourceType,
      ProductModel: Product,
      StoreConfigModel: StoreConfig
    });

    if (result.reason === "cloudinary_not_configured") {
      return res.status(503).json({
        success: false,
        message: "Cloudinary is not configured on the server."
      });
    }

    if (result.reason === "asset_still_referenced") {
      return res.status(409).json({
        success: false,
        message: "Cannot delete asset while it is still referenced by a product or store configuration."
      });
    }

    if (result.error) {
      return res.status(502).json({
        success: false,
        message: "Cloudinary failed to delete the requested asset."
      });
    }

    return res.json({
      success: true,
      ...result
    });
  } catch (error) {
    return res.status(500).json({
      success: false,
      message: "Failed to process Cloudinary asset deletion."
    });
  }
});

module.exports = router;
