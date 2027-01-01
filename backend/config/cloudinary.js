const { v2: cloudinary } = require("cloudinary");

const ALLOWED_FOLDERS = ["vmind/products", "vmind/banners", "vmind/videos"];
const ALLOWED_IMAGE_FORMATS = ["jpg", "jpeg", "png", "webp", "avif"];
const ALLOWED_VIDEO_FORMATS = ["mp4", "webm", "mov"];
const MAX_IMAGE_BYTES = 10 * 1024 * 1024; // 10 MB
const MAX_VIDEO_BYTES = 50 * 1024 * 1024; // 50 MB
const LEGACY_MANIFEST_CLOUD_NAME = "dclmrpuiq";

const MIME_TO_FORMAT = {
  "image/jpeg": "jpg",
  "image/jpg": "jpg",
  "image/png": "png",
  "image/webp": "webp",
  "image/avif": "avif",
  "video/mp4": "mp4",
  "video/webm": "webm",
  "video/quicktime": "mov"
};

function getCloudinaryConfig() {
  const cloudName = String(process.env.CLOUDINARY_CLOUD_NAME || "").trim();
  const apiKey = String(process.env.CLOUDINARY_API_KEY || "").trim();
  const apiSecret = String(process.env.CLOUDINARY_API_SECRET || "").trim();
  const configured = Boolean(cloudName && apiKey && apiSecret);

  if (configured) {
    cloudinary.config({
      cloud_name: cloudName,
      api_key: apiKey,
      api_secret: apiSecret,
      secure: true
    });
  }

  return {
    cloudName,
    apiKey,
    apiSecret,
    configured
  };
}

function getPublicCloudinaryStatus() {
  const { cloudName, configured } = getCloudinaryConfig();
  return {
    configured,
    cloudName: cloudName || null,
    legacyManifestCloudName: LEGACY_MANIFEST_CLOUD_NAME,
    maxImageSizeBytes: MAX_IMAGE_BYTES,
    maxVideoSizeBytes: MAX_VIDEO_BYTES,
    allowedImageFormats: ALLOWED_IMAGE_FORMATS,
    allowedVideoFormats: ALLOWED_VIDEO_FORMATS,
    allowedFolders: ALLOWED_FOLDERS
  };
}

function normalizeFormat({ format, mimeType }) {
  if (format) {
    return String(format).trim().toLowerCase().replace(/^\./, "");
  }
  if (mimeType) {
    const cleanMime = String(mimeType).trim().toLowerCase();
    return MIME_TO_FORMAT[cleanMime] || cleanMime.split("/")[1] || "";
  }
  return "";
}

function validateUploadRequest({ resourceType = "image", folder, format, mimeType, fileSize } = {}) {
  const cleanType = String(resourceType || "image").trim().toLowerCase();
  if (cleanType !== "image" && cleanType !== "video") {
    const err = new Error("Unsupported resourceType. Allowed values: image, video.");
    err.statusCode = 400;
    throw err;
  }

  const targetFolder = String(
    folder || (cleanType === "video" ? "vmind/videos" : "vmind/products")
  ).trim();

  if (!ALLOWED_FOLDERS.includes(targetFolder)) {
    const err = new Error(`Invalid upload folder. Allowed folders: ${ALLOWED_FOLDERS.join(", ")}`);
    err.statusCode = 400;
    throw err;
  }

  const allowedFormats = cleanType === "video" ? ALLOWED_VIDEO_FORMATS : ALLOWED_IMAGE_FORMATS;
  const normalizedFormat = normalizeFormat({ format, mimeType });

  if (normalizedFormat && !allowedFormats.includes(normalizedFormat)) {
    const err = new Error(
      `Unsupported ${cleanType} format "${normalizedFormat}". Allowed formats: ${allowedFormats.join(", ")}`
    );
    err.statusCode = 400;
    throw err;
  }

  const maxFileSize = cleanType === "video" ? MAX_VIDEO_BYTES : MAX_IMAGE_BYTES;
  if (fileSize !== undefined && fileSize !== null && fileSize !== "") {
    const numericSize = Number(fileSize);
    if (!Number.isFinite(numericSize) || numericSize <= 0) {
      const err = new Error("fileSize must be a positive number in bytes.");
      err.statusCode = 400;
      throw err;
    }
    if (numericSize > maxFileSize) {
      const limitMb = Math.round(maxFileSize / (1024 * 1024));
      const err = new Error(`File size exceeds maximum ${limitMb} MB limit for ${cleanType} uploads.`);
      err.statusCode = 400;
      throw err;
    }
  }

  return {
    resourceType: cleanType,
    folder: targetFolder,
    format: normalizedFormat || null,
    allowedFormats,
    maxFileSize
  };
}

function generateSignedUploadParams(input = {}) {
  const { cloudName, apiKey, apiSecret, configured } = getCloudinaryConfig();
  if (!configured) {
    const err = new Error(
      "Cloudinary is not configured on the server. Set CLOUDINARY_CLOUD_NAME, CLOUDINARY_API_KEY, and CLOUDINARY_API_SECRET."
    );
    err.statusCode = 503;
    throw err;
  }

  const validated = validateUploadRequest(input);
  const timestamp = Math.floor(Date.now() / 1000);
  const paramsToSign = {
    timestamp,
    folder: validated.folder,
    allowed_formats: validated.allowedFormats.join(",")
  };

  const signature = cloudinary.utils.api_sign_request(paramsToSign, apiSecret);

  return {
    cloudName,
    apiKey,
    timestamp,
    signature,
    folder: validated.folder,
    resourceType: validated.resourceType,
    allowedFormats: validated.allowedFormats,
    maxFileSize: validated.maxFileSize,
    uploadUrl: `https://api.cloudinary.com/v1_1/${cloudName}/${validated.resourceType}/upload`
  };
}

function isOwnedCloudinaryPublicId(publicId) {
  if (typeof publicId !== "string") return false;
  const trimmed = publicId.trim();
  if (!trimmed || trimmed.length > 255 || trimmed.includes("..")) return false;
  return /^vmind\/(products|banners|videos)\/[a-zA-Z0-9_/-]+$/.test(trimmed);
}

function isSafeMediaUrl(url) {
  if (!url) return true;
  if (typeof url !== "string") return false;
  const trimmed = url.trim();
  if (!trimmed) return true;
  if (trimmed.startsWith("/products/") || trimmed.startsWith("/videos/") || trimmed.startsWith("/images/")) {
    return !trimmed.includes("..");
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:") return false;
    return parsed.hostname === "res.cloudinary.com";
  } catch {
    return false;
  }
}

function validateCloudinaryAssetMetadata({ url, publicId, resourceType = "image" } = {}) {
  const cleanUrl = typeof url === "string" ? url.trim() : "";
  const cleanPublicId = typeof publicId === "string" ? publicId.trim() : "";

  if (cleanUrl && !isSafeMediaUrl(cleanUrl)) {
    const err = new Error("Invalid media URL. Only local asset paths or HTTPS Cloudinary URLs are allowed.");
    err.statusCode = 400;
    throw err;
  }

  if (cleanPublicId) {
    if (!isOwnedCloudinaryPublicId(cleanPublicId)) {
      const err = new Error("Invalid Cloudinary publicId. Assets must reside inside allowed vmind folders.");
      err.statusCode = 400;
      throw err;
    }

    if (cleanUrl) {
      let parsed;
      try {
        parsed = new URL(cleanUrl);
      } catch {
        const err = new Error("Cloudinary publicId must be paired with a valid HTTPS Cloudinary URL.");
        err.statusCode = 400;
        throw err;
      }

      const { cloudName } = getCloudinaryConfig();
      const allowedCloudNames = [cloudName, LEGACY_MANIFEST_CLOUD_NAME].filter(Boolean);
      const pathParts = parsed.pathname.split("/").filter(Boolean);
      const urlCloud = pathParts[0] || "";
      if (parsed.hostname !== "res.cloudinary.com" || (allowedCloudNames.length > 0 && !allowedCloudNames.includes(urlCloud))) {
        const err = new Error("Media URL does not match this project's Cloudinary cloud.");
        err.statusCode = 400;
        throw err;
      }
      if (!parsed.pathname.includes(cleanPublicId)) {
        const err = new Error("Cloudinary URL does not match the supplied publicId.");
        err.statusCode = 400;
        throw err;
      }
    }
  }

  return {
    url: cleanUrl,
    publicId: cleanPublicId,
    resourceType: resourceType === "video" ? "video" : "image"
  };
}

function objectContainsPublicId(value, targetPublicId) {
  if (!value) return false;
  if (typeof value === "string") {
    return value.trim() === targetPublicId;
  }
  if (Array.isArray(value)) {
    return value.some((item) => objectContainsPublicId(item, targetPublicId));
  }
  if (typeof value === "object") {
    return Object.values(value).some((nested) => objectContainsPublicId(nested, targetPublicId));
  }
  return false;
}

async function isCloudinaryAssetReferenced(
  publicId,
  { ProductModel, StoreConfigModel, excludeProductId = null, excludeConfigKey = null } = {}
) {
  if (!isOwnedCloudinaryPublicId(publicId)) {
    return false;
  }

  if (ProductModel) {
    const query = {
      $or: [
        { primaryImagePublicId: publicId },
        { hoverImagePublicId: publicId },
        { videoPublicId: publicId },
        { "galleryMedia.publicId": publicId }
      ]
    };
    if (excludeProductId) {
      query.id = { $ne: excludeProductId };
    }
    const existingProduct = await ProductModel.findOne(query).select("id").lean();
    if (existingProduct) return true;
  }

  if (StoreConfigModel) {
    const cfgQuery = excludeConfigKey ? { key: { $ne: excludeConfigKey } } : {};
    const configs = await StoreConfigModel.find(cfgQuery).select("key data").lean();
    for (const cfg of configs) {
      if (objectContainsPublicId(cfg.data, publicId)) {
        return true;
      }
    }
  }

  return false;
}

async function safeDestroyCloudinaryAsset(
  publicId,
  {
    resourceType = "image",
    ProductModel,
    StoreConfigModel,
    excludeProductId = null,
    excludeConfigKey = null
  } = {}
) {
  if (!isOwnedCloudinaryPublicId(publicId)) {
    return { deleted: false, skipped: true, reason: "not_managed_cloudinary_asset" };
  }

  const { configured } = getCloudinaryConfig();
  if (!configured) {
    return { deleted: false, skipped: true, reason: "cloudinary_not_configured" };
  }

  try {
    const referenced = await isCloudinaryAssetReferenced(publicId, {
      ProductModel,
      StoreConfigModel,
      excludeProductId,
      excludeConfigKey
    });
    if (referenced) {
      return { deleted: false, skipped: true, reason: "asset_still_referenced" };
    }

    const cleanResourceType = resourceType === "video" ? "video" : "image";
    const result = await cloudinary.uploader.destroy(publicId, {
      resource_type: cleanResourceType,
      invalidate: true
    });

    return {
      deleted: result?.result === "ok",
      skipped: false,
      result: result?.result || "unknown",
      publicId
    };
  } catch (error) {
    console.error(`[Cloudinary] Failed safe destroy for ${publicId}:`, error.message);
    return {
      deleted: false,
      skipped: false,
      error: "cloudinary_destroy_failed"
    };
  }
}

module.exports = {
  cloudinary,
  ALLOWED_FOLDERS,
  ALLOWED_IMAGE_FORMATS,
  ALLOWED_VIDEO_FORMATS,
  MAX_IMAGE_BYTES,
  MAX_VIDEO_BYTES,
  getCloudinaryConfig,
  getPublicCloudinaryStatus,
  validateUploadRequest,
  generateSignedUploadParams,
  isOwnedCloudinaryPublicId,
  isSafeMediaUrl,
  validateCloudinaryAssetMetadata,
  isCloudinaryAssetReferenced,
  safeDestroyCloudinaryAsset
};
