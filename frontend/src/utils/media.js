/**
 * Centralized Media Asset & Video CDN Configuration
 * 
 * Supports seamless integration with Cloudinary or external CDNs.
 * When NEXT_PUBLIC_CLOUDINARY_CLOUD_NAME or NEXT_PUBLIC_MEDIA_URL is provided,
 * video paths are dynamically resolved to the remote CDN.
 * Otherwise, falls back gracefully to local paths and high-res poster images.
 */

let REMOTE_URLS = {};
try {
  REMOTE_URLS = require("./cloudinary_urls.json");
} catch (e) {
  // Not uploaded yet
}

const CLOUDINARY_CLOUD_NAME = process.env.NEXT_PUBLIC_CLOUDINARY_CLOUD_NAME || "";
const CUSTOM_MEDIA_CDN = process.env.NEXT_PUBLIC_MEDIA_URL || "";

/**
 * Resolves a video asset path to either a CDN URL (if configured) or local path.
 * 
 * @param {string} localPath - The local relative path (e.g. "/videos/hero_reel.mp4")
 * @returns {string} - The fully resolved URL or local fallback path
 */
export function getVideoUrl(localPath) {
  if (!localPath) return "";
  
  // If already an absolute URL (e.g. https://...), return directly
  if (localPath.startsWith("http://") || localPath.startsWith("https://")) {
    return localPath;
  }

  // 1. Check generated Cloudinary URLs map first
  const filename = localPath.split("/").pop();
  if (REMOTE_URLS && REMOTE_URLS[filename]) {
    return REMOTE_URLS[filename];
  }

  // Normalize path without leading slash
  const cleanPath = localPath.startsWith("/") ? localPath.slice(1) : localPath;

  // 1. If custom media CDN URL is provided (e.g. https://res.cloudinary.com/my-cloud/video/upload/)
  if (CUSTOM_MEDIA_CDN) {
    const base = CUSTOM_MEDIA_CDN.endsWith("/") ? CUSTOM_MEDIA_CDN : `${CUSTOM_MEDIA_CDN}/`;
    return `${base}${cleanPath}`;
  }

  // 2. If Cloudinary Cloud Name is provided
  if (CLOUDINARY_CLOUD_NAME) {
    return `https://res.cloudinary.com/${CLOUDINARY_CLOUD_NAME}/video/upload/vmind/${cleanPath}`;
  }

  // 3. Default fallback to local public path
  return localPath;
}

/**
 * Applies Cloudinary delivery optimizations (f_auto, q_auto) to res.cloudinary.com URLs.
 * Local paths (e.g. "/products/...") and non-Cloudinary URLs are returned untouched.
 *
 * @param {string} url - Asset URL or local path
 * @param {object} [options] - Optional width, height, crop
 * @returns {string} - Optimized URL or original path
 */
export function optimizeMediaUrl(url, options = {}) {
  if (!url || typeof url !== "string") return url || "";
  const trimmed = url.trim();
  if (!trimmed.startsWith("https://res.cloudinary.com/")) {
    return trimmed;
  }

  const uploadMarker = "/upload/";
  const markerIdx = trimmed.indexOf(uploadMarker);
  if (markerIdx === -1) return trimmed;

  const prefix = trimmed.slice(0, markerIdx + uploadMarker.length);
  const rest = trimmed.slice(markerIdx + uploadMarker.length);
  if (!rest) return trimmed;

  const firstSegment = rest.split("/")[0] || "";
  if (firstSegment.includes("f_auto") && firstSegment.includes("q_auto")) {
    return trimmed;
  }

  const transforms = ["f_auto", "q_auto"];
  if (options.width) transforms.push(`w_${options.width}`);
  if (options.height) transforms.push(`h_${options.height}`);
  if (options.crop) transforms.push(`c_${options.crop}`);

  return `${prefix}${transforms.join(",")}/${rest}`;
}

/**
 * Maps known video identifiers to their corresponding campaign and poster assets.
 */
export const VIDEO_MANIFEST = {
  hero_reel: {
    filename: "hero_reel.mp4",
    localPath: "/videos/hero_reel.mp4",
    poster: "/products/sku-09/image_1.jpg",
    title: "V-MIND FASHION Hero Campaign"
  },
  campaign_winter_1: {
    filename: "campaign_winter_1.mp4",
    localPath: "/videos/campaign_winter_1.mp4",
    poster: "/products/sku-03/image_1.jpg",
    title: "Winter Collection '26 Showcase"
  },
  campaign_winter_2: {
    filename: "campaign_winter_2.mp4",
    localPath: "/videos/campaign_winter_2.mp4",
    poster: "/products/sku-02/image_1.jpg",
    title: "Waffle Texture Details"
  },
  campaign_winter_3: {
    filename: "campaign_winter_3.mp4",
    localPath: "/videos/campaign_winter_3.mp4",
    poster: "/products/sku-03/image_1.jpg",
    title: "Winter Fleece Movement"
  },
  campaign_winter_4: {
    filename: "campaign_winter_4.mp4",
    localPath: "/videos/campaign_winter_4.mp4",
    poster: "/products/sku-05/image_1.jpg",
    title: "Tactical Cargo Stack"
  },
  campaign_winter_5: {
    filename: "campaign_winter_5.mp4",
    localPath: "/videos/campaign_winter_5.mp4",
    poster: "/products/sku-08/image_1.jpg",
    title: "Utility Hardware Lookbook"
  },
  promo_reel_1: {
    filename: "promo_reel_1.mp4",
    localPath: "/videos/promo_reel_1.mp4",
    poster: "/products/sku-01/image_1.jpg",
    title: "Street Silhouette '26"
  },
  promo_reel_2: {
    filename: "promo_reel_2.mp4",
    localPath: "/videos/promo_reel_2.mp4",
    poster: "/products/sku-04/image_1.jpg",
    title: "Washed Slate Lookbook"
  }
};
