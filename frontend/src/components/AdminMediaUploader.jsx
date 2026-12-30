"use client";

import React, { useState, useRef } from "react";
import { UploadCloud, X, Star, Eye, RefreshCw, Image as ImageIcon } from "lucide-react";
import { apiRequest } from "@/utils/api";
import { optimizeMediaUrl } from "@/utils/media";
import { useLoading } from "@/hooks/useAsyncAction";
import { InlineLoader, UploadProgress } from "@/components/LoadingUI";

const ALLOWED_IMAGE_MIME = ["image/jpeg", "image/jpg", "image/png", "image/webp", "image/avif"];
const MAX_IMAGE_SIZE = 10 * 1024 * 1024; // 10 MB

export default function AdminMediaUploader({
  primaryImage = "",
  primaryImagePublicId = "",
  hoverImage = "",
  hoverImagePublicId = "",
  galleryMedia = [],
  onChange,
  folder = "vmind/products",
  disabled = false
}) {
  const fileInputRef = useRef(null);
  const replaceTargetIndexRef = useRef(null);

  const [isDragging, setIsDragging] = useState(false);
  const [uploadingCount, setUploadingCount] = useState(0);
  const [replacingIndex, setReplacingIndex] = useState(null);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [statusMessage, setStatusMessage] = useState(null); // { type: 'error' | 'success', text }
  const [sessionUploadedIds, setSessionUploadedIds] = useState([]);
  const { isLoading, runWithLock } = useLoading();

  // Normalize unified gallery list from props so legacy products without galleryMedia display cleanly
  const items = React.useMemo(() => {
    if (Array.isArray(galleryMedia) && galleryMedia.length > 0) {
      return galleryMedia.filter((m) => m && m.url);
    }
    const fallback = [];
    if (primaryImage) {
      fallback.push({ url: primaryImage, publicId: primaryImagePublicId || "" });
    }
    if (hoverImage && hoverImage !== primaryImage) {
      fallback.push({ url: hoverImage, publicId: hoverImagePublicId || "" });
    }
    return fallback;
  }, [galleryMedia, primaryImage, primaryImagePublicId, hoverImage, hoverImagePublicId]);

  const emitChange = (nextItems, nextPrimaryUrl, nextPrimaryPid, nextHoverUrl, nextHoverPid) => {
    if (!onChange) return;
    const cleanItems = nextItems.filter((m) => m && m.url);
    const resolvedPrimaryUrl = nextPrimaryUrl || cleanItems[0]?.url || "";
    const resolvedPrimaryPid =
      nextPrimaryUrl && nextPrimaryPid !== undefined
        ? nextPrimaryPid
        : cleanItems.find((i) => i.url === resolvedPrimaryUrl)?.publicId || "";

    const resolvedHoverUrl = nextHoverUrl || cleanItems[1]?.url || resolvedPrimaryUrl;
    const resolvedHoverPid =
      nextHoverUrl && nextHoverPid !== undefined
        ? nextHoverPid
        : cleanItems.find((i) => i.url === resolvedHoverUrl)?.publicId || "";

    onChange({
      primaryImage: resolvedPrimaryUrl,
      primaryImagePublicId: resolvedPrimaryPid,
      hoverImage: resolvedHoverUrl,
      hoverImagePublicId: resolvedHoverPid,
      gallery: cleanItems.map((i) => i.url),
      galleryMedia: cleanItems
    });
  };

  const uploadSingleFile = async (file) => {
    if (!ALLOWED_IMAGE_MIME.includes(file.type.toLowerCase())) {
      throw new Error(`Unsupported file type "${file.name}". Use JPG, PNG, WebP, or AVIF.`);
    }
    if (file.size > MAX_IMAGE_SIZE) {
      throw new Error(`"${file.name}" exceeds the 10 MB size limit.`);
    }

    // 1. Request authenticated short-lived upload signature from Express backend
    const sigRes = await apiRequest("/media/signature", {
      method: "POST",
      body: JSON.stringify({
        resourceType: "image",
        folder,
        mimeType: file.type,
        fileSize: file.size
      })
    });

    if (!sigRes?.success || !sigRes.signature || !sigRes.uploadUrl) {
      throw new Error(sigRes?.message || "Failed to obtain signed Cloudinary upload token.");
    }

    // 2. Direct signed upload to Cloudinary with live progress tracking
    const cloudinaryData = await new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      const formData = new FormData();
      formData.append("file", file);
      formData.append("api_key", sigRes.apiKey);
      formData.append("timestamp", String(sigRes.timestamp));
      formData.append("signature", sigRes.signature);
      formData.append("folder", sigRes.folder);
      formData.append("allowed_formats", sigRes.allowedFormats.join(","));

      xhr.open("POST", sigRes.uploadUrl, true);
      xhr.upload.onprogress = (evt) => {
        if (evt.lengthComputable) {
          setUploadProgress(Math.round((evt.loaded / evt.total) * 100));
        }
      };
      xhr.onload = () => {
        try {
          const parsed = JSON.parse(xhr.responseText || "{}");
          if (xhr.status >= 200 && xhr.status < 300 && parsed.secure_url && parsed.public_id) {
            resolve(parsed);
          } else {
            reject(new Error(parsed?.error?.message || "Cloudinary upload failed."));
          }
        } catch {
          reject(new Error("Unexpected response from Cloudinary upload API."));
        }
      };
      xhr.onerror = () => reject(new Error("Network error while uploading to Cloudinary."));
      xhr.send(formData);
    });

    // 3. Validate returned Cloudinary URL & publicId with backend
    const validateRes = await apiRequest("/media/validate", {
      method: "POST",
      body: JSON.stringify({
        secureUrl: cloudinaryData.secure_url,
        publicId: cloudinaryData.public_id,
        resourceType: cloudinaryData.resource_type || "image",
        format: cloudinaryData.format,
        bytes: cloudinaryData.bytes,
        width: cloudinaryData.width,
        height: cloudinaryData.height
      })
    });

    if (!validateRes?.success || !validateRes.asset) {
      throw new Error(validateRes?.message || "Uploaded asset metadata failed verification.");
    }

    return {
      url: validateRes.asset.url,
      publicId: validateRes.asset.publicId
    };
  };

  const handleFilesSelected = async (fileList) => {
    if (disabled) return;
    const files = Array.from(fileList || []).filter(Boolean);
    if (files.length === 0) return;

    await runWithLock("upload", async () => {
      const replaceIndex = replaceTargetIndexRef.current;
      replaceTargetIndexRef.current = null;

      setStatusMessage(null);
      setUploadingCount(files.length);
      setReplacingIndex(replaceIndex);
      setUploadProgress(0);

      try {
        const uploaded = [];
        for (let i = 0; i < files.length; i++) {
          setUploadProgress(0);
          const asset = await uploadSingleFile(files[i]);
          uploaded.push(asset);
          setSessionUploadedIds((prev) => [...prev, asset.publicId]);
        }

        let nextItems = [...items];
        let nextPrimaryUrl = primaryImage;
        let nextPrimaryPid = primaryImagePublicId;
        let nextHoverUrl = hoverImage;
        let nextHoverPid = hoverImagePublicId;

        if (replaceIndex !== null && replaceIndex >= 0 && replaceIndex < nextItems.length && uploaded[0]) {
          const replaced = nextItems[replaceIndex];
          const replacement = uploaded[0];
          nextItems[replaceIndex] = replacement;
          if (replaced.url === primaryImage) {
            nextPrimaryUrl = replacement.url;
            nextPrimaryPid = replacement.publicId;
          }
          if (replaced.url === hoverImage) {
            nextHoverUrl = replacement.url;
            nextHoverPid = replacement.publicId;
          }
          if (uploaded.length > 1) {
            nextItems = [...nextItems, ...uploaded.slice(1)];
          }
        } else {
          nextItems = [...nextItems, ...uploaded];
          if (!nextPrimaryUrl && uploaded[0]) {
            nextPrimaryUrl = uploaded[0].url;
            nextPrimaryPid = uploaded[0].publicId;
          }
          if ((!nextHoverUrl || nextHoverUrl === nextPrimaryUrl) && (uploaded[1] || nextItems[1])) {
            const second = uploaded[1] || nextItems.find((m) => m.url !== nextPrimaryUrl);
            if (second) {
              nextHoverUrl = second.url;
              nextHoverPid = second.publicId;
            }
          }
        }

        emitChange(nextItems, nextPrimaryUrl, nextPrimaryPid, nextHoverUrl, nextHoverPid);
        setStatusMessage({
          type: "success",
          text: `${uploaded.length} image${uploaded.length > 1 ? "s" : ""} uploaded and verified with Cloudinary.`
        });
      } catch (err) {
        setStatusMessage({
          type: "error",
          text: err.message || "Failed to upload image."
        });
      } finally {
        setUploadingCount(0);
        setReplacingIndex(null);
        setUploadProgress(0);
        if (fileInputRef.current) fileInputRef.current.value = "";
      }
    });
  };

  const handleSetPrimary = (item) => {
    emitChange(items, item.url, item.publicId || "", hoverImage, hoverImagePublicId);
  };

  const handleSetHover = (item) => {
    emitChange(items, primaryImage, primaryImagePublicId, item.url, item.publicId || "");
  };

  const handleRemoveItem = async (item, index) => {
    const deleteKey = `remove:${item.publicId || index}`;
    await runWithLock(deleteKey, async () => {
      const nextItems = items.filter((_, idx) => idx !== index);
      const nextPrimaryUrl = item.url === primaryImage ? nextItems[0]?.url || "" : primaryImage;
      const nextPrimaryPid =
        item.url === primaryImage ? nextItems[0]?.publicId || "" : primaryImagePublicId;
      const nextHoverUrl =
        item.url === hoverImage ? nextItems[1]?.url || nextPrimaryUrl : hoverImage;
      const nextHoverPid =
        item.url === hoverImage
          ? nextItems[1]?.publicId || nextPrimaryPid
          : hoverImagePublicId;

      emitChange(nextItems, nextPrimaryUrl, nextPrimaryPid, nextHoverUrl, nextHoverPid);

      // If this asset was uploaded in the current unsaved modal session, clean it up cleanly if unreferenced
      if (item.publicId && sessionUploadedIds.includes(item.publicId)) {
        try {
          await apiRequest("/media/asset", {
            method: "DELETE",
            body: JSON.stringify({ publicId: item.publicId, resourceType: "image" })
          });
        } catch {
          // Ignore if referenced or server deferred deletion
        }
      }
    });
  };

  const isUploading = isLoading("upload") || uploadingCount > 0;

  const triggerReplace = (index) => {
    if (disabled || isUploading) return;
    replaceTargetIndexRef.current = index;
    if (fileInputRef.current) {
      fileInputRef.current.multiple = false;
      fileInputRef.current.click();
    }
  };

  const triggerSelectNew = () => {
    if (disabled || isUploading) return;
    replaceTargetIndexRef.current = null;
    if (fileInputRef.current) {
      fileInputRef.current.multiple = true;
      fileInputRef.current.click();
    }
  };

  return (
    <div className="admin-uploader-wrap">
      <input
        ref={fileInputRef}
        type="file"
        accept="image/jpeg,image/png,image/webp,image/avif"
        multiple
        style={{ display: "none" }}
        onChange={(e) => handleFilesSelected(e.target.files)}
      />

      {/* Drag & Drop Zone */}
      <div
        role="button"
        tabIndex={0}
        onClick={triggerSelectNew}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            triggerSelectNew();
          }
        }}
        onDragOver={(e) => {
          e.preventDefault();
          if (!disabled && !isUploading) setIsDragging(true);
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setIsDragging(false);
          if (!disabled && !isUploading) handleFilesSelected(e.dataTransfer.files);
        }}
        className={`admin-media-dropzone ${isDragging ? "dragging" : ""} ${disabled || isUploading ? "disabled" : ""}`}
      >
        {isUploading ? (
          <InlineLoader size={20} label={`Uploading to Cloudinary (${uploadProgress}%)...`} />
        ) : (
          <>
            <UploadCloud style={{ width: "22px", height: "22px", color: "var(--adm-accent-text)" }} />
            <div style={{ fontSize: "12px", fontWeight: "700", color: "var(--adm-text)" }}>
              Drop product images here or click to browse
            </div>
          </>
        )}
        <div style={{ fontSize: "10px", color: "var(--adm-text-dim)" }}>
          Supports JPG, PNG, WebP, AVIF up to 10 MB &bull; Signed Cloudinary Upload
        </div>
      </div>

      {/* Unified Upload Progress & Feedback State */}
      {(isUploading || statusMessage) && (
        <UploadProgress
          progress={isUploading ? Math.max(uploadProgress, 5) : 0}
          label={`Uploading ${uploadingCount} image${uploadingCount > 1 ? "s" : ""}...`}
          error={statusMessage?.type === "error" ? statusMessage.text : ""}
          success={statusMessage?.type === "success" ? statusMessage.text : ""}
        />
      )}

      {/* Gallery Grid */}
      {items.length > 0 ? (
        <div className="admin-media-grid">
          {items.map((item, idx) => {
            const isPrimary = item.url === primaryImage;
            const isHover = item.url === hoverImage;
            return (
              <div key={`${item.url}-${idx}`} className="admin-media-card">
                <div className="admin-media-thumb-wrap">
                  <img
                    src={optimizeMediaUrl(item.url, { width: 320 })}
                    alt={`Product asset ${idx + 1}`}
                    className="admin-media-thumb"
                  />
                  <div className="admin-media-badges">
                    {isPrimary && <span className="admin-media-tag primary">Primary</span>}
                    {isHover && <span className="admin-media-tag hover">Hover</span>}
                    {!item.publicId && <span className="admin-media-tag local">Local</span>}
                  </div>
                </div>

                <div className="admin-media-actions">
                  <button
                    type="button"
                    onClick={() => handleSetPrimary(item)}
                    className={`admin-media-role-btn ${isPrimary ? "active" : ""}`}
                    title="Set as Primary Image"
                  >
                    <Star style={{ width: "11px", height: "11px" }} />
                    <span>Primary</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handleSetHover(item)}
                    className={`admin-media-role-btn ${isHover ? "active" : ""}`}
                    title="Set as Hover Image"
                  >
                    <Eye style={{ width: "11px", height: "11px" }} />
                    <span>Hover</span>
                  </button>
                  <button
                    type="button"
                    disabled={isUploading || isLoading(`remove:${item.publicId || idx}`)}
                    onClick={() => triggerReplace(idx)}
                    className="admin-media-icon-btn"
                    title="Replace Image"
                  >
                    {isUploading && replacingIndex === idx ? (
                      <InlineLoader size={12} />
                    ) : (
                      <RefreshCw style={{ width: "12px", height: "12px" }} />
                    )}
                  </button>
                  <button
                    type="button"
                    disabled={isUploading || isLoading(`remove:${item.publicId || idx}`)}
                    onClick={() => handleRemoveItem(item, idx)}
                    className="admin-media-icon-btn danger"
                    title="Remove Image"
                  >
                    {isLoading(`remove:${item.publicId || idx}`) ? (
                      <InlineLoader size={12} />
                    ) : (
                      <X style={{ width: "12px", height: "12px" }} />
                    )}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      ) : (
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: "8px",
            fontSize: "11px",
            color: "var(--adm-text-dim)",
            padding: "8px 0"
          }}
        >
          <ImageIcon style={{ width: "14px", height: "14px" }} />
          <span>No gallery images selected yet. Upload an image above.</span>
        </div>
      )}
    </div>
  );
}
