"use client";

import React from "react";
import { Loader2, AlertCircle, CheckCircle2 } from "lucide-react";

export function InlineLoader({ size = 14, label = "", className = "", style = {} }) {
  return (
    <span
      className={`vmind-inline-loader ${className}`}
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: "6px",
        ...style
      }}
      role="status"
      aria-live="polite"
    >
      <Loader2
        className="vmind-spin"
        style={{ width: `${size}px`, height: `${size}px`, flexShrink: 0 }}
      />
      {label ? <span>{label}</span> : null}
    </span>
  );
}

export function LoadingButton({
  loading = false,
  loadingText = "Processing...",
  disabled = false,
  children,
  className = "",
  style = {},
  type = "button",
  spinnerSize = 14,
  onClick,
  ...rest
}) {
  const isDisabled = Boolean(loading || disabled);
  return (
    <button
      type={type}
      disabled={isDisabled}
      aria-busy={Boolean(loading)}
      onClick={loading ? undefined : onClick}
      className={className}
      style={{
        display: style.display || "inline-flex",
        alignItems: "center",
        justifyContent: "center",
        gap: "6px",
        opacity: loading ? 0.9 : disabled ? 0.6 : style.opacity,
        cursor: loading ? "wait" : isDisabled ? "not-allowed" : style.cursor || "pointer",
        ...style
      }}
      {...rest}
    >
      {loading ? (
        <>
          <Loader2
            className="vmind-spin"
            style={{ width: `${spinnerSize}px`, height: `${spinnerSize}px`, flexShrink: 0 }}
          />
          <span>{loadingText}</span>
        </>
      ) : (
        children
      )}
    </button>
  );
}

export function SectionLoader({ label = "Loading...", subtitle = "", minHeight = "140px" }) {
  return (
    <div
      role="status"
      aria-live="polite"
      style={{
        minHeight,
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        gap: "10px",
        padding: "24px",
        textAlign: "center"
      }}
    >
      <Loader2
        className="vmind-spin"
        style={{ width: "22px", height: "22px", color: "#11716c" }}
      />
      <div style={{ fontSize: "12px", fontWeight: 700, letterSpacing: "0.06em", textTransform: "uppercase" }}>
        {label}
      </div>
      {subtitle ? (
        <div style={{ fontSize: "11px", opacity: 0.72, maxWidth: "360px" }}>{subtitle}</div>
      ) : null}
    </div>
  );
}

export function PageLoader({ label = "Loading V-MIND Fashion..." }) {
  return (
    <div
      role="status"
      aria-live="polite"
      style={{
        minHeight: "65vh",
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        gap: "12px",
        padding: "40px 16px"
      }}
    >
      <Loader2
        className="vmind-spin"
        style={{ width: "28px", height: "28px", color: "#11716c" }}
      />
      <span
        style={{
          fontSize: "11px",
          fontWeight: 800,
          letterSpacing: "0.14em",
          textTransform: "uppercase"
        }}
      >
        {label}
      </span>
    </div>
  );
}

export function SkeletonLoader({ variant = "cards", count = 4, rows = 5 }) {
  if (variant === "table") {
    return (
      <div style={{ display: "flex", flexDirection: "column", gap: "10px", padding: "16px" }} aria-busy="true">
        {Array.from({ length: rows }).map((_, i) => (
          <div
            key={i}
            style={{
              display: "grid",
              gridTemplateColumns: "2fr 1fr 1fr 1fr",
              gap: "12px",
              alignItems: "center",
              padding: "10px 0"
            }}
          >
            <div className="vmind-skeleton" style={{ height: "18px", borderRadius: "6px" }} />
            <div className="vmind-skeleton" style={{ height: "16px", borderRadius: "6px" }} />
            <div className="vmind-skeleton" style={{ height: "16px", borderRadius: "6px" }} />
            <div className="vmind-skeleton" style={{ height: "16px", borderRadius: "6px" }} />
          </div>
        ))}
      </div>
    );
  }

  if (variant === "lines") {
    return (
      <div style={{ display: "flex", flexDirection: "column", gap: "10px" }} aria-busy="true">
        {Array.from({ length: rows }).map((_, i) => (
          <div
            key={i}
            className="vmind-skeleton"
            style={{
              height: i === 0 ? "20px" : "14px",
              width: i === rows - 1 ? "65%" : "100%",
              borderRadius: "6px"
            }}
          />
        ))}
      </div>
    );
  }

  return (
    <div
      aria-busy="true"
      style={{
        display: "grid",
        gridTemplateColumns: `repeat(auto-fill, minmax(200px, 1fr))`,
        gap: "16px",
        width: "100%"
      }}
    >
      {Array.from({ length: count }).map((_, i) => (
        <div key={i} style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
          <div className="vmind-skeleton" style={{ width: "100%", aspectRatio: "1 / 1", borderRadius: "6px" }} />
          <div className="vmind-skeleton" style={{ height: "14px", width: "80%", borderRadius: "4px" }} />
          <div className="vmind-skeleton" style={{ height: "12px", width: "45%", borderRadius: "4px" }} />
        </div>
      ))}
    </div>
  );
}

export function UploadProgress({ progress = 0, label = "Uploading...", error = "", success = "" }) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "8px", width: "100%" }}>
      {progress > 0 && !error && !success && (
        <div style={{ display: "flex", flexDirection: "column", gap: "5px" }}>
          <div style={{ display: "flex", justifyContent: "space-between", fontSize: "11px", fontWeight: 700 }}>
            <span>{label}</span>
            <span>{Math.min(100, Math.max(0, Math.round(progress)))}%</span>
          </div>
          <div
            style={{
              width: "100%",
              height: "6px",
              borderRadius: "9999px",
              background: "rgba(128,128,128,0.22)",
              overflow: "hidden"
            }}
          >
            <div
              style={{
                width: `${Math.min(100, Math.max(0, progress))}%`,
                height: "100%",
                backgroundColor: "#11716c",
                transition: "width 0.15s ease"
              }}
            />
          </div>
        </div>
      )}

      {error ? (
        <div
          role="alert"
          style={{
            display: "flex",
            alignItems: "center",
            gap: "8px",
            padding: "8px 12px",
            borderRadius: "8px",
            fontSize: "11px",
            fontWeight: 600,
            backgroundColor: "rgba(244, 63, 94, 0.12)",
            border: "1px solid rgba(244, 63, 94, 0.3)",
            color: "#e11d48"
          }}
        >
          <AlertCircle style={{ width: "14px", height: "14px", flexShrink: 0 }} />
          <span>{error}</span>
        </div>
      ) : null}

      {success ? (
        <div
          role="status"
          style={{
            display: "flex",
            alignItems: "center",
            gap: "8px",
            padding: "8px 12px",
            borderRadius: "8px",
            fontSize: "11px",
            fontWeight: 600,
            backgroundColor: "rgba(16, 185, 129, 0.12)",
            border: "1px solid rgba(16, 185, 129, 0.3)",
            color: "#059669"
          }}
        >
          <CheckCircle2 style={{ width: "14px", height: "14px", flexShrink: 0 }} />
          <span>{success}</span>
        </div>
      ) : null}
    </div>
  );
}
