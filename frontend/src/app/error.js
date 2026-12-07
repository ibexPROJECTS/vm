"use client";

import React, { useEffect } from "react";
import Link from "next/link";
import { RotateCcw, ArrowLeft } from "lucide-react";

export default function GlobalError({ error, reset }) {
  useEffect(() => {
    console.error("Application error boundary caught:", error);
  }, [error]);

  return (
    <div className="min-h-[70vh] bg-white flex items-center justify-center px-4 py-20">
      <div className="max-w-md w-full text-center space-y-5">
        <span className="text-[11px] font-bold uppercase tracking-widest text-[#11716c]">
          V-MIND FASHION &bull; RECOVERY
        </span>
        <h1 className="text-2xl sm:text-3xl font-extrabold uppercase tracking-tight text-neutral-900">
          Something Went Wrong
        </h1>
        <p className="text-xs sm:text-sm text-neutral-500 leading-relaxed">
          We encountered an unexpected display interruption. Your shopping bag and wishlist remain safely preserved.
        </p>

        <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
          <button
            type="button"
            onClick={() => reset()}
            className="firvt-pill-btn bg-[#11716c] hover:bg-[#0c5652] text-white px-6 py-3 text-xs font-bold cursor-pointer inline-flex items-center gap-2"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Try Again</span>
          </button>
          <Link
            href="/"
            className="firvt-pill-btn border border-neutral-900 text-neutral-900 hover:bg-neutral-50 px-6 py-3 text-xs font-bold inline-flex items-center gap-2"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Back to Home</span>
          </Link>
        </div>
      </div>
    </div>
  );
}
