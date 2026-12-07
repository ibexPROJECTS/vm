import React from "react";
import Link from "next/link";
import { ArrowRight, ShoppingBag } from "lucide-react";

export default function NotFoundPage() {
  return (
    <div className="min-h-[70vh] bg-white flex items-center justify-center px-4 py-20">
      <div className="max-w-md w-full text-center space-y-5">
        <span className="text-[11px] font-bold uppercase tracking-widest text-[#11716c]">
          404 &bull; ARCHIVE NOT FOUND
        </span>
        <h1 className="text-3xl sm:text-4xl font-extrabold uppercase tracking-tight text-neutral-900">
          Piece Unavailable
        </h1>
        <p className="text-xs sm:text-sm text-neutral-500 leading-relaxed">
          The page or product archive you requested could not be found or has rotated out of this seasonal drop.
        </p>

        <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
          <Link
            href="/shop"
            className="firvt-pill-btn bg-[#11716c] hover:bg-[#0c5652] text-white px-6 py-3 text-xs font-bold inline-flex items-center gap-2"
          >
            <ShoppingBag className="w-3.5 h-3.5" />
            <span>Explore Catalog</span>
          </Link>
          <Link
            href="/"
            className="firvt-pill-btn border border-neutral-900 text-neutral-900 hover:bg-neutral-50 px-6 py-3 text-xs font-bold inline-flex items-center gap-2"
          >
            <span>Home</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>
      </div>
    </div>
  );
}
