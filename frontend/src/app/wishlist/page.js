"use client";

import React from "react";
import Link from "next/link";
import { useCart } from "@/context/CartContext";
import { formatPrice } from "@/utils/currency";
import { InlineLoader } from "@/components/LoadingUI";
import { Heart, ShoppingBag, Trash2, ArrowRight } from "lucide-react";

export default function WishlistPage() {
  const { wishlistProducts, toggleWishlist, isWishlistLoading, setQuickAddProduct, addToCart } = useCart();

  return (
    <div className="min-h-screen bg-white">
      <div className="ec-wishlist-hero">
        <div className="max-w-7xl mx-auto px-4 space-y-2">
          <p className="text-[11px] font-bold tracking-widest uppercase text-[#11716c]">
            CURATED WARDROBE
          </p>
          <h1 className="text-3xl sm:text-4xl font-extrabold uppercase tracking-tight">
            Saved Wishlist ({wishlistProducts.length})
          </h1>
          <p className="text-xs sm:text-sm text-neutral-400 max-w-lg mx-auto">
            Pieces you love, synced seamlessly across your shopping sessions and member account.
          </p>
        </div>
      </div>

      <div className="ec-wishlist-grid">
        {wishlistProducts.length === 0 ? (
          <div className="text-center py-16 space-y-4">
            <div
              style={{
                width: "64px",
                height: "64px",
                borderRadius: "9999px",
                background: "#f5f5f5",
                color: "#a3a3a3",
                display: "inline-flex",
                alignItems: "center",
                justifyContent: "center"
              }}
            >
              <Heart className="w-7 h-7" />
            </div>
            <h2 className="text-xl font-extrabold uppercase text-neutral-900">
              Your Wishlist is Empty
            </h2>
            <p className="text-xs text-neutral-500 max-w-sm mx-auto">
              Tap the heart icon on any heavyweight tee, hoodie, or cargo trouser to save it here for later.
            </p>
            <Link
              href="/shop"
              className="firvt-pill-btn bg-[#11716c] hover:bg-[#0c5652] text-white px-7 py-3 text-xs font-bold inline-flex items-center gap-2"
            >
              <span>Explore Shop</span>
              <ArrowRight className="w-4 h-4" />
            </Link>
          </div>
        ) : (
          <div className="ec-wishlist-cards">
            {wishlistProducts.map((product) => {
              const stockCount = typeof product.stock === "number" ? product.stock : 15;
              const isOutOfStock = stockCount <= 0;
              return (
                <div
                  key={product.id}
                  style={{
                    border: "1px solid #e5e5e5",
                    borderRadius: "10px",
                    overflow: "hidden",
                    background: "#ffffff",
                    display: "flex",
                    flexDirection: "column"
                  }}
                >
                  <div className="relative aspect-square bg-[#f6f6f6]">
                    <Link href={`/products/${product.id}`} className="block w-full h-full">
                      <img
                        src={product.primaryImage}
                        alt={product.name}
                        className="w-full h-full object-cover"
                      />
                    </Link>
                    <button
                      type="button"
                      disabled={isWishlistLoading(product.id)}
                      aria-busy={isWishlistLoading(product.id)}
                      onClick={() => toggleWishlist(product.id)}
                      aria-label={`Remove ${product.name} from wishlist`}
                      className="ec-heart-btn active"
                      style={{ cursor: isWishlistLoading(product.id) ? "wait" : "pointer" }}
                      title="Remove from wishlist"
                    >
                      {isWishlistLoading(product.id) ? <InlineLoader size={14} /> : <Trash2 className="w-4 h-4" />}
                    </button>
                  </div>

                  <div className="p-4 flex-1 flex flex-col justify-between gap-3">
                    <div>
                      <p className="text-[10px] font-bold uppercase tracking-wider text-[#11716c]">
                        {product.category}
                      </p>
                      <Link
                        href={`/products/${product.id}`}
                        className="text-xs font-extrabold uppercase text-neutral-900 hover:text-[#11716c] line-clamp-2 mt-0.5 block"
                      >
                        {product.name}
                      </Link>
                      <div className="flex items-center gap-2 mt-1.5">
                        <span className="text-sm font-bold text-neutral-900">
                          {formatPrice(product.price)}
                        </span>
                        {product.originalPrice && product.originalPrice > product.price && (
                          <span className="text-xs text-neutral-400 line-through">
                            {formatPrice(product.originalPrice)}
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="flex gap-2">
                      <button
                        type="button"
                        disabled={isOutOfStock}
                        onClick={() => setQuickAddProduct(product)}
                        className="firvt-pill-btn flex-1 bg-[#11716c] hover:bg-[#0c5652] text-white py-2.5 text-[11px] font-bold disabled:opacity-50 cursor-pointer"
                      >
                        <ShoppingBag className="w-3.5 h-3.5 mr-1.5" />
                        <span>{isOutOfStock ? "Sold Out" : "Select Size"}</span>
                      </button>
                      <button
                        type="button"
                        disabled={isOutOfStock}
                        onClick={() => addToCart(product, product.sizes?.[0] || "L", 1)}
                        className="px-3 py-2 rounded-full border border-neutral-300 text-[11px] font-bold uppercase text-neutral-800 hover:border-[#11716c] hover:text-[#11716c] disabled:opacity-50 cursor-pointer"
                        title="Instant Add default size"
                      >
                        + Bag
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
