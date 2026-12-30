"use client";

import React, { useState, useMemo, useEffect, Suspense } from "react";
import { useSearchParams } from "next/navigation";
import { PRODUCTS, COLLECTIONS } from "@/data/products";
import { useCart } from "@/context/CartContext";
import ProductCard from "@/components/ProductCard";
import { InlineLoader, SkeletonLoader } from "@/components/LoadingUI";
import { ChevronDown, Search, X, SlidersHorizontal } from "lucide-react";

function ShopContent() {
  const { products: contextProducts, isLoadingProducts } = useCart();
  const catalog = contextProducts && contextProducts.length > 0 ? contextProducts : PRODUCTS;
  const searchParams = useSearchParams();
  const collectionParam = searchParams.get("collection");
  const categoryParam = searchParams.get("category");
  const maxPriceParam = searchParams.get("maxPrice");
  const searchParam = searchParams.get("search") || "";

  const [selectedCategory, setSelectedCategory] = useState(
    collectionParam || categoryParam || "all"
  );
  const [selectedSize, setSelectedSize] = useState("all");
  const [priceFilter, setPriceFilter] = useState(maxPriceParam ? String(maxPriceParam) : "all");
  const [inStockOnly, setInStockOnly] = useState(false);
  const [searchQuery, setSearchQuery] = useState(searchParam);
  const [sortBy, setSortBy] = useState("featured");

  // Keep category, price & search in sync with URL search params
  useEffect(() => {
    setSelectedCategory(collectionParam || categoryParam || "all");
    if (maxPriceParam) setPriceFilter(String(maxPriceParam));
    if (searchParam) setSearchQuery(searchParam);
  }, [collectionParam, categoryParam, maxPriceParam, searchParam]);

  // Filter products
  const filteredProducts = useMemo(() => {
    const cleanSearch = searchQuery.trim().toLowerCase();

    return catalog
      .filter((product) => {
        if (selectedCategory !== "all") {
          const matchesCategory = product.category === selectedCategory;
          const matchesCollection = product.collections?.includes(selectedCategory);
          if (!matchesCategory && !matchesCollection) {
            return false;
          }
        }

        if (selectedSize !== "all") {
          if (!product.sizes?.includes(selectedSize)) return false;
        }

        if (priceFilter === "1499" && product.price > 1499) return false;
        if (priceFilter === "1999" && product.price > 1999) return false;
        if (priceFilter === "2000+" && product.price < 2000) return false;
        if (
          priceFilter !== "all" &&
          priceFilter !== "1499" &&
          priceFilter !== "1999" &&
          priceFilter !== "2000+"
        ) {
          const max = parseFloat(priceFilter);
          if (!Number.isNaN(max) && product.price > max) return false;
        }

        if (inStockOnly && typeof product.stock === "number" && product.stock <= 0) {
          return false;
        }

        if (cleanSearch) {
          const haystack = `${product.name || ""} ${product.category || ""} ${product.subtitle || ""} ${product.tag || ""}`.toLowerCase();
          if (!haystack.includes(cleanSearch)) return false;
        }

        return true;
      })
      .sort((a, b) => {
        if (sortBy === "price-low") return a.price - b.price;
        if (sortBy === "price-high") return b.price - a.price;
        if (sortBy === "rating") return (b.rating || 0) - (a.rating || 0);
        if (sortBy === "newest") return (b.isNew ? 1 : 0) - (a.isNew ? 1 : 0);
        return 0;
      });
  }, [catalog, selectedCategory, selectedSize, priceFilter, inStockOnly, searchQuery, sortBy]);

  const hasActiveFilters =
    selectedCategory !== "all" ||
    selectedSize !== "all" ||
    priceFilter !== "all" ||
    inStockOnly ||
    searchQuery.trim() !== "";

  const resetAllFilters = () => {
    setSelectedCategory("all");
    setSelectedSize("all");
    setPriceFilter("all");
    setInStockOnly(false);
    setSearchQuery("");
    setSortBy("featured");
  };

  // Current collection info
  const currentCollection = COLLECTIONS.find((c) => c.id === selectedCategory);

  const filterTabs = [
    { id: "all", label: "All Apparel" },
    { id: "new-arrivals", label: "New Arrivals" },
    { id: "best-sellers", label: "Best Sellers" },
    { id: "winter-collection", label: "Winter Collection" },
    { id: "waffle-collection", label: "Waffle Collection" },
    { id: "t-shirts", label: "T-Shirts" },
    { id: "hoodies-jackets", label: "Hoodies & Jackets" },
    { id: "bottoms", label: "Bottoms & Sweatpants" },
  ];

  return (
    <div className="min-h-screen bg-white">
      {/* Collection Header Banner */}
      <div className="bg-[#111111] text-white py-12 sm:py-16 border-b border-neutral-800">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 text-center space-y-3">
          <p className="text-[11px] font-bold tracking-widest uppercase text-[#11716c]">
            {currentCollection ? currentCollection.subtitle : "V-MIND FASHION CATALOG"}
          </p>
          <h1 className="text-3xl sm:text-4xl lg:text-5xl font-extrabold uppercase tracking-tight">
            {currentCollection ? currentCollection.title : "All Products"}
          </h1>
          <p className="text-xs sm:text-sm text-neutral-400 max-w-xl mx-auto leading-relaxed">
            {currentCollection
              ? currentCollection.description
              : "Discover our full range of 240+ GSM heavyweight cotton tees, textured waffle knits, boxy hoodies, and relaxed cargo trousers."}
          </p>
        </div>
      </div>

      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 sm:py-12">
        {/* Controls Bar */}
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-8 border-b border-neutral-200">
          
          {/* Category Filter Pills */}
          <div className="flex flex-wrap gap-2">
            {filterTabs.map((tab) => (
              <button
                key={tab.id}
                onClick={() => setSelectedCategory(tab.id)}
                className={`px-3.5 py-1.5 rounded-full text-xs font-bold uppercase tracking-wider transition-all ${
                  selectedCategory === tab.id
                    ? "bg-[#11716c] text-white shadow-xs"
                    : "bg-neutral-100 hover:bg-neutral-200 text-neutral-800"
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {/* Sort & Search Controls */}
          <div className="flex flex-wrap items-center justify-between sm:justify-end gap-3 self-end md:self-auto w-full md:w-auto">
            <div className="ec-shop-search-box">
              <Search className="w-3.5 h-3.5 text-neutral-400" style={{ position: "absolute", left: "11px" }} />
              <input
                type="text"
                placeholder="Search tees, hoodies..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="ec-shop-search-input"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => setSearchQuery("")}
                  aria-label="Clear search"
                  style={{ position: "absolute", right: "9px", background: "none", border: "none", cursor: "pointer", color: "#737373" }}
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}
            </div>

            <span className="text-xs text-neutral-500 font-medium">
              {filteredProducts.length} Products
            </span>
            <div className="relative inline-flex items-center">
              <select
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value)}
                className="appearance-none bg-neutral-100 border border-neutral-300 text-xs font-bold uppercase tracking-wider text-neutral-800 py-2 pl-3 pr-8 rounded-full focus:outline-hidden focus:border-[#11716c] cursor-pointer"
              >
                <option value="featured">Sort: Featured</option>
                <option value="newest">Newest Drops</option>
                <option value="price-low">Price: Low to High</option>
                <option value="price-high">Price: High to Low</option>
                <option value="rating">Highest Rated</option>
              </select>
              <ChevronDown className="w-3.5 h-3.5 text-neutral-500 absolute right-3 pointer-events-none" />
            </div>
          </div>
        </div>

        {/* Fine-Grained Size, Price & Stock Filter Bar */}
        <div className="ec-shop-filters-panel">
          <div className="ec-filter-group">
            <span className="ec-filter-label" style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}>
              <SlidersHorizontal className="w-3.5 h-3.5" />
              Size:
            </span>
            {["all", "XS", "S", "M", "L", "XL", "XXL"].map((sz) => (
              <button
                key={sz}
                type="button"
                onClick={() => setSelectedSize(sz)}
                className={`ec-chip ${selectedSize === sz ? "active" : ""}`}
              >
                {sz === "all" ? "All" : sz}
              </button>
            ))}
          </div>

          <div className="ec-filter-group">
            <span className="ec-filter-label">Price:</span>
            {[
              { id: "all", label: "All" },
              { id: "1499", label: "Under ₹1,499" },
              { id: "1999", label: "Under ₹1,999" },
              { id: "2000+", label: "₹2,000+" }
            ].map((pf) => (
              <button
                key={pf.id}
                type="button"
                onClick={() => setPriceFilter(pf.id)}
                className={`ec-chip ${priceFilter === pf.id ? "active" : ""}`}
              >
                {pf.label}
              </button>
            ))}

            <label
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "6px",
                marginLeft: "6px",
                fontSize: "11px",
                fontWeight: "700",
                textTransform: "uppercase",
                color: "#262626",
                cursor: "pointer"
              }}
            >
              <input
                type="checkbox"
                checked={inStockOnly}
                onChange={(e) => setInStockOnly(e.target.checked)}
                style={{ accentColor: "#11716c", cursor: "pointer" }}
              />
              <span>In Stock Only</span>
            </label>

            {hasActiveFilters && (
              <button
                type="button"
                onClick={resetAllFilters}
                style={{
                  background: "none",
                  border: "none",
                  color: "#dc2626",
                  fontSize: "11px",
                  fontWeight: "800",
                  textTransform: "uppercase",
                  cursor: "pointer",
                  marginLeft: "6px"
                }}
              >
                Reset
              </button>
            )}
          </div>
        </div>

        {/* Product Grid: 4-cols desktop, 3-cols tablet, 2-cols mobile */}
        {isLoadingProducts && filteredProducts.length === 0 ? (
          <div className="pt-8">
            <SkeletonLoader variant="cards" count={8} />
          </div>
        ) : filteredProducts.length === 0 ? (
          <div className="text-center py-24 space-y-4">
            <p className="text-base font-bold uppercase tracking-wider text-neutral-800">
              No products match the selected filters
            </p>
            <button
              onClick={resetAllFilters}
              className="firvt-pill-btn bg-[#11716c] text-white px-6 py-2.5 text-xs font-semibold cursor-pointer"
            >
              Reset All Filters
            </button>
          </div>
        ) : (
          <div className="space-y-4 pt-6">
            {isLoadingProducts && (
              <div className="text-[11px] font-semibold text-neutral-500 flex justify-end">
                <InlineLoader size={12} label="Syncing live inventory..." />
              </div>
            )}
            <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-4 sm:gap-6 lg:gap-8">
              {filteredProducts.map((product) => (
                <ProductCard key={product.id} product={product} />
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export default function ShopPage() {
  return (
    <Suspense
      fallback={
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-12">
          <SkeletonLoader variant="cards" count={8} />
        </div>
      }
    >
      <ShopContent />
    </Suspense>
  );
}
