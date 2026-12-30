"use client";

import React, { useState, useEffect, use } from "react";
import Link from "next/link";
import { notFound, useRouter } from "next/navigation";
import { PRODUCTS } from "@/data/products";
import { DEFAULT_SIZE_GUIDE } from "@/data/sizeGuide";
import { formatPrice } from "@/utils/currency";
import { apiRequest, getUserSession } from "@/utils/api";
import { useCart } from "@/context/CartContext";
import ProductCard from "@/components/ProductCard";
import { getVideoUrl, optimizeMediaUrl } from "@/utils/media";
import { useLoading } from "@/hooks/useAsyncAction";
import { LoadingButton, InlineLoader, SkeletonLoader } from "@/components/LoadingUI";
import {
  Truck,
  RotateCcw,
  ShieldCheck,
  Check,
  Ruler,
  ChevronRight,
  Plus,
  Minus,
  Play,
  X,
  Share2,
  Heart,
  Star
} from "lucide-react";

export default function ProductDetailPage({ params }) {
  const unwrappedParams = use(params);
  const productId = unwrappedParams.id;
  const { products: contextProducts } = useCart();
  const catalog = contextProducts && contextProducts.length > 0 ? contextProducts : PRODUCTS;
  const product = catalog.find((p) => p.id === productId || p.slug === productId);

  if (!product) {
    notFound();
  }

  return <ProductDetailClient product={product} catalog={catalog} />;
}

function ProductDetailClient({ product, catalog }) {
  const router = useRouter();
  const { addToCart, isWishlisted, isWishlistLoading, toggleWishlist, refreshProducts } = useCart();

  const [selectedImage, setSelectedImage] = useState(product.primaryImage);
  const [isVideoView, setIsVideoView] = useState(false);
  const [selectedSize, setSelectedSize] = useState(product.sizes[0] || "L");
  const [quantity, setQuantity] = useState(1);
  const [isAdded, setIsAdded] = useState(false);
  const [linkCopied, setLinkCopied] = useState(false);
  const [showSizeModal, setShowSizeModal] = useState(false);
  const [sizeGuide, setSizeGuide] = useState(DEFAULT_SIZE_GUIDE);
  const [activeTab, setActiveTab] = useState("description");

  // Product Reviews State
  const [reviews, setReviews] = useState([]);
  const [ratingSummary, setRatingSummary] = useState({
    averageRating: product.rating || 4.8,
    count: product.reviewsCount || 0,
    breakdown: { 5: 0, 4: 0, 3: 0, 2: 0, 1: 0 }
  });
  const [showReviewForm, setShowReviewForm] = useState(false);
  const [reviewForm, setReviewForm] = useState({
    author: "",
    email: "",
    rating: 5,
    title: "",
    comment: "",
    sizePurchased: product.sizes[0] || "L"
  });
  const [isLoadingReviews, setIsLoadingReviews] = useState(true);
  const { isLoading: isActionLoading, runWithLock } = useLoading();
  const isSubmittingReview = isActionLoading("submit_review");
  const [reviewNotice, setReviewNotice] = useState("");
  const [reviewError, setReviewError] = useState("");

  const savedWishlist = isWishlisted(product.id);
  const availableStock = typeof product.stock === "number" ? product.stock : 15;
  const isOutOfStock = availableStock <= 0;

  useEffect(() => {
    const user = getUserSession();
    if (user) {
      setReviewForm((prev) => ({
        ...prev,
        author: prev.author || user.name || "",
        email: prev.email || user.email || ""
      }));
    }
  }, []);

  useEffect(() => {
    const fetchReviews = async () => {
      setIsLoadingReviews(true);
      try {
        const res = await apiRequest(`/products/${encodeURIComponent(product.id)}/reviews`);
        if (res?.success) {
          setReviews(res.reviews || []);
          setRatingSummary({
            averageRating: res.averageRating || product.rating || 4.8,
            count: res.count ?? (res.reviews?.length || 0),
            breakdown: res.breakdown || { 5: 0, 4: 0, 3: 0, 2: 0, 1: 0 }
          });
          return;
        }
      } catch {
        // Fallback to localStorage reviews if backend offline
      } finally {
        setIsLoadingReviews(false);
      }
      try {
        const localSaved = localStorage.getItem(`vmind_reviews_${product.id}`);
        if (localSaved) {
          const parsed = JSON.parse(localSaved);
          if (Array.isArray(parsed) && parsed.length > 0) {
            setReviews(parsed);
            const sum = parsed.reduce((acc, r) => acc + r.rating, 0);
            const bd = { 5: 0, 4: 0, 3: 0, 2: 0, 1: 0 };
            parsed.forEach((r) => {
              bd[Math.min(5, Math.max(1, r.rating))] += 1;
            });
            setRatingSummary({
              averageRating: Number((sum / parsed.length).toFixed(1)),
              count: parsed.length,
              breakdown: bd
            });
          }
        }
      } catch {
        // ignore
      }
    };
    fetchReviews();
  }, [product.id, product.rating]);

  const handleShareProduct = async () => {
    try {
      await navigator.clipboard.writeText(window.location.href);
      setLinkCopied(true);
      setTimeout(() => setLinkCopied(false), 2000);
    } catch {
      // ignore clipboard restrictions
    }
  };

  const handleSubmitReview = async (e) => {
    e.preventDefault();
    if (!reviewForm.author.trim() || !reviewForm.comment.trim()) return;

    await runWithLock("submit_review", async () => {
      setReviewNotice("");
      setReviewError("");
      try {
        const res = await apiRequest(`/products/${encodeURIComponent(product.id)}/reviews`, {
          method: "POST",
          body: JSON.stringify(reviewForm)
        });
        if (res?.success && res.review) {
          const nextList = [res.review, ...reviews];
          setReviews(nextList);
          const bd = { 5: 0, 4: 0, 3: 0, 2: 0, 1: 0 };
          nextList.forEach((r) => {
            bd[Math.min(5, Math.max(1, Math.round(r.rating)))] += 1;
          });
          setRatingSummary({
            averageRating: res.averageRating || ratingSummary.averageRating,
            count: res.reviewsCount || nextList.length,
            breakdown: bd
          });
          setReviewForm((prev) => ({ ...prev, title: "", comment: "", rating: 5 }));
          setShowReviewForm(false);
          setReviewNotice("Thank you! Your review has been published.");
          refreshProducts();
          return;
        }
        setReviewError(res?.message || "Unable to publish your review right now. Please retry.");
      } catch (err) {
        setReviewError(
          err?.message || "Could not connect to server to save your review. Your text has been preserved."
        );
      }
    });
  };

  useEffect(() => {
    const loadSizeGuide = () => {
      try {
        const saved = localStorage.getItem("vmind_size_guide");
        if (saved) {
          setSizeGuide({ ...DEFAULT_SIZE_GUIDE, ...JSON.parse(saved) });
        }
      } catch (e) {
        console.error("Failed to load size guide", e);
      }
    };

    const fetchSizeGuideFromApi = async () => {
      try {
        const res = await apiRequest("/config/size_guide");
        if (res?.success && res.data) {
          const merged = { ...DEFAULT_SIZE_GUIDE, ...res.data };
          setSizeGuide(merged);
          localStorage.setItem("vmind_size_guide", JSON.stringify(merged));
        }
      } catch {
        // Offline fallback
      }
    };

    loadSizeGuide();
    fetchSizeGuideFromApi();

    window.addEventListener("storage", loadSizeGuide);
    window.addEventListener("vmind_sizeguide_updated", loadSizeGuide);

    return () => {
      window.removeEventListener("storage", loadSizeGuide);
      window.removeEventListener("vmind_sizeguide_updated", loadSizeGuide);
    };
  }, []);

  const discountPercent =
    product.originalPrice && product.originalPrice > product.price
      ? Math.round(((product.originalPrice - product.price) / product.originalPrice) * 100)
      : null;

  const handleAddToCart = () => {
    addToCart(product, selectedSize, quantity);
    setIsAdded(true);
    setTimeout(() => setIsAdded(false), 2000);
  };

  // Related products
  const relatedProducts = catalog.filter(
    (p) => p.id !== product.id && (p.category === product.category || p.isBestseller)
  ).slice(0, 4);

  return (
    <div className="min-h-screen bg-white">
      {/* Breadcrumbs */}
      <div className="border-b border-neutral-100 bg-[#fafafa]">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-3 flex items-center text-xs text-neutral-500 uppercase tracking-wider space-x-2">
          <Link href="/" className="hover:text-[#11716c] transition-colors">
            Home
          </Link>
          <ChevronRight className="w-3.5 h-3.5" />
          <Link href="/shop" className="hover:text-[#11716c] transition-colors">
            Apparel
          </Link>
          <ChevronRight className="w-3.5 h-3.5" />
          <span className="text-neutral-900 font-bold truncate max-w-xs">
            {product.name}
          </span>
        </div>
      </div>

      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 sm:py-12">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12">
          
          {/* LEFT: Multi-image Gallery (Span 7) */}
          <div className="lg:col-span-7 flex flex-col-reverse md:flex-row gap-4">
            
            {/* Thumbnails list */}
            <div className="flex md:flex-col gap-3 overflow-x-auto md:overflow-y-auto md:max-h-[640px] shrink-0 pb-2 md:pb-0 scrollbar-thin">
              {product.gallery.map((imgUrl, idx) => (
                <button
                  key={idx}
                  onClick={() => {
                    setSelectedImage(imgUrl);
                    setIsVideoView(false);
                  }}
                  className={`w-16 h-16 sm:w-20 sm:h-20 rounded-xs overflow-hidden border-2 transition-all shrink-0 bg-neutral-100 ${
                    selectedImage === imgUrl && !isVideoView
                      ? "border-[#11716c] shadow-xs"
                      : "border-transparent hover:border-neutral-300 opacity-70 hover:opacity-100"
                  }`}
                >
                  <img src={optimizeMediaUrl(imgUrl, { width: 240 })} alt={`Thumbnail ${idx + 1}`} className="w-full h-full object-cover" />
                </button>
              ))}

              {/* Video button if available */}
              {product.video && (
                <button
                  onClick={() => setIsVideoView(true)}
                  className={`w-16 h-16 sm:w-20 sm:h-20 rounded-xs overflow-hidden border-2 transition-all shrink-0 bg-neutral-900 text-white flex flex-col items-center justify-center p-1 text-[10px] font-bold uppercase tracking-wider ${
                    isVideoView ? "border-[#11716c]" : "border-transparent opacity-80 hover:opacity-100"
                  }`}
                >
                  <Play className="w-5 h-5 mb-0.5 text-[#11716c]" />
                  <span>Video</span>
                </button>
              )}
            </div>

            {/* Main Stage Image / Video */}
            <div className="flex-1 relative aspect-square bg-[#f5f5f5] rounded-xs overflow-hidden border border-neutral-200">
              {isVideoView && product.video ? (
                <video
                  src={getVideoUrl(product.video)}
                  poster={optimizeMediaUrl(product.primaryImage, { width: 1000 })}
                  autoPlay
                  controls
                  loop
                  playsInline
                  className="w-full h-full object-cover"
                />
              ) : (
                <img
                  src={optimizeMediaUrl(selectedImage, { width: 1200 })}
                  alt={product.name}
                  className="w-full h-full object-cover select-none"
                />
              )}

              {/* Badges */}
              <div className="absolute top-4 left-4 flex flex-col gap-2 pointer-events-none">
                {product.tag && (
                  <span className="bg-[#11716c] text-white text-xs font-bold px-3.5 py-1 rounded-full uppercase tracking-wider font-sans shadow-sm leading-none inline-flex items-center">
                    {product.tag}
                  </span>
                )}
                {discountPercent && (
                  <span className="bg-[#cc3333] text-white text-xs font-bold px-3.5 py-1 rounded-full uppercase tracking-wider font-sans shadow-sm leading-none inline-flex items-center">
                    {discountPercent}% OFF
                  </span>
                )}
              </div>
            </div>
          </div>

          {/* RIGHT: Product Details & Controls (Span 5) */}
          <div className="lg:col-span-5 flex flex-col space-y-6">
            
            {/* Header info */}
            <div className="space-y-2 border-b border-neutral-100 pb-5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold uppercase tracking-widest text-[#11716c]">
                  V-MIND FASHION
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={isWishlistLoading(product.id)}
                    aria-busy={isWishlistLoading(product.id)}
                    onClick={() => toggleWishlist(product.id)}
                    aria-label={savedWishlist ? "Remove from wishlist" : "Save to wishlist"}
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: "5px",
                      padding: "4px 10px",
                      borderRadius: "9999px",
                      border: "1px solid #e5e5e5",
                      background: savedWishlist ? "#fef2f2" : "#ffffff",
                      color: savedWishlist ? "#dc2626" : "#525252",
                      fontSize: "11px",
                      fontWeight: "700",
                      cursor: isWishlistLoading(product.id) ? "wait" : "pointer",
                      opacity: isWishlistLoading(product.id) ? 0.78 : 1
                    }}
                  >
                    {isWishlistLoading(product.id) ? (
                      <InlineLoader size={12} label={savedWishlist ? "Removing..." : "Saving..."} />
                    ) : (
                      <>
                        <Heart className="w-3.5 h-3.5" fill={savedWishlist ? "currentColor" : "none"} />
                        <span>{savedWishlist ? "Saved" : "Save"}</span>
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={handleShareProduct}
                    aria-label="Share product link"
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: "5px",
                      padding: "4px 10px",
                      borderRadius: "9999px",
                      border: "1px solid #e5e5e5",
                      background: "#ffffff",
                      color: "#525252",
                      fontSize: "11px",
                      fontWeight: "700",
                      cursor: "pointer"
                    }}
                  >
                    <Share2 className="w-3.5 h-3.5" />
                    <span>{linkCopied ? "Copied!" : "Share"}</span>
                  </button>
                </div>
              </div>

              <h1 className="text-xl sm:text-2xl lg:text-3xl font-extrabold uppercase tracking-tight text-neutral-900 leading-tight">
                {product.name}
              </h1>
              <p className="text-xs sm:text-sm text-neutral-500">
                {product.subtitle}
              </p>

              {/* Rating & Live Stock Pill */}
              <div className="flex flex-wrap items-center gap-3 pt-1">
                <a
                  href="#reviews-section"
                  className="inline-flex items-center gap-1.5 text-xs font-bold text-neutral-800 hover:text-[#11716c]"
                  style={{ textDecoration: "none" }}
                >
                  <Star className="w-3.5 h-3.5 text-[#f59e0b] fill-[#f59e0b]" />
                  <span>{ratingSummary.averageRating}</span>
                  <span className="text-neutral-500 font-medium">
                    ({ratingSummary.count > 0 ? ratingSummary.count : product.reviewsCount || 24} reviews)
                  </span>
                </a>

                <span
                  className={`ec-stock-pill ${
                    isOutOfStock ? "out-stock" : availableStock <= 5 ? "low-stock" : "in-stock"
                  }`}
                >
                  {isOutOfStock
                    ? "Out of Stock"
                    : availableStock <= 5
                      ? `Low Stock • Only ${availableStock} Left`
                      : `In Stock (${availableStock} ready)`}
                </span>
              </div>

              {/* Pricing */}
              <div className="flex items-center gap-3 pt-3">
                <span className="text-2xl sm:text-3xl font-bold text-neutral-900">
                  {formatPrice(product.price)}
                </span>
                {product.originalPrice && (
                  <span className="text-base text-neutral-400 line-through font-normal">
                    {formatPrice(product.originalPrice)}
                  </span>
                )}
                {discountPercent && (
                  <span className="bg-[#d63f45]/10 text-[#d63f45] text-xs font-bold px-2.5 py-1 rounded-full">
                    {discountPercent}% OFF
                  </span>
                )}
              </div>
              <p className="text-[11px] text-neutral-500 font-medium">
                Inclusive of all taxes. Free express shipping pan-India on prepaid orders.
              </p>
            </div>

            {/* Size Selector */}
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold uppercase tracking-wider text-neutral-900">
                  Select Size: <span className="text-[#11716c]">{selectedSize}</span>
                </span>
                <button
                  type="button"
                  onClick={() => setShowSizeModal(true)}
                  className="inline-flex items-center gap-1 text-xs text-[#11716c] hover:underline font-bold uppercase tracking-wide cursor-pointer"
                >
                  <Ruler className="w-3.5 h-3.5" />
                  <span>{sizeGuide.buttonText || "Size Guide"}</span>
                </button>
              </div>

              <div className="flex flex-wrap gap-2.5">
                {product.sizes.map((size) => (
                  <button
                    key={size}
                    type="button"
                    onClick={() => setSelectedSize(size)}
                    className={`min-w-12 h-11 px-3 rounded-md text-xs font-bold uppercase tracking-wider transition-all border ${
                      selectedSize === size
                        ? "border-[#11716c] bg-[#11716c] text-white shadow-xs"
                        : "border-neutral-300 bg-white hover:border-neutral-900 text-neutral-800"
                    }`}
                  >
                    {size}
                  </button>
                ))}
              </div>
            </div>

            {/* Quantity & CTA Buttons */}
            <div className="space-y-3 pt-2">
              <div className="flex items-center gap-3">
                <span className="text-xs font-bold uppercase tracking-wider text-neutral-900">
                  Quantity:
                </span>
                <div className="inline-flex items-center border border-neutral-300 rounded-md">
                  <button
                    type="button"
                    onClick={() => setQuantity(Math.max(1, quantity - 1))}
                    className="p-2 text-neutral-600 hover:bg-neutral-100 transition-colors"
                    aria-label="Decrease quantity"
                  >
                    <Minus className="w-3.5 h-3.5" />
                  </button>
                  <span className="px-4 text-xs font-bold text-neutral-900">
                    {quantity}
                  </span>
                  <button
                    type="button"
                    disabled={isOutOfStock || quantity >= availableStock}
                    onClick={() => setQuantity(Math.min(availableStock, quantity + 1))}
                    className="p-2 text-neutral-600 hover:bg-neutral-100 transition-colors disabled:opacity-40"
                    aria-label="Increase quantity"
                  >
                    <Plus className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>

              {/* Action Buttons */}
              <div className="flex flex-col gap-2.5 pt-2">
                <button
                  type="button"
                  disabled={isOutOfStock}
                  onClick={handleAddToCart}
                  className="firvt-pill-btn w-full bg-[#11716c] hover:bg-[#0c5652] text-white py-4 text-xs font-bold tracking-widest shadow-md transition-all active:scale-98 disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer"
                >
                  {isOutOfStock ? (
                    <span>Currently Out of Stock</span>
                  ) : isAdded ? (
                    <span className="inline-flex items-center gap-2">
                      <Check className="w-4 h-4" /> Added to Cart!
                    </span>
                  ) : (
                    <span>Add to Cart</span>
                  )}
                </button>

                <button
                  type="button"
                  disabled={isOutOfStock}
                  onClick={() => {
                    addToCart(product, selectedSize, quantity);
                    router.push("/checkout");
                  }}
                  className="firvt-pill-btn w-full bg-[#0f1d3c] hover:bg-black text-white py-4 text-xs font-bold tracking-widest transition-all cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  {isOutOfStock ? "Notify When Restocked" : "Buy It Now"}
                </button>
              </div>
            </div>

            {/* Value Proposition Icons */}
            <div className="grid grid-cols-3 gap-2 py-4 border-y border-neutral-200 text-center text-[10px] uppercase font-bold text-neutral-700">
              <div className="flex flex-col items-center gap-1">
                <Truck className="w-4 h-4 text-[#11716c]" />
                <span>Pan-India Free Express</span>
              </div>
              <div className="flex flex-col items-center gap-1 border-x border-neutral-200">
                <RotateCcw className="w-4 h-4 text-[#11716c]" />
                <span>4-Day Easy Exchange</span>
              </div>
              <div className="flex flex-col items-center gap-1">
                <ShieldCheck className="w-4 h-4 text-[#11716c]" />
                <span>100% Genuine Cotton</span>
              </div>
            </div>

            {/* Product Accordion / Tabs */}
            <div className="space-y-3 pt-2">
              <div className="flex border-b border-neutral-200 text-xs font-bold uppercase tracking-wider">
                <button
                  onClick={() => setActiveTab("description")}
                  className={`pb-2.5 px-3 border-b-2 transition-all ${
                    activeTab === "description"
                      ? "border-[#11716c] text-[#11716c]"
                      : "border-transparent text-neutral-500 hover:text-neutral-900"
                  }`}
                >
                  Description
                </button>
                <button
                  onClick={() => setActiveTab("fabric")}
                  className={`pb-2.5 px-3 border-b-2 transition-all ${
                    activeTab === "fabric"
                      ? "border-[#11716c] text-[#11716c]"
                      : "border-transparent text-neutral-500 hover:text-neutral-900"
                  }`}
                >
                  Fabric &amp; Care
                </button>
                <button
                  onClick={() => setActiveTab("shipping")}
                  className={`pb-2.5 px-3 border-b-2 transition-all ${
                    activeTab === "shipping"
                      ? "border-[#11716c] text-[#11716c]"
                      : "border-transparent text-neutral-500 hover:text-neutral-900"
                  }`}
                >
                  Shipping &amp; Policy
                </button>
              </div>

              <div className="text-xs text-neutral-600 leading-relaxed pt-2">
                {activeTab === "description" && (
                  <div className="space-y-3">
                    <p>{product.description}</p>
                    <p><strong className="text-neutral-900 uppercase">Fit Profile:</strong> {product.fit}</p>
                  </div>
                )}
                {activeTab === "fabric" && (
                  <div className="space-y-2">
                    <p><strong className="text-neutral-900 uppercase">Material:</strong> {product.fabric}</p>
                    <p><strong className="text-neutral-900 uppercase">Care Instructions:</strong> {product.care}</p>
                  </div>
                )}
                {activeTab === "shipping" && (
                  <div className="space-y-2">
                    <p>&bull; <strong>Domestic Delivery:</strong> Dispatched within 24-48 hours from Jaipur. Standard pan-India delivery takes 2–5 business days.</p>
                    <p>&bull; <strong>Exchanges:</strong> We offer a 4-day hassle-free size replacement policy for unworn items with tags attached.</p>
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>

        {/* VERIFIED CUSTOMER REVIEWS */}
        <section id="reviews-section" className="ec-reviews-section">
          <div className="flex flex-wrap items-center justify-between gap-4 mb-8">
            <div>
              <span className="text-[11px] font-bold uppercase tracking-widest text-[#11716c]">
                VERIFIED BUYER FEEDBACK
              </span>
              <h2 className="text-xl sm:text-2xl font-extrabold uppercase tracking-tight text-neutral-900 mt-1">
                Customer Reviews ({ratingSummary.count})
              </h2>
            </div>

            <button
              type="button"
              onClick={() => setShowReviewForm((prev) => !prev)}
              className="firvt-pill-btn bg-[#11716c] hover:bg-[#0c5652] text-white px-6 py-2.5 text-xs font-bold cursor-pointer"
            >
              {showReviewForm ? "Cancel Review" : "Write a Review"}
            </button>
          </div>

          {reviewNotice && (
            <div className="mb-6 p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs font-bold text-emerald-800">
              {reviewNotice}
            </div>
          )}

          {reviewError && (
            <div role="alert" className="mb-6 p-3 rounded-lg bg-rose-50 border border-rose-200 text-xs font-bold text-rose-800">
              {reviewError}
            </div>
          )}

          <div className="ec-reviews-layout">
            {/* Left Rating Summary Card */}
            <div className="ec-rating-summary">
              <div style={{ display: "flex", alignItems: "baseline", gap: "10px" }}>
                <span style={{ fontSize: "36px", fontWeight: "900", color: "#171717", lineHeight: 1 }}>
                  {ratingSummary.averageRating}
                </span>
                <div>
                  <div style={{ display: "flex", gap: "2px" }}>
                    {[1, 2, 3, 4, 5].map((s) => (
                      <Star
                        key={s}
                        className="w-4 h-4 text-[#f59e0b]"
                        fill={s <= Math.round(ratingSummary.averageRating) ? "#f59e0b" : "none"}
                      />
                    ))}
                  </div>
                  <p style={{ fontSize: "11px", color: "#737373", margin: "4px 0 0" }}>
                    Based on {ratingSummary.count} {ratingSummary.count === 1 ? "review" : "reviews"}
                  </p>
                </div>
              </div>

              <div style={{ marginTop: "16px" }}>
                {[5, 4, 3, 2, 1].map((star) => {
                  const countForStar = ratingSummary.breakdown?.[star] || 0;
                  const pct =
                    ratingSummary.count > 0 ? Math.round((countForStar / ratingSummary.count) * 100) : 0;
                  return (
                    <div key={star} className="ec-rating-bar-row">
                      <span style={{ width: "26px" }}>{star} ★</span>
                      <div className="ec-rating-bar-track">
                        <div className="ec-rating-bar-fill" style={{ width: `${pct}%` }} />
                      </div>
                      <span style={{ width: "28px", textAlign: "right" }}>{countForStar}</span>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Right Review Form + Review List */}
            <div>
              {showReviewForm && (
                <form onSubmit={handleSubmitReview} className="ec-review-form">
                  <h3 className="text-xs font-extrabold uppercase tracking-wider text-neutral-900">
                    Share Your Fit &amp; Fabric Impression
                  </h3>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-[11px] font-bold uppercase text-neutral-700 mb-1">
                        Your Name
                      </label>
                      <input
                        type="text"
                        required
                        placeholder="e.g. Kabir Mehta"
                        value={reviewForm.author}
                        onChange={(e) => setReviewForm({ ...reviewForm, author: e.target.value })}
                        className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-bold uppercase text-neutral-700 mb-1">
                        Size Purchased
                      </label>
                      <select
                        value={reviewForm.sizePurchased}
                        onChange={(e) =>
                          setReviewForm({ ...reviewForm, sizePurchased: e.target.value })
                        }
                        className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden"
                      >
                        {product.sizes.map((sz) => (
                          <option key={sz} value={sz}>
                            {sz}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  <div>
                    <label className="block text-[11px] font-bold uppercase text-neutral-700 mb-1">
                      Rating
                    </label>
                    <div style={{ display: "flex", gap: "6px" }}>
                      {[1, 2, 3, 4, 5].map((star) => (
                        <button
                          key={star}
                          type="button"
                          onClick={() => setReviewForm({ ...reviewForm, rating: star })}
                          style={{ background: "none", border: "none", cursor: "pointer", padding: "2px" }}
                          aria-label={`Rate ${star} stars`}
                        >
                          <Star
                            className="w-5 h-5 text-[#f59e0b]"
                            fill={star <= reviewForm.rating ? "#f59e0b" : "none"}
                          />
                        </button>
                      ))}
                    </div>
                  </div>

                  <div>
                    <label className="block text-[11px] font-bold uppercase text-neutral-700 mb-1">
                      Headline
                    </label>
                    <input
                      type="text"
                      placeholder="e.g. Heavyweight drape & clean stitching"
                      value={reviewForm.title}
                      onChange={(e) => setReviewForm({ ...reviewForm, title: e.target.value })}
                      className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden"
                    />
                  </div>

                  <div>
                    <label className="block text-[11px] font-bold uppercase text-neutral-700 mb-1">
                      Your Review
                    </label>
                    <textarea
                      rows={3}
                      required
                      placeholder="Tell others about sizing, GSM cotton feel, and finish..."
                      value={reviewForm.comment}
                      onChange={(e) => setReviewForm({ ...reviewForm, comment: e.target.value })}
                      className="w-full px-3 py-2 text-xs border border-neutral-300 rounded focus:border-[#11716c] focus:outline-hidden"
                    />
                  </div>

                  <LoadingButton
                    type="submit"
                    loading={isSubmittingReview}
                    loadingText="Publishing Review..."
                    className="firvt-pill-btn bg-[#11716c] hover:bg-[#0c5652] text-white px-6 py-2.5 text-xs font-bold self-start cursor-pointer"
                  >
                    Submit Review
                  </LoadingButton>
                </form>
              )}

              {isLoadingReviews && reviews.length === 0 ? (
                <div className="p-6 border border-neutral-200 rounded-lg">
                  <SkeletonLoader variant="lines" rows={3} />
                </div>
              ) : reviews.length === 0 ? (
                <div className="p-8 border border-neutral-200 rounded-lg text-center space-y-2">
                  <p className="text-xs font-bold uppercase text-neutral-800">
                    No customer reviews yet for this piece
                  </p>
                  <p className="text-xs text-neutral-500">
                    Be the first to review the {product.name}.
                  </p>
                </div>
              ) : (
                <div className="space-y-3">
                  {reviews.map((rev) => (
                    <div key={rev._id || rev.author} className="ec-review-card">
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" }}>
                        <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                          <span style={{ fontSize: "12px", fontWeight: "800", color: "#171717" }}>
                            {rev.author}
                          </span>
                          {rev.verifiedPurchase && (
                            <span className="ec-verified-pill">
                              <Check className="w-3 h-3" />
                              Verified Buyer
                            </span>
                          )}
                        </div>
                        <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                          {rev.sizePurchased && (
                            <span style={{ fontSize: "10px", fontWeight: "700", color: "#737373", textTransform: "uppercase" }}>
                              Size: {rev.sizePurchased}
                            </span>
                          )}
                          <div style={{ display: "flex", gap: "2px" }}>
                            {[1, 2, 3, 4, 5].map((s) => (
                              <Star
                                key={s}
                                className="w-3.5 h-3.5 text-[#f59e0b]"
                                fill={s <= rev.rating ? "#f59e0b" : "none"}
                              />
                            ))}
                          </div>
                        </div>
                      </div>
                      {rev.title && (
                        <p style={{ fontSize: "12px", fontWeight: "800", color: "#171717", margin: 0 }}>
                          {rev.title}
                        </p>
                      )}
                      <p style={{ fontSize: "12px", color: "#404040", lineHeight: 1.55, margin: 0 }}>
                        {rev.comment}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </section>

        {/* RELATED PRODUCTS */}
        <section className="mt-16 pt-12 border-t border-neutral-200">
          <div className="text-center space-y-1 mb-8">
            <span className="text-[11px] font-bold uppercase tracking-widest text-[#11716c]">
              COMPLETE THE FIT
            </span>
            <h2 className="text-xl sm:text-2xl font-extrabold uppercase tracking-tight text-neutral-900">
              YOU MAY ALSO LIKE
            </h2>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 sm:gap-6">
            {relatedProducts.map((rel) => (
              <ProductCard key={rel.id} product={rel} />
            ))}
          </div>
        </section>
      </div>

      {/* SIZE GUIDE POPUP MODAL */}
      {showSizeModal && (
        <div className="fixed inset-0 z-50 overflow-y-auto flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-xs" onClick={() => setShowSizeModal(false)} />
          <div className="relative bg-white max-w-lg w-full rounded-lg shadow-2xl p-6 z-50 space-y-5">
            <div className="flex items-center justify-between border-b border-neutral-200 pb-3">
              <div className="flex items-center gap-2">
                <Ruler className="w-5 h-5 text-[#11716c]" />
                <h3 className="text-sm font-bold uppercase tracking-wider text-neutral-900">
                  {sizeGuide.modalTitle || "Size Guide"} &bull; In {sizeGuide.unit || "Inches"}
                </h3>
              </div>
              <button
                onClick={() => setShowSizeModal(false)}
                className="p-1 rounded-full text-neutral-400 hover:text-neutral-900 cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="bg-neutral-100 text-neutral-800 font-bold uppercase">
                  <tr>
                    <th className="p-2.5">Size</th>
                    <th className="p-2.5">Chest ({sizeGuide.unit || "Inches"})</th>
                    <th className="p-2.5">Length ({sizeGuide.unit || "Inches"})</th>
                    <th className="p-2.5">Shoulder ({sizeGuide.unit || "Inches"})</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-neutral-100 text-neutral-600 font-medium">
                  {sizeGuide.rows?.map((row) => (
                    <tr key={row.size}>
                      <td className="p-2.5 font-bold text-neutral-900">{row.size}</td>
                      <td className="p-2.5">{row.chest}</td>
                      <td className="p-2.5">{row.length}</td>
                      <td className="p-2.5">{row.shoulder}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {sizeGuide.note && (
              <p className="text-[11px] text-neutral-500 italic">
                {sizeGuide.note}
              </p>
            )}

            <button
              onClick={() => setShowSizeModal(false)}
              className="firvt-pill-btn w-full bg-[#11716c] hover:bg-[#0c5652] text-white py-2.5 text-xs font-bold rounded-full cursor-pointer transition-colors"
            >
              Got It
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
