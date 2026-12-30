"use client";

import React, { createContext, useContext, useState, useEffect, useCallback, useMemo, useRef } from "react";
import { PRODUCTS, PROMOTIONS } from "@/data/products";
import { apiRequest, getAuthToken } from "@/utils/api";

const CartContext = createContext(null);

export function CartProvider({ children }) {
  const [products, setProducts] = useState(PRODUCTS);
  const [cart, setCart] = useState([]);
  const [wishlist, setWishlist] = useState([]);
  const [isCartOpen, setIsCartOpen] = useState(false);
  const [isSearchOpen, setIsSearchOpen] = useState(false);
  const [quickAddProduct, setQuickAddProduct] = useState(null);
  const [discountCode, setDiscountCode] = useState("");
  const [discountPercent, setDiscountPercent] = useState(0);
  const [freeShippingCoupon, setFreeShippingCoupon] = useState(false);
  const [discountError, setDiscountError] = useState("");
  const [shippingMethod, setShippingMethod] = useState("standard");
  const [toastMessage, setToastMessage] = useState("");
  const [isLoaded, setIsLoaded] = useState(false);
  const [isLoadingProducts, setIsLoadingProducts] = useState(true);
  const [wishlistPendingIds, setWishlistPendingIds] = useState({});
  const wishlistLocksRef = useRef(new Set());
  const couponLockRef = useRef(false);

  const showStoreToast = useCallback((msg) => {
    setToastMessage(msg);
    setTimeout(() => {
      setToastMessage((prev) => (prev === msg ? "" : prev));
    }, 2600);
  }, []);

  const refreshProducts = useCallback(async () => {
    setIsLoadingProducts(true);
    try {
      const res = await apiRequest("/products");
      if (res?.success && Array.isArray(res.products) && res.products.length > 0) {
        setProducts(res.products);
        try {
          localStorage.setItem("vmind_admin_products", JSON.stringify(res.products));
        } catch {
          // ignore
        }
        return;
      }
    } catch {
      // Backend offline: fall back to localStorage or static defaults
    } finally {
      setIsLoadingProducts(false);
    }

    try {
      const savedProducts = localStorage.getItem("vmind_admin_products");
      if (savedProducts) {
        const parsed = JSON.parse(savedProducts);
        if (Array.isArray(parsed) && parsed.length > 0) {
          setProducts(parsed);
        }
      }
    } catch {
      // ignore
    }
  }, []);

  // Load from localStorage & sync live products + wishlist on mount
  const refreshWishlist = useCallback(async () => {
    const token = getAuthToken();
    if (!token) return;
    try {
      const res = await apiRequest("/auth/wishlist");
      if (res?.success && Array.isArray(res.wishlist)) {
        setWishlist((prev) => {
          const merged = Array.from(new Set([...res.wishlist, ...prev]));
          return merged;
        });
      }
    } catch {
      // ignore if offline or expired
    }
  }, []);

  useEffect(() => {
    try {
      const savedCart = localStorage.getItem("vmind_cart");
      if (savedCart) {
        setCart(JSON.parse(savedCart));
      }
      const savedWishlist = localStorage.getItem("vmind_wishlist");
      if (savedWishlist) {
        const parsedWish = JSON.parse(savedWishlist);
        if (Array.isArray(parsedWish)) setWishlist(parsedWish);
      }
      const savedCode = localStorage.getItem("vmind_discount_code");
      const savedPercent = localStorage.getItem("vmind_discount_percent");
      const savedFreeShip = localStorage.getItem("vmind_discount_freeship");
      if (savedCode) {
        setDiscountCode(savedCode);
        setDiscountPercent(parseFloat(savedPercent) || 0);
        setFreeShippingCoupon(savedFreeShip === "true");
      }
    } catch (e) {
      console.error("Failed to load cart from storage", e);
    }
    setIsLoaded(true);

    refreshProducts();
    refreshWishlist();

    const handleProductsUpdated = () => refreshProducts();
    const handleAuthChanged = () => refreshWishlist();
    window.addEventListener("vmind_products_updated", handleProductsUpdated);
    window.addEventListener("vmind_auth_changed", handleAuthChanged);
    return () => {
      window.removeEventListener("vmind_products_updated", handleProductsUpdated);
      window.removeEventListener("vmind_auth_changed", handleAuthChanged);
    };
  }, [refreshProducts, refreshWishlist]);

  // Save to localStorage
  useEffect(() => {
    if (!isLoaded) return;
    try {
      localStorage.setItem("vmind_cart", JSON.stringify(cart));
      localStorage.setItem("vmind_wishlist", JSON.stringify(wishlist));
      localStorage.setItem("vmind_discount_code", discountCode);
      localStorage.setItem("vmind_discount_percent", discountPercent.toString());
      localStorage.setItem("vmind_discount_freeship", freeShippingCoupon ? "true" : "false");
    } catch (e) {
      console.error("Failed to save cart to storage", e);
    }
  }, [cart, wishlist, discountCode, discountPercent, freeShippingCoupon, isLoaded]);

  const toggleWishlist = useCallback(
    async (productId) => {
      if (!productId || wishlistLocksRef.current.has(productId)) return;
      wishlistLocksRef.current.add(productId);
      setWishlistPendingIds((prev) => ({ ...prev, [productId]: true }));
      const alreadySaved = wishlist.includes(productId);

      try {
        const token = getAuthToken();
        if (token) {
          const res = await apiRequest("/auth/wishlist/toggle", {
            method: "POST",
            body: JSON.stringify({ productId })
          });
          if (res?.success && Array.isArray(res.wishlist)) {
            setWishlist(res.wishlist);
            const nowSaved = res.wishlist.includes(productId);
            showStoreToast(nowSaved ? "Saved to Wishlist ♥" : "Removed from Saved Wishlist");
            return { success: true, saved: nowSaved };
          }
          throw new Error(res?.message || "Failed to update wishlist.");
        }

        setWishlist((prev) =>
          alreadySaved ? prev.filter((id) => id !== productId) : [...prev, productId]
        );
        showStoreToast(alreadySaved ? "Removed from Saved Wishlist" : "Saved to Wishlist ♥");
        return { success: true, saved: !alreadySaved };
      } catch (err) {
        showStoreToast(err?.message || "Could not update wishlist. Please retry.");
        return { success: false, error: err?.message || "Could not update wishlist." };
      } finally {
        wishlistLocksRef.current.delete(productId);
        setWishlistPendingIds((prev) => {
          if (!prev[productId]) return prev;
          const next = { ...prev };
          delete next[productId];
          return next;
        });
      }
    },
    [wishlist, showStoreToast]
  );

  const isWishlisted = useCallback(
    (productId) => wishlist.includes(productId),
    [wishlist]
  );

  const isWishlistLoading = useCallback(
    (productId) => Boolean(wishlistPendingIds[productId]),
    [wishlistPendingIds]
  );

  const addToCart = (product, size = "L", quantity = 1) => {
    const stockCap = typeof product.stock === "number" ? product.stock : 99;
    if (stockCap <= 0) {
      showStoreToast(`${product.name} is currently out of stock.`);
      return;
    }

    const itemKey = `${product.id}-${size}`;
    setCart((prev) => {
      const existing = prev.find((item) => item.itemKey === itemKey);
      if (existing) {
        const nextQty = Math.min(stockCap, existing.quantity + quantity);
        if (nextQty === existing.quantity && stockCap < existing.quantity + quantity) {
          showStoreToast(`Maximum available stock (${stockCap}) already in cart.`);
        }
        return prev.map((item) =>
          item.itemKey === itemKey ? { ...item, quantity: nextQty, stock: stockCap } : item
        );
      }
      return [
        ...prev,
        {
          itemKey,
          productId: product.id,
          slug: product.slug,
          name: product.name,
          price: product.price,
          originalPrice: product.originalPrice,
          image: product.primaryImage,
          size,
          quantity: Math.min(stockCap, quantity),
          stock: stockCap
        }
      ];
    });
    setIsCartOpen(true);
  };

  const removeFromCart = (itemKey) => {
    setCart((prev) => prev.filter((item) => item.itemKey !== itemKey));
  };

  const updateQuantity = (itemKey, quantity) => {
    if (quantity <= 0) {
      removeFromCart(itemKey);
      return;
    }
    setCart((prev) =>
      prev.map((item) => {
        if (item.itemKey !== itemKey) return item;
        const matchedProd = products.find((p) => p.id === item.productId);
        const cap =
          typeof matchedProd?.stock === "number"
            ? matchedProd.stock
            : typeof item.stock === "number"
              ? item.stock
              : 99;
        const clamped = Math.min(Math.max(1, quantity), cap);
        if (quantity > cap) {
          showStoreToast(`Only ${cap} unit(s) available in stock.`);
        }
        return { ...item, quantity: clamped };
      })
    );
  };

  const clearCart = () => {
    setCart([]);
  };

  const applyDiscount = async (code) => {
    const cleanCode = code.trim().toUpperCase();
    if (!cleanCode || couponLockRef.current) return false;
    couponLockRef.current = true;

    try {
      const res = await apiRequest("/coupons/validate", {
        method: "POST",
        body: JSON.stringify({ code: cleanCode })
      });
      if (res?.success && res.coupon) {
        setDiscountCode(res.coupon.code);
        const isShipping = res.coupon.type === "shipping";
        setFreeShippingCoupon(isShipping);
        setDiscountPercent(isShipping ? 0 : res.coupon.discount || 0);
        setDiscountError("");
        return true;
      }
    } catch (err) {
      if (err.status) {
        setDiscountError(err.message || "Invalid coupon code. Try 'VMIND10'");
        return false;
      }
      if (cleanCode === PROMOTIONS.defaultDiscountCode || cleanCode === "VMIND10" || cleanCode === "FIRVT10") {
        setDiscountCode(cleanCode);
        setDiscountPercent(10);
        setFreeShippingCoupon(false);
        setDiscountError("");
        return true;
      } else if (cleanCode === "WELCOME20" || cleanCode === "WINTER20") {
        setDiscountCode(cleanCode);
        setDiscountPercent(20);
        setFreeShippingCoupon(false);
        setDiscountError("");
        return true;
      } else if (cleanCode === "FIRSTORDER") {
        setDiscountCode("FIRSTORDER");
        setDiscountPercent(15);
        setFreeShippingCoupon(false);
        setDiscountError("");
        return true;
      } else if (cleanCode === "FREESHIP") {
        setDiscountCode("FREESHIP");
        setDiscountPercent(0);
        setFreeShippingCoupon(true);
        setDiscountError("");
        return true;
      }
      setDiscountError("Invalid coupon code. Try 'VMIND10'");
      return false;
    } finally {
      couponLockRef.current = false;
    }
    return false;
  };

  const removeDiscount = () => {
    setDiscountCode("");
    setDiscountPercent(0);
    setFreeShippingCoupon(false);
    setDiscountError("");
  };

  const wishlistProducts = useMemo(
    () => products.filter((p) => wishlist.includes(p.id) || Boolean(wishlistPendingIds[p.id])),
    [products, wishlist, wishlistPendingIds]
  );

  const totalItems = cart.reduce((acc, item) => acc + item.quantity, 0);
  const subtotal = cart.reduce((acc, item) => acc + item.price * item.quantity, 0);
  const discountAmount = Math.round((subtotal * discountPercent) / 100);
  const shipping =
    shippingMethod === "express" && subtotal > 0 && subtotal < 1999 && !freeShippingCoupon
      ? 99
      : 0;
  const total = Math.max(0, subtotal - discountAmount + shipping);

  return (
    <CartContext.Provider
      value={{
        products,
        isLoadingProducts,
        isLoaded,
        refreshProducts,
        cart,
        wishlist,
        wishlistCount: wishlist.length,
        wishlistProducts,
        toggleWishlist,
        isWishlisted,
        isWishlistLoading,
        addToCart,
        removeFromCart,
        updateQuantity,
        clearCart,
        totalItems,
        subtotal,
        discountCode,
        discountPercent,
        freeShippingCoupon,
        discountAmount,
        discountError,
        applyDiscount,
        removeDiscount,
        shippingMethod,
        setShippingMethod,
        shipping,
        total,
        isCartOpen,
        setIsCartOpen,
        isSearchOpen,
        setIsSearchOpen,
        quickAddProduct,
        setQuickAddProduct
      }}
    >
      {children}
      {toastMessage && (
        <div className="ec-store-toast" role="status" aria-live="polite">
          {toastMessage}
        </div>
      )}
    </CartContext.Provider>
  );
}

export function useCart() {
  const context = useContext(CartContext);
  if (!context) {
    throw new Error("useCart must be used within a CartProvider");
  }
  return context;
}
