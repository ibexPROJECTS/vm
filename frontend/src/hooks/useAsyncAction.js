"use client";

import { useState, useRef, useCallback, useEffect } from "react";

/**
 * Generates a unique client idempotency key per interactive user attempt.
 */
export function createIdempotencyKey(prefix = "vm") {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `${prefix}_${crypto.randomUUID()}`;
  }
  return `${prefix}_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
}

/**
 * Reusable loading + synchronous request-lock hook.
 * Tracks named async operations independently so one pending section/button
 * never globally blocks unrelated actions, while double-clicks on the same key are blocked synchronously.
 */
export function useLoading() {
  const [pendingKeys, setPendingKeys] = useState({});
  const activeRef = useRef(new Set());
  const isMountedRef = useRef(true);

  useEffect(() => {
    isMountedRef.current = true;
    const activeSet = activeRef.current;
    return () => {
      isMountedRef.current = false;
      activeSet.clear();
    };
  }, []);

  const startLoading = useCallback((key = "default") => {
    activeRef.current.add(key);
    if (isMountedRef.current) {
      setPendingKeys((prev) => (prev[key] ? prev : { ...prev, [key]: true }));
    }
  }, []);

  const stopLoading = useCallback((key = "default") => {
    activeRef.current.delete(key);
    if (isMountedRef.current) {
      setPendingKeys((prev) => {
        if (!prev[key]) return prev;
        const next = { ...prev };
        delete next[key];
        return next;
      });
    }
  }, []);

  const isLoading = useCallback((key = "default") => Boolean(pendingKeys[key]), [pendingKeys]);

  const isLockedSync = useCallback((key = "default") => activeRef.current.has(key), []);

  const runWithLock = useCallback(async (key, asyncFn) => {
    const resolvedKey = typeof key === "function" ? "default" : key || "default";
    const fn = typeof key === "function" ? key : asyncFn;

    if (activeRef.current.has(resolvedKey)) {
      return { skipped: true, duplicate: true };
    }

    activeRef.current.add(resolvedKey);
    if (isMountedRef.current) {
      setPendingKeys((prev) => ({ ...prev, [resolvedKey]: true }));
    }
    try {
      const result = await fn();
      return { skipped: false, result };
    } finally {
      activeRef.current.delete(resolvedKey);
      if (isMountedRef.current) {
        setPendingKeys((prev) => {
          if (!prev[resolvedKey]) return prev;
          const next = { ...prev };
          delete next[resolvedKey];
          return next;
        });
      }
    }
  }, []);

  const anyLoading = Object.keys(pendingKeys).length > 0;

  return {
    pendingKeys,
    anyLoading,
    isLoading,
    isLockedSync,
    startLoading,
    stopLoading,
    runWithLock
  };
}
