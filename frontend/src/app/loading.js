import React from "react";

export default function Loading() {
  return (
    <div className="min-h-[60vh] bg-white flex flex-col items-center justify-center px-4 py-16 space-y-3">
      <div
        style={{
          width: "34px",
          height: "34px",
          borderRadius: "9999px",
          border: "3px solid #e5e5e5",
          borderTopColor: "#11716c"
        }}
        className="animate-spin"
      />
      <p className="text-[11px] font-bold uppercase tracking-widest text-neutral-500">
        Loading V-MIND Studio...
      </p>
    </div>
  );
}
