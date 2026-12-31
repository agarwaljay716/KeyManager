import React from "react";
import { categoryMeta, toneStyle } from "../lib/presentation";

const MARK_SIZES = {
  sm: "h-8 w-8",
  md: "h-9 w-9",
  lg: "h-12 w-12",
  xl: "h-20 w-20",
} as const;

export const BrandMark: React.FC<{
  size?: keyof typeof MARK_SIZES;
  className?: string;
  alt?: string;
}> = ({ size = "md", className = "", alt = "" }) => (
  <img
    src="/logo.png"
    alt={alt}
    aria-hidden={alt === "" ? true : undefined}
    draggable={false}
    className={`${MARK_SIZES[size]} shrink-0 select-none object-contain ${className}`}
  />
);

const TILE_SIZES = {
  sm: { box: "h-8 w-8 rounded-[9px]", icon: "h-[15px] w-[15px]" },
  md: { box: "h-9 w-9 rounded-[10px]", icon: "h-4 w-4" },
  lg: { box: "h-12 w-12 rounded-[13px]", icon: "h-[22px] w-[22px]" },
} as const;

/** Category / service icon tile with a fixed, theme-aware tone. */
export const ToneTile: React.FC<{
  category: string;
  size?: keyof typeof TILE_SIZES;
  className?: string;
}> = ({ category, size = "md", className = "" }) => {
  const meta = categoryMeta(category);
  const Icon = meta.icon;
  const dims = TILE_SIZES[size];
  return (
    <span
      aria-hidden="true"
      style={toneStyle(meta.tone)}
      className={`km-tone inline-flex shrink-0 items-center justify-center ${dims.box} ${className}`}
    >
      <Icon className={dims.icon} strokeWidth={2} />
    </span>
  );
};
