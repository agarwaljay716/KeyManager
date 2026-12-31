import type { CSSProperties } from "react";
import {
  Briefcase,
  Code2,
  Folder,
  Landmark,
  Mail,
  MessageCircle,
  ShoppingBag,
  User,
  type LucideIcon,
} from "lucide-react";

export type Tone = "emerald" | "sky" | "violet" | "amber" | "rose" | "slate";

const CATEGORY_META: Record<string, { icon: LucideIcon; tone: Tone }> = {
  Personal: { icon: User, tone: "emerald" },
  Work: { icon: Briefcase, tone: "sky" },
  Finance: { icon: Landmark, tone: "amber" },
  Developer: { icon: Code2, tone: "violet" },
  Email: { icon: Mail, tone: "sky" },
  Social: { icon: MessageCircle, tone: "rose" },
  Shopping: { icon: ShoppingBag, tone: "rose" },
  General: { icon: Folder, tone: "slate" },
};

/** Fixed, deterministic category → icon + tone mapping (never random). */
export function categoryMeta(category: string): { icon: LucideIcon; tone: Tone } {
  return CATEGORY_META[category] ?? { icon: Folder, tone: "slate" };
}

/** Inline custom properties consumed by the `.km-tone` class. */
export function toneStyle(tone: Tone): CSSProperties {
  return {
    "--tone": `var(--tone-${tone})`,
    "--tone-soft": `var(--tone-${tone}-soft)`,
  } as CSSProperties;
}

/** Strength score (0–4) → semantic color token. */
export function strengthColor(score: number): string {
  if (score >= 4) return "var(--accent)";
  if (score === 3) return "var(--info)";
  if (score === 2) return "var(--warning)";
  return "var(--danger)";
}

export function formatDateTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatShortDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function siteInitial(name: string): string {
  const match = name.trim().match(/[a-z0-9]/i);
  return match ? match[0].toUpperCase() : "•";
}
