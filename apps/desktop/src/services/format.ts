import type {
  AttributionConfidence,
  PathHashHex,
  RuleCategory,
} from "../types/ipc";

/** Canonical 8-domain display order aligned with Spec 04 §2.2. */
export const RULE_CATEGORY_ORDER: readonly RuleCategory[] = [
  "ai",
  "dev",
  "office",
  "social",
  "entertainment",
  "browser",
  "system",
  "orphan",
] as const;

/** Canonical Chinese labels for the 8 scenario domains (Spec 04 §2.2). */
export const RULE_CATEGORY_LABELS: Readonly<Record<RuleCategory, string>> = {
  ai: "AI 与模型",
  dev: "开发工具",
  office: "办公与网盘",
  social: "社交协作",
  entertainment: "影音游戏",
  browser: "浏览器",
  system: "系统与驱动",
  orphan: "孤儿残留",
};

/** Returns the localized Chinese domain label for a [`RuleCategory`]. */
export function formatRuleCategoryLabel(category: RuleCategory): string {
  return RULE_CATEGORY_LABELS[category] ?? category;
}

/** Returns a concise Chinese label for positive software attribution confidence. */
export function formatAttributionConfidenceLabel(
  confidence: AttributionConfidence,
): string {
  switch (confidence) {
    case "exact_path":
      return "精确安装路径";
    case "strong_name":
      return "应用目录匹配";
    case "publisher_container":
      return "发行商容器";
  }
}

const BYTE_UNITS = ["B", "KB", "MB", "GB", "TB", "PB"] as const;
const PATH_HASH_HEX_RE = /^[0-9a-f]{16}$/;

/**
 * Formats a non-negative byte count using binary (1024) units with stable precision.
 */
export function formatBytes(bytes: number, decimals = 1): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0 B";
  }

  let value = bytes;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < BYTE_UNITS.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }

  const unit = BYTE_UNITS[unitIndex] ?? "B";
  if (unitIndex === 0) {
    return `${Math.round(value)} B`;
  }

  const precision = value >= 100 ? Math.min(decimals, 1) : decimals;
  return `${value.toFixed(precision)} ${unit}`;
}

/**
 * Formats a signed byte delta with explicit `+` / `-` sign (`±0 B` -> `0 B`).
 */
export function formatSignedDelta(deltaBytes: number, decimals = 1): string {
  if (!Number.isFinite(deltaBytes) || deltaBytes === 0) {
    return "0 B";
  }
  const prefix = deltaBytes > 0 ? "+" : "-";
  return `${prefix}${formatBytes(Math.abs(deltaBytes), decimals)}`;
}

/**
 * Formats a ratio (`part / total`) as a percentage clamped to `[0, 100]`.
 */
export function formatPercent(part: number, total: number, decimals = 1): string {
  if (!Number.isFinite(part) || !Number.isFinite(total) || total <= 0) {
    return "0.0%";
  }
  const pct = Math.min(100, Math.max(0, (part / total) * 100));
  return `${pct.toFixed(decimals)}%`;
}

/**
 * Computes a clamped `[0, 100]` numeric percentage for CSS bar widths.
 */
export function ratioPercent(part: number, total: number): number {
  if (!Number.isFinite(part) || !Number.isFinite(total) || total <= 0) {
    return 0;
  }
  return Math.min(100, Math.max(0, (part / total) * 100));
}

/**
 * Formats a duration in milliseconds into human-readable `ms` or `s`.
 */
export function formatDurationMs(durationMs: number): string {
  if (!Number.isFinite(durationMs) || durationMs < 0) {
    return "0 ms";
  }
  if (durationMs < 1000) {
    return `${Math.round(durationMs)} ms`;
  }
  return `${(durationMs / 1000).toFixed(2)} s`;
}

/**
 * Formats a countdown in milliseconds into compact `Xm Ys` or `Xs` for Helper idle timeout display.
 */
export function formatCountdownMs(remainingMs: number): string {
  if (!Number.isFinite(remainingMs) || remainingMs <= 0) {
    return "0s";
  }
  const totalSec = Math.ceil(remainingMs / 1000);
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  if (mins <= 0) {
    return `${secs}s`;
  }
  return `${mins}m ${String(secs).padStart(2, "0")}s`;
}

/**
 * Formats a Unix epoch millisecond timestamp using local `YYYY-MM-DD HH:mm` notation.
 */
export function formatTimestamp(epochMs: number): string {
  if (!Number.isFinite(epochMs) || epochMs <= 0) {
    return "—";
  }
  const date = new Date(epochMs);
  if (Number.isNaN(date.getTime())) {
    return "—";
  }
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, "0");
  const d = String(date.getDate()).padStart(2, "0");
  const hh = String(date.getHours()).padStart(2, "0");
  const mm = String(date.getMinutes()).padStart(2, "0");
  return `${y}-${m}-${d} ${hh}:${mm}`;
}

/**
 * Formats a Unix epoch millisecond timestamp as compact `MM-DD` for trend chart axes.
 */
export function formatShortDate(epochMs: number): string {
  if (!Number.isFinite(epochMs) || epochMs <= 0) {
    return "—";
  }
  const date = new Date(epochMs);
  if (Number.isNaN(date.getTime())) {
    return "—";
  }
  const m = String(date.getMonth() + 1).padStart(2, "0");
  const d = String(date.getDate()).padStart(2, "0");
  return `${m}-${d}`;
}

/**
 * Formats an integer count with thousands separators (e.g. `842,190`).
 */
export function formatCount(value: number): string {
  if (!Number.isFinite(value) || value < 0) {
    return "0";
  }
  return Math.round(value).toLocaleString("en-US");
}

/**
 * Validates that a string conforms to the 16-char lowercase hex `PathHashHex` contract.
 */
export function isValidPathHashHex(value: string): value is PathHashHex {
  return PATH_HASH_HEX_RE.test(value);
}
