/**
 * Shared path utilities and lightweight row quick-action helpers
 * for context menus and inline hover actions (Spec 05 §7.2).
 */

/**
 * Returns `true` for pure Windows drive roots such as `C:` or `C:\` (or `c:/`),
 * which must never be offered in the "Ignore this path" menu action (Spec 05 §3.3 & §7.2).
 */
export function isPureDriveRoot(path: string): boolean {
  const trimmed = path.trim();
  return /^[a-zA-Z]:[\\/]*$/.test(trimmed);
}

/**
 * Normalizes a Windows path into a canonical lowercase ignore-matching key
 * (unified backslashes, trimmed trailing backslashes, preserving drive prefix).
 */
export function normalizeIgnorePathKey(path: string): string {
  const unified = path.trim().replace(/\//g, "\\");
  if (!unified) return "";
  const trimmed = unified.replace(/\\+$/, "");
  return trimmed.toLowerCase();
}

/**
 * Returns `true` when `fullPath` matches any entry in `ignoredKeys` directly
 * or resides strictly inside an ignored ancestor directory (Spec 05 §3.3).
 */
export function isPathIgnoredBySet(
  fullPath: string,
  ignoredKeys?: ReadonlySet<string> | null,
): boolean {
  if (!ignoredKeys || ignoredKeys.size === 0) {
    return false;
  }
  const norm = normalizeIgnorePathKey(fullPath);
  if (!norm) return false;
  if (ignoredKeys.has(norm)) {
    return true;
  }
  for (const ig of ignoredKeys) {
    if (
      ig.length > 0 &&
      norm.length > ig.length &&
      norm.startsWith(ig) &&
      norm[ig.length] === "\\"
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Copies `fullPath` to the system clipboard using the async Clipboard API with a
 * temporary-textarea `execCommand("copy")` fallback. Rejects explicitly on failure
 * so callers can surface visible error feedback (Spec 05 §7.2).
 */
export async function copyPathToClipboard(fullPath: string): Promise<void> {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(fullPath);
    return;
  }

  if (typeof document !== "undefined" && typeof document.execCommand === "function") {
    const textarea = document.createElement("textarea");
    textarea.value = fullPath;
    textarea.setAttribute("readonly", "");
    textarea.style.position = "fixed";
    textarea.style.top = "-9999px";
    textarea.style.left = "-9999px";
    document.body.appendChild(textarea);
    textarea.select();
    try {
      const copied = document.execCommand("copy");
      if (!copied) {
        throw new Error("剪贴板写入被系统拒绝");
      }
      return;
    } finally {
      document.body.removeChild(textarea);
    }
  }

  throw new Error("当前运行环境不支持剪贴板写入");
}
