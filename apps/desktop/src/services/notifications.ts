import { getDesktopBridge } from "./bridge";
import type { DesktopNotificationSeverity } from "../types/ipc";

/** Minimum elapsed duration (5 seconds) before a completed/failed task emits a native desktop toast (Spec 06 §6.5). */
export const LONG_TASK_NOTIFY_THRESHOLD_MS = 5000;

/** Maximum length for embedded paths inside native Windows desktop notifications (Spec 06 §6.5). */
export const MAX_NOTIFICATION_PATH_LEN = 64;

/**
 * Middle-truncates a path exceeding `maxLen` characters so native Windows balloon/toast copy
 * stays readable and concise without leaking sprawling directory prefixes.
 */
export function truncatePathForNotification(
  rawPath: string,
  maxLen: number = MAX_NOTIFICATION_PATH_LEN,
): string {
  const cleaned = rawPath.trim().replace(/[\r\n\t]+/g, " ");
  if (cleaned.length <= maxLen || maxLen < 8) {
    return cleaned.slice(0, Math.max(0, maxLen));
  }
  const budget = maxLen - 1;
  const head = Math.floor(budget / 2);
  const tail = budget - head;
  return `${cleaned.slice(0, head)}…${cleaned.slice(cleaned.length - tail)}`;
}

export interface LongTaskNotificationOptions {
  elapsedMs: number;
  title: string;
  body: string;
  severity?: DesktopNotificationSeverity;
  forceWhenFocused?: boolean;
}

/**
 * Sends a native Windows desktop notification via the normal-privilege Tauri bridge when a long
 * operation (scan / Junction move / VHDX compaction / batch safe clean) takes `>= 5000ms`.
 *
 * Failures are swallowed silently so notification availability never blocks primary workflows.
 */
export function notifyLongTaskIfEligible(
  opts: LongTaskNotificationOptions,
): void {
  if (opts.elapsedMs < LONG_TASK_NOTIFY_THRESHOLD_MS) {
    return;
  }
  const bridge = getDesktopBridge();
  if (typeof bridge.sendDesktopNotification !== "function") {
    return;
  }
  void bridge
    .sendDesktopNotification({
      title: opts.title,
      body: opts.body,
      severity: opts.severity ?? "info",
      duration_ms: Math.round(opts.elapsedMs),
      force_when_focused: opts.forceWhenFocused ?? false,
    })
    .catch(() => {
      // Non-fatal desktop notification failure
    });
}
