import { describe, expect, it } from "vitest";
import {
  formatAttributionConfidenceLabel,
  formatBytes,
  formatCount,
  formatCountdownMs,
  formatDurationMs,
  formatPercent,
  formatRuleCategoryLabel,
  formatShortDate,
  formatSignedDelta,
  formatTimestamp,
  isValidPathHashHex,
  ratioPercent,
  RULE_CATEGORY_ORDER,
} from "../services/format";
import { ROOT_PARENT_HASH_HEX } from "../types/ipc";

describe("format utilities", () => {
  it("formats byte sizes accurately across binary units", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(-42)).toBe("0 B");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1024)).toBe("1.0 KB");
    expect(formatBytes(15 * 1024 * 1024)).toBe("15.0 MB");
    expect(formatBytes(2.5 * 1024 * 1024 * 1024)).toBe("2.5 GB");
  });

  it("formats signed byte deltas with explicit sign", () => {
    expect(formatSignedDelta(0)).toBe("0 B");
    expect(formatSignedDelta(2 * 1024 * 1024)).toBe("+2.0 MB");
    expect(formatSignedDelta(-512 * 1024)).toBe("-512.0 KB");
  });

  it("clamps percentages and guards zero denominator", () => {
    expect(formatPercent(0, 0)).toBe("0.0%");
    expect(formatPercent(25, 100)).toBe("25.0%");
    expect(formatPercent(150, 100)).toBe("100.0%");
    expect(formatPercent(-10, 100)).toBe("0.0%");
  });

  it("formats durations and timestamps safely", () => {
    expect(formatDurationMs(320)).toBe("320 ms");
    expect(formatDurationMs(1850)).toBe("1.85 s");
    expect(formatTimestamp(0)).toBe("—");
    expect(formatTimestamp(1_765_100_000_000)).toMatch(
      /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$/,
    );
  });

  it("validates 16-char lowercase hex PathHashHex contract", () => {
    expect(isValidPathHashHex(ROOT_PARENT_HASH_HEX)).toBe(true);
    expect(isValidPathHashHex("8f3a12c09d4e5510")).toBe(true);
    expect(isValidPathHashHex("8F3A12C09D4E5510")).toBe(false);
    expect(isValidPathHashHex("1234")).toBe(false);
    expect(isValidPathHashHex("0x8f3a12c09d4e5510")).toBe(false);
  });

  it("formats helper countdowns, ratios, short dates, and integer counts", () => {
    expect(formatCountdownMs(0)).toBe("0s");
    expect(formatCountdownMs(45_000)).toBe("45s");
    expect(formatCountdownMs(298_000)).toBe("4m 58s");
    expect(ratioPercent(330, 500)).toBe(66);
    expect(ratioPercent(50, 0)).toBe(0);
    expect(formatShortDate(1_765_100_000_000)).toMatch(/^\d{2}-\d{2}$/);
    expect(formatCount(842190)).toBe("842,190");
  });

  it("maps all 8 RuleCategory domains and attribution confidences to canonical Chinese labels (E1.5)", () => {
    expect(RULE_CATEGORY_ORDER).toEqual([
      "ai",
      "dev",
      "office",
      "social",
      "entertainment",
      "browser",
      "system",
      "orphan",
    ]);
    expect(formatRuleCategoryLabel("ai")).toBe("AI 与模型");
    expect(formatRuleCategoryLabel("dev")).toBe("开发工具");
    expect(formatRuleCategoryLabel("office")).toBe("办公与网盘");
    expect(formatRuleCategoryLabel("social")).toBe("社交协作");
    expect(formatRuleCategoryLabel("entertainment")).toBe("影音游戏");
    expect(formatRuleCategoryLabel("browser")).toBe("浏览器");
    expect(formatRuleCategoryLabel("system")).toBe("系统与驱动");
    expect(formatRuleCategoryLabel("orphan")).toBe("孤儿残留");

    expect(formatAttributionConfidenceLabel("exact_path")).toBe("精确安装路径");
    expect(formatAttributionConfidenceLabel("strong_name")).toBe("应用目录匹配");
    expect(formatAttributionConfidenceLabel("publisher_container")).toBe("发行商容器");
  });
});
