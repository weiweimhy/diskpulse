import { describe, expect, it } from "vitest";
import globalCss from "../styles/global.css?raw";
import tokensCss from "../styles/tokens.css?raw";

function parseHexColor(hex: string): [number, number, number] {
  const clean = hex.trim().replace(/^#/, "");
  const r = parseInt(clean.slice(0, 2), 16) / 255;
  const g = parseInt(clean.slice(2, 4), 16) / 255;
  const b = parseInt(clean.slice(4, 6), 16) / 255;
  return [r, g, b];
}

function relativeLuminance(hex: string): number {
  const toLinear = (c: number) =>
    c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  const [r, g, b] = parseHexColor(hex).map(toLinear);
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
}

function contrastRatio(fgHex: string, bgHex: string): number {
  const l1 = relativeLuminance(fgHex);
  const l2 = relativeLuminance(bgHex);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

function extractTokenHex(section: string, tokenName: string): string {
  const re = new RegExp(`${tokenName}:\\s*(#[0-9a-fA-F]{6})\\s*;`);
  const match = section.match(re);
  if (!match?.[1]) {
    throw new Error(`Missing hex token ${tokenName}`);
  }
  return match[1];
}

const REQUIRED_DESIGN_TOKENS = [
  "--bg-app",
  "--bg-rail",
  "--bg-surface",
  "--bg-surface-2",
  "--border",
  "--border-strong",
  "--text-1",
  "--text-2",
  "--text-3",
  "--accent",
  "--accent-bg",
  "--green",
  "--green-bg",
  "--amber",
  "--amber-bg",
  "--orange",
  "--orange-bg",
  "--red",
  "--red-bg",
  "--purple",
  "--purple-bg",
  "--mono",
  "--sans",
] as const;

describe("DESIGN.md semantic tokens", () => {
  it("defines dark default and light theme overrides for all required semantic tokens", () => {
    const lightBlockStart = tokensCss.indexOf('[data-theme="light"]');
    expect(lightBlockStart).toBeGreaterThan(0);

    const darkSection = tokensCss.slice(0, lightBlockStart);
    const lightSection = tokensCss.slice(lightBlockStart);

    for (const token of REQUIRED_DESIGN_TOKENS) {
      expect(darkSection).toContain(`${token}:`);
    }

    // All surface, text, accent, and 5-state risk tokens must override in light theme
    const lightRequired = REQUIRED_DESIGN_TOKENS.filter(
      (t) => t !== "--mono" && t !== "--sans",
    );
    for (const token of lightRequired) {
      expect(lightSection).toContain(`${token}:`);
    }
  });

  it("satisfies WCAG AA >= 4.5:1 text contrast for dark/light semantic tokens (REV-R1-068)", () => {
    const lightBlockStart = tokensCss.indexOf('[data-theme="light"]');
    const darkSection = tokensCss.slice(0, lightBlockStart);
    const lightSection = tokensCss.slice(lightBlockStart);

    // Dark theme: --text-3 on --bg-surface and --bg-surface-2
    const darkText3 = extractTokenHex(darkSection, "--text-3");
    const darkSurface = extractTokenHex(darkSection, "--bg-surface");
    const darkSurface2 = extractTokenHex(darkSection, "--bg-surface-2");
    expect(contrastRatio(darkText3, darkSurface)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(darkText3, darkSurface2)).toBeGreaterThanOrEqual(4.5);

    // Light theme: all semantic text & button fg/bg pairs >= 4.5:1
    const lightSurface = extractTokenHex(lightSection, "--bg-surface");
    const lightSurface2 = extractTokenHex(lightSection, "--bg-surface-2");
    for (const token of [
      "--text-1",
      "--text-2",
      "--text-3",
      "--accent",
      "--green",
      "--amber",
      "--orange",
      "--red",
      "--purple",
    ]) {
      const hex = extractTokenHex(lightSection, token);
      expect(contrastRatio(hex, lightSurface)).toBeGreaterThanOrEqual(4.5);
      expect(contrastRatio(hex, lightSurface2)).toBeGreaterThanOrEqual(4.5);
    }

    const lightAccent = extractTokenHex(lightSection, "--accent");
    const lightAccentFg = extractTokenHex(lightSection, "--accent-fg");
    expect(contrastRatio(lightAccentFg, lightAccent)).toBeGreaterThanOrEqual(4.5);

    const lightGreen = extractTokenHex(lightSection, "--green");
    const lightGreenFg = extractTokenHex(lightSection, "--green-fg");
    expect(contrastRatio(lightGreenFg, lightGreen)).toBeGreaterThanOrEqual(4.5);

    // .callout.info must be defined in global.css
    expect(globalCss).toMatch(/\.callout\.info\s*\{/);
  });

  it("enables horizontal scroll and compact drawer/narrow layout on .tree-wrap to prevent action column clipping (REV-R1-059)", () => {
    const treeWrapBlock = globalCss.match(/\.tree-wrap\s*\{[^}]+\}/)?.[0] ?? "";
    expect(treeWrapBlock).toContain("overflow-x: auto;");
    expect(treeWrapBlock).not.toContain("overflow: hidden;");

    // Header and body share synchronized min-width both in default and drawer-open / narrow viewports
    expect(globalCss).toMatch(/\.tree-head,\s*\.tree-body\s*\{\s*min-width:/);
    expect(globalCss).toMatch(
      /\.app-body\.drawer-open\s+\.tree-head,\s*\.app-body\.drawer-open\s+\.tree-body\s*\{\s*min-width:\s*560px;/,
    );
    // When drawer is open, 语义身份 column folds inline under path so columns never squeeze to 1-3 chars
    expect(globalCss).toMatch(
      /\.app-body\.drawer-open\s+\.tree-head-identity,\s*\.app-body\.drawer-open\s+\.tree-identity-cell\s*\{\s*display:\s*none;/,
    );
    expect(globalCss).toMatch(
      /\.app-body\.drawer-open\s+\.tree-inline-identity\s*\{\s*display:\s*block;/,
    );
    // 8-domain software category chips wrap cleanly on 1024px viewports without horizontal overflow
    expect(globalCss).toMatch(
      /\.software-cat-chips\s*\{[^}]*flex-wrap:\s*wrap;/,
    );

    // E1.6 software aggregation table preserves the same horizontal-scroll & drawer-open non-clipping contract
    const softwareWrapBlock =
      globalCss.match(/\.software-table-wrap\s*\{[^}]+\}/)?.[0] ?? "";
    expect(softwareWrapBlock).toContain("overflow-x: auto;");
    expect(globalCss).toMatch(
      /\.app-body\.drawer-open\s+\.software-table-head,\s*\.app-body\.drawer-open\s+\.software-table-body\s*\{\s*min-width:\s*616px;/,
    );

    // Standalone .col-right utility must exist so non-.gov-table headers (SoftwareUsageView, HomePage) right-align with numeric cells
    expect(globalCss).toMatch(/(?:^|\r?\n)\.col-right\s*\{\s*text-align:\s*right;\s*\}/);
  });

  it("converges 1280px HiDPI rail/drawer widths and switches drawer to fixed overlay at <= 1120px (E2.6)", () => {
    const media1360Idx = globalCss.indexOf("@media (max-width: 1360px)");
    const media1120Idx = globalCss.lastIndexOf("@media (max-width: 1120px)");
    expect(media1360Idx).toBeGreaterThan(0);
    expect(media1120Idx).toBeGreaterThan(media1360Idx);

    const block1360 = globalCss.slice(media1360Idx, media1120Idx);
    expect(block1360).toContain("--rail-width: 176px;");
    expect(block1360).toContain(
      "grid-template-columns: var(--rail-width) minmax(0, 1fr) 368px;",
    );

    const block1120 = globalCss.slice(media1120Idx);
    expect(block1120).toContain(
      "grid-template-columns: var(--rail-width) minmax(0, 1fr);",
    );
    expect(block1120).toContain(".drawer-overlay-backdrop");
    expect(block1120).toContain("display: block;");
    expect(block1120).toContain("position: fixed;");
    expect(block1120).toContain("width: min(400px, calc(100vw - 56px));");
    expect(block1120).toContain("z-index: 40;");
    expect(block1120).toContain(".settings-grid-2");
    expect(block1120).toContain("grid-template-columns: 1fr;");
  });

  it("uses flex-column .app-shell so dynamic scan/error banners never displace .app-body", () => {
    const appShellBlock = globalCss.match(/\.app-shell\s*\{[^}]+\}/)?.[0] ?? "";
    expect(appShellBlock).toContain("display: flex;");
    expect(appShellBlock).toContain("flex-direction: column;");
    expect(appShellBlock).not.toContain("grid-template-rows:");

    const topbarBlock = globalCss.match(/\.topbar\s*\{[^}]+\}/)?.[0] ?? "";
    expect(topbarBlock).toContain("height: var(--topbar-height);");
    expect(topbarBlock).toContain("flex-shrink: 0;");

    const statusbarBlock = globalCss.match(/\.statusbar\s*\{[^}]+\}/)?.[0] ?? "";
    expect(statusbarBlock).toContain("height: var(--statusbar-height);");
    expect(statusbarBlock).toContain("flex-shrink: 0;");

    const appBodyBlock = globalCss.match(/\.app-body\s*\{[^}]+\}/)?.[0] ?? "";
    expect(appBodyBlock).toContain("flex: 1 1 0%;");
    expect(appBodyBlock).toContain("min-height: 0;");

    const scanBannerBlock =
      globalCss.match(/\.scan-progress-banner\s*\{[^}]+\}/)?.[0] ?? "";
    expect(scanBannerBlock).toContain("flex-shrink: 0;");

    const runtimeErrorBlock =
      globalCss.match(/\.app-runtime-error-bar\s*\{[^}]+\}/)?.[0] ?? "";
    expect(runtimeErrorBlock).toContain("flex-shrink: 0;");
  });
});
