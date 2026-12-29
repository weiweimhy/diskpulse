import {
  ChevronDown,
  ChevronRight,
  ChevronUp,
  FolderOpen,
  LayoutGrid,
} from "lucide-react";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type MouseEvent,
} from "react";
import { formatBytes, formatPercent, formatSignedDelta } from "../services/format";
import {
  computeSquarifiedLayout,
  type SquarifiedTile,
} from "../services/squarify";
import type {
  BreadcrumbItemDto,
  ExplorerMode,
  PathHashHex,
  RiskState,
  SubtreeGovernanceSummaryDto,
  ThemeMode,
  TreemapResponse,
  TreemapTileDto,
} from "../types/ipc";
import { RiskBadge } from "./RiskBadge";

const RISK_LABEL: Record<RiskState, string> = {
  safe: "可直清",
  command: "专用瘦身",
  migrate: "建议搬家",
  forbidden: "核心禁删",
  unknown: "未识别",
};

function sumActionableBytes(
  summary?: SubtreeGovernanceSummaryDto | null,
): number {
  if (!summary) return 0;
  return summary.safe_bytes + summary.command_bytes + summary.migrate_bytes;
}

interface CanvasPalette {
  surface: string;
  surface2: string;
  border: string;
  borderStrong: string;
  text1: string;
  text2: string;
  accent: string;
  riskStroke: Record<RiskState, string>;
  riskFill: Record<RiskState, string>;
  otherFill: string;
  otherStroke: string;
}

function readCanvasPalette(theme: ThemeMode): CanvasPalette {
  const isLight = theme === "light";
  const fallback = isLight
    ? {
        surface: "#ffffff",
        surface2: "#f7f9fc",
        border: "rgba(15, 23, 42, 0.12)",
        borderStrong: "rgba(15, 23, 42, 0.24)",
        text1: "#0f172a",
        text2: "#475569",
        accent: "#0284c7",
        green: "#059669",
        amber: "#d97706",
        orange: "#ea580c",
        red: "#e11d48",
        purple: "#7c3aed",
      }
    : {
        surface: "#151b24",
        surface2: "#1b2330",
        border: "rgba(255, 255, 255, 0.10)",
        borderStrong: "rgba(255, 255, 255, 0.22)",
        text1: "#eef2f8",
        text2: "#9ba7b8",
        accent: "#38bdf8",
        green: "#10b981",
        amber: "#f59e0b",
        orange: "#f97316",
        red: "#f43f5e",
        purple: "#a78bfa",
      };

  const getVar = (name: string, fb: string): string => {
    if (typeof window === "undefined" || typeof document === "undefined") {
      return fb;
    }
    const val = window
      .getComputedStyle(document.documentElement)
      .getPropertyValue(name)
      .trim();
    return val || fb;
  };

  const green = getVar("--green", fallback.green);
  const amber = getVar("--amber", fallback.amber);
  const orange = getVar("--orange", fallback.orange);
  const red = getVar("--red", fallback.red);
  const purple = getVar("--purple", fallback.purple);

  return {
    surface: getVar("--bg-surface", fallback.surface),
    surface2: getVar("--bg-surface-2", fallback.surface2),
    border: getVar("--border", fallback.border),
    borderStrong: getVar("--border-strong", fallback.borderStrong),
    text1: getVar("--text-1", fallback.text1),
    text2: getVar("--text-2", fallback.text2),
    accent: getVar("--accent", fallback.accent),
    riskStroke: {
      safe: green,
      command: amber,
      migrate: orange,
      forbidden: red,
      unknown: purple,
    },
    riskFill: {
      safe: getVar("--green-bg", "rgba(16, 185, 129, 0.16)"),
      command: getVar("--amber-bg", "rgba(245, 158, 11, 0.16)"),
      migrate: getVar("--orange-bg", "rgba(249, 115, 22, 0.16)"),
      forbidden: getVar("--red-bg", "rgba(244, 63, 94, 0.16)"),
      unknown: getVar("--purple-bg", "rgba(167, 139, 250, 0.16)"),
    },
    otherFill: getVar("--bg-hover", fallback.surface2),
    otherStroke: getVar("--border-strong", fallback.borderStrong),
  };
}

function truncateCanvasText(
  ctx: CanvasRenderingContext2D,
  text: string,
  maxWidth: number,
): string {
  if (maxWidth <= 8) return "";
  if (ctx.measureText(text).width <= maxWidth) {
    return text;
  }
  const ellipsis = "…";
  let low = 0;
  let high = text.length;
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    const candidate = `${text.slice(0, mid)}${ellipsis}`;
    if (ctx.measureText(candidate).width <= maxWidth) {
      low = mid;
    } else {
      high = mid - 1;
    }
  }
  return low > 0 ? `${text.slice(0, low)}${ellipsis}` : "";
}

export interface TreemapCanvasProps {
  data: TreemapResponse | null;
  mode: ExplorerMode;
  theme: ThemeMode;
  collapsed: boolean;
  loading: boolean;
  selectedPathHash: PathHashHex | null;
  breadcrumbs: BreadcrumbItemDto[];
  height?: number;
  onToggleCollapsed: () => void;
  onSelectTile: (tile: TreemapTileDto) => void;
  onDrillDown: (pathHash: PathHashHex) => void;
  onNavigateBreadcrumb: (pathHash: PathHashHex) => void;
}

const DEFAULT_CANVAS_HEIGHT = 172;
const TILE_GAP = 2;

export function TreemapCanvas({
  data,
  mode,
  theme,
  collapsed,
  loading,
  selectedPathHash,
  breadcrumbs,
  height = DEFAULT_CANVAS_HEIGHT,
  onToggleCollapsed,
  onSelectTile,
  onDrillDown,
  onNavigateBreadcrumb,
}: TreemapCanvasProps) {
  const canvasHeight = Math.max(96, Math.min(360, Math.round(height)));
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [canvasWidth, setCanvasWidth] = useState<number>(820);
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  useEffect(() => {
    if (collapsed) return;
    const el = wrapRef.current;
    if (!el) return;

    const updateWidth = () => {
      const next = Math.floor(el.clientWidth);
      if (next > 100) {
        setCanvasWidth(next);
      }
    };
    updateWidth();

    if (typeof ResizeObserver !== "undefined") {
      const observer = new ResizeObserver(updateWidth);
      observer.observe(el);
      return () => observer.disconnect();
    }
    window.addEventListener("resize", updateWidth);
    return () => window.removeEventListener("resize", updateWidth);
  }, [collapsed]);

  const layoutTiles: SquarifiedTile<TreemapTileDto>[] = useMemo(() => {
    if (!data || data.tiles.length === 0) {
      return [];
    }
    return computeSquarifiedLayout(
      data.tiles,
      { x: 0, y: 0, width: canvasWidth, height: canvasHeight },
      (tile) => tile.metric_bytes,
    );
  }, [canvasHeight, canvasWidth, data]);

  // Reset hover index when tile set changes.
  useEffect(() => {
    setHoveredIdx(null);
  }, [data]);

  // Paint high-DPI canvas whenever layout, theme, selection, or hover state updates.
  useEffect(() => {
    if (collapsed) return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const dpr = Math.max(1, window.devicePixelRatio || 1);
    const backingW = Math.round(canvasWidth * dpr);
    const backingH = Math.round(canvasHeight * dpr);
    // Only reallocate canvas backing store when dimensions or DPR actually change
    // (avoids GPU buffer churn on every mousemove hover redraw).
    if (canvas.width !== backingW || canvas.height !== backingH) {
      canvas.width = backingW;
      canvas.height = backingH;
      canvas.style.width = `${canvasWidth}px`;
      canvas.style.height = `${canvasHeight}px`;
    }

    ctx.save();
    if (typeof ctx.setTransform === "function") {
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    } else {
      ctx.scale(dpr, dpr);
    }
    if (typeof ctx.clearRect === "function") {
      ctx.clearRect(0, 0, canvasWidth, canvasHeight);
    }

    const palette = readCanvasPalette(theme);
    ctx.fillStyle = palette.surface2;
    ctx.fillRect(0, 0, canvasWidth, canvasHeight);

    layoutTiles.forEach((tileRect, idx) => {
      const tile = tileRect.item;
      const x = tileRect.x + TILE_GAP / 2;
      const y = tileRect.y + TILE_GAP / 2;
      const w = Math.max(0, tileRect.width - TILE_GAP);
      const h = Math.max(0, tileRect.height - TILE_GAP);
      if (w < 1 || h < 1) return;

      const isSelected =
        Boolean(selectedPathHash) && tile.path_hash === selectedPathHash;
      const isHovered = hoveredIdx === idx;
      const isContainerTile = Boolean(tile.is_container);

      ctx.fillStyle = tile.is_other_bucket
        ? palette.otherFill
        : isContainerTile
          ? palette.surface
          : palette.riskFill[tile.risk_state];
      ctx.fillRect(x, y, w, h);

      if (isSelected || isHovered) {
        ctx.fillStyle =
          theme === "light"
            ? "rgba(2, 132, 199, 0.14)"
            : "rgba(56, 189, 248, 0.16)";
        ctx.fillRect(x, y, w, h);
      }

      // Crisp semantic stroke
      ctx.strokeStyle = isSelected
        ? palette.accent
        : isHovered
          ? palette.text1
          : tile.is_other_bucket || isContainerTile
            ? palette.otherStroke
            : palette.riskStroke[tile.risk_state];
      ctx.lineWidth = isSelected ? 2 : isHovered ? 1.5 : 1;
      ctx.strokeRect(x + 0.5, y + 0.5, Math.max(0, w - 1), Math.max(0, h - 1));

      // Top thin semantic bar for immediate risk differentiation (neutral segmented bar for containers)
      if (!tile.is_other_bucket && h >= 18 && w >= 18) {
        if (isContainerTile) {
          const summary = tile.subtree_summary;
          const actionable = sumActionableBytes(summary);
          const barW = Math.max(0, w - 2);
          ctx.fillStyle = palette.otherStroke;
          ctx.fillRect(x + 1, y + 1, barW, 3);
          if (summary && actionable > 0 && tile.allocated_bytes > 0) {
            const clampedTotal = Math.min(actionable, tile.allocated_bytes);
            let cursor = x + 1;
            const segments: Array<[number, string]> = [
              [summary.safe_bytes, palette.riskStroke.safe],
              [summary.command_bytes, palette.riskStroke.command],
              [summary.migrate_bytes, palette.riskStroke.migrate],
            ];
            for (const [bytes, color] of segments) {
              if (bytes <= 0) continue;
              const segW = Math.max(
                2,
                Math.round(
                  (bytes / Math.max(actionable, tile.allocated_bytes)) *
                    barW *
                    (actionable / clampedTotal),
                ),
              );
              const drawW = Math.min(segW, x + 1 + barW - cursor);
              if (drawW > 0) {
                ctx.fillStyle = color;
                ctx.fillRect(cursor, y + 1, drawW, 3);
                cursor += drawW;
              }
            }
          }
        } else {
          ctx.fillStyle = palette.riskStroke[tile.risk_state];
          ctx.fillRect(x + 1, y + 1, Math.max(0, w - 2), 3);
        }
      }

      // Draw readable labels only when tile area permits
      const padX = 7;
      const innerW = w - padX * 2;
      if (innerW >= 34 && h >= 26) {
        ctx.textBaseline = "top";
        ctx.fillStyle = palette.text1;
        ctx.font =
          '600 11.5px "Segoe UI Variable", "Segoe UI", "Microsoft YaHei UI", sans-serif';
        const titlePrefix = tile.is_dir ? "▸ " : "";
        const title = truncateCanvasText(
          ctx,
          `${titlePrefix}${tile.name}`,
          innerW,
        );
        if (title) {
          ctx.fillText(title, x + padX, y + 7);
        }

        if (h >= 44) {
          ctx.fillStyle = palette.text2;
          ctx.font =
            '500 10.5px "Cascadia Code", "JetBrains Mono", Consolas, monospace';
          const metricText =
            mode === "diff" && tile.delta_bytes != null
              ? formatSignedDelta(tile.delta_bytes)
              : formatBytes(tile.metric_bytes);
          const actionable = sumActionableBytes(tile.subtree_summary);
          const subLabel = tile.is_other_bucket
            ? metricText
            : isContainerTile
              ? actionable > 0
                ? `${metricText} · 含 ${formatBytes(actionable)} 可治理`
                : `${metricText} · 目录容器`
              : `${metricText} · ${RISK_LABEL[tile.risk_state]}`;
          const sub = truncateCanvasText(ctx, subLabel, innerW);
          if (sub) {
            ctx.fillText(sub, x + padX, y + 23);
          }
        }

        if (h >= 64 && data && data.total_metric_bytes > 0) {
          ctx.fillStyle = palette.text2;
          ctx.font =
            '400 10px "Cascadia Code", "JetBrains Mono", Consolas, monospace';
          const shareText = isContainerTile
            ? `占比 ${formatPercent(tile.metric_bytes, data.total_metric_bytes)} · 双击下钻`
            : `占比 ${formatPercent(tile.metric_bytes, data.total_metric_bytes)}`;
          const share = truncateCanvasText(ctx, shareText, innerW);
          if (share) {
            ctx.fillText(share, x + padX, y + 39);
          }
        }
      }
    });

    ctx.restore();
  }, [canvasHeight, canvasWidth, collapsed, data, hoveredIdx, layoutTiles, mode, selectedPathHash, theme]);

  const hitTestTile = useCallback(
    (event: MouseEvent<HTMLCanvasElement>): number | null => {
      const canvas = canvasRef.current;
      if (!canvas) return null;
      const rect = canvas.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return null;
      const scaleX = canvasWidth / rect.width;
      const scaleY = canvasHeight / rect.height;
      const px = (event.clientX - rect.left) * scaleX;
      const py = (event.clientY - rect.top) * scaleY;
      for (let idx = 0; idx < layoutTiles.length; idx += 1) {
        const t = layoutTiles[idx];
        if (
          t &&
          px >= t.x &&
          px <= t.x + t.width &&
          py >= t.y &&
          py <= t.y + t.height
        ) {
          return idx;
        }
      }
      return null;
    },
    [canvasHeight, canvasWidth, layoutTiles],
  );

  const handleMouseMove = (event: MouseEvent<HTMLCanvasElement>) => {
    const idx = hitTestTile(event);
    setHoveredIdx((prev) => (prev === idx ? prev : idx));
  };

  const handleMouseLeave = () => {
    setHoveredIdx(null);
  };

  const handleClick = (event: MouseEvent<HTMLCanvasElement>) => {
    if (event.detail > 1) return;
    const idx = hitTestTile(event);
    if (idx === null) return;
    const hit = layoutTiles[idx];
    if (hit && !hit.item.is_other_bucket) {
      onSelectTile(hit.item);
    }
  };

  const handleDoubleClick = (event: MouseEvent<HTMLCanvasElement>) => {
    const idx = hitTestTile(event);
    if (idx === null) return;
    const hit = layoutTiles[idx];
    if (hit && hit.item.is_dir && hit.item.path_hash) {
      onDrillDown(hit.item.path_hash);
    }
  };

  const hoveredTile =
    hoveredIdx !== null ? (layoutTiles[hoveredIdx]?.item ?? null) : null;

  return (
    <section
      className="treemap-pane"
      aria-label="Treemap 空间热力图"
      data-testid="treemap-card"
    >
      <div className="treemap-header">
        <div className="treemap-header-left">
          <div className="treemap-title-inline">
            <LayoutGrid size={13} aria-hidden="true" color="var(--accent)" />
            <span>Treemap</span>
            <span className="meta-chip mono">
              {mode === "diff" ? "按增量 Δ" : "按实占"}
            </span>
            {data && data.total_metric_bytes > 0 && (
              <span className="meta-chip mono">
                {formatBytes(data.total_metric_bytes)}
              </span>
            )}
          </div>

          <nav
            className="breadcrumb-bar"
            aria-label="Treemap 目录面包屑"
            data-testid="explorer-breadcrumbs"
          >
            {breadcrumbs.map((crumb, idx) => {
              const isLast = idx === breadcrumbs.length - 1;
              return (
                <span key={crumb.path_hash} className="breadcrumb-seg">
                  {idx > 0 && (
                    <ChevronRight
                      size={12}
                      aria-hidden="true"
                      className="breadcrumb-sep"
                    />
                  )}
                  <button
                    type="button"
                    className={`breadcrumb-btn mono ${isLast ? "active" : ""}`}
                    onClick={() => onNavigateBreadcrumb(crumb.path_hash)}
                    disabled={isLast}
                    title={crumb.full_path}
                  >
                    {crumb.name}
                  </button>
                </span>
              );
            })}
          </nav>
        </div>

        <button
          type="button"
          className="btn btn-sm"
          onClick={onToggleCollapsed}
          aria-expanded={!collapsed}
          data-testid="btn-toggle-treemap"
        >
          {collapsed ? (
            <>
              <ChevronDown size={13} aria-hidden="true" />
              <span>展开 Treemap</span>
            </>
          ) : (
            <>
              <ChevronUp size={13} aria-hidden="true" />
              <span>收起 Treemap</span>
            </>
          )}
        </button>
      </div>

      {!collapsed && (
        <>
          <div
            className="treemap-canvas-wrap"
            ref={wrapRef}
            data-testid="treemap-canvas-wrap"
          >
            {loading && !data ? (
              <div className="empty-state">正在计算 Squarified Treemap 布局…</div>
            ) : !data || layoutTiles.length === 0 ? (
              <div className="empty-state">
                当前目录层级暂无可绘制的 Treemap 占用区块。
              </div>
            ) : (
              <canvas
                ref={canvasRef}
                className="treemap-canvas"
                role="img"
                aria-label={`${data.root_path} Treemap 热力图，共 ${data.tiles.length} 个区块`}
                data-testid="treemap-canvas"
                onMouseMove={handleMouseMove}
                onMouseLeave={handleMouseLeave}
                onClick={handleClick}
                onDoubleClick={handleDoubleClick}
              />
            )}
          </div>

          <div
            className="treemap-statusbar"
            aria-live="polite"
            data-testid="treemap-tooltip"
          >
            {hoveredTile ? (
              <>
                <div className="treemap-tip-main">
                  <span className="treemap-tip-name truncate" title={hoveredTile.full_path}>
                    {hoveredTile.identity ?? hoveredTile.name}
                  </span>
                  {!hoveredTile.is_other_bucket && (
                    <RiskBadge
                      state={hoveredTile.risk_state}
                      isContainer={Boolean(hoveredTile.is_container)}
                      showTitle={false}
                    />
                  )}
                  <span
                    className="treemap-tip-path mono truncate"
                    title={hoveredTile.full_path}
                  >
                    {hoveredTile.full_path}
                  </span>
                </div>
                <div className="treemap-tip-metrics mono">
                  <span>实占 {formatBytes(hoveredTile.allocated_bytes)}</span>
                  {hoveredTile.delta_bytes != null && (
                    <span
                      className={
                        hoveredTile.delta_bytes > 0
                          ? "delta-inline-up"
                          : hoveredTile.delta_bytes < 0
                            ? "delta-inline-down"
                            : ""
                      }
                    >
                      Δ {formatSignedDelta(hoveredTile.delta_bytes)}
                    </span>
                  )}
                  {data && data.total_metric_bytes > 0 && (
                    <span>
                      占比{" "}
                      {formatPercent(
                        hoveredTile.metric_bytes,
                        data.total_metric_bytes,
                      )}
                    </span>
                  )}
                  {hoveredTile.is_dir && hoveredTile.path_hash && (
                    <span className="treemap-tip-hint">双击下钻</span>
                  )}
                </div>
              </>
            ) : (
              <div className="treemap-tip-idle">
                <span>
                  悬停区块查看完整路径与体积；单击高亮联动下方目录树；双击目录块下钻。
                </span>
                {data && data.tiles.length > 0 && (
                  <div className="treemap-quick-chips">
                    {data.tiles.slice(0, 5).map((tile) =>
                      tile.path_hash ? (
                        <button
                          key={tile.path_hash}
                          type="button"
                          className={`treemap-chip ${
                            selectedPathHash === tile.path_hash ? "active" : ""
                          }`}
                          onClick={() => onSelectTile(tile)}
                          onDoubleClick={() => {
                            if (tile.is_dir && tile.path_hash) {
                              onDrillDown(tile.path_hash);
                            }
                          }}
                          title={`${tile.full_path} · ${formatBytes(tile.allocated_bytes)}${
                            tile.is_dir ? "（双击下钻）" : ""
                          }`}
                        >
                          {tile.is_dir && (
                            <FolderOpen size={11} aria-hidden="true" />
                          )}
                          <span className="truncate">{tile.name}</span>
                          <span className="mono">
                            {mode === "diff" && tile.delta_bytes != null
                              ? formatSignedDelta(tile.delta_bytes)
                              : formatBytes(tile.metric_bytes)}
                          </span>
                        </button>
                      ) : (
                        <span
                          key="other-bucket"
                          className="treemap-chip other"
                          title={tile.identity ?? tile.name}
                        >
                          <span>{tile.name}</span>
                          <span className="mono">
                            {formatBytes(tile.metric_bytes)}
                          </span>
                        </span>
                      ),
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        </>
      )}
    </section>
  );
}
