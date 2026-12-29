import { Eye, FolderOpen, RotateCcw } from "lucide-react";
import { useMemo, useState } from "react";
import { formatTimestamp } from "../services/format";
import type { IgnoredPathEntryDto } from "../types/ipc";

export interface IgnoredPathsPanelProps {
  entries: IgnoredPathEntryDto[];
  selectedVolume?: string;
  onRestorePath: (fullPath: string) => Promise<boolean> | void;
  onOpenInExplorer?: (fullPath: string) => void;
}

export function IgnoredPathsPanel({
  entries,
  selectedVolume,
  onRestorePath,
  onOpenInExplorer,
}: IgnoredPathsPanelProps) {
  const [volumeFilter, setVolumeFilter] = useState<"all" | "current">("all");
  const [busyPath, setBusyPath] = useState<string | null>(null);

  const normalizedSelectedVol = selectedVolume?.trim().toUpperCase() ?? "";
  const countOnCurrentVol = useMemo(
    () =>
      normalizedSelectedVol
        ? entries.filter(
            (e) => e.volume.toUpperCase() === normalizedSelectedVol,
          ).length
        : 0,
    [entries, normalizedSelectedVol],
  );

  const visibleEntries = useMemo(() => {
    if (volumeFilter === "current" && normalizedSelectedVol) {
      return entries.filter(
        (e) => e.volume.toUpperCase() === normalizedSelectedVol,
      );
    }
    return entries;
  }, [entries, normalizedSelectedVol, volumeFilter]);

  const handleRestore = async (entry: IgnoredPathEntryDto) => {
    setBusyPath(entry.normalized_path);
    try {
      await onRestorePath(entry.display_path);
    } finally {
      setBusyPath((cur) => (cur === entry.normalized_path ? null : cur));
    }
  };

  return (
    <div className="manage-panel" data-testid="ignored-paths-panel">
      <div className="manage-panel-bar">
        <div className="manage-panel-summary">
          <span>
            共 <strong className="mono">{entries.length}</strong> 条已忽略路径
          </span>
          <span className="detail-muted">
            已忽略项会自动从工作台推荐与“可治理约 XX GB”口径扣除，但探索页仍完整保留以保证总账守恒。
          </span>
        </div>

        {normalizedSelectedVol && entries.length > 0 && (
          <div className="seg-ctrl" role="tablist" aria-label="按磁盘筛选忽略路径">
            <button
              type="button"
              role="tab"
              aria-selected={volumeFilter === "all"}
              className={`seg-btn ${volumeFilter === "all" ? "active" : ""}`}
              onClick={() => setVolumeFilter("all")}
              data-testid="btn-ignored-filter-all"
            >
              全部 ({entries.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={volumeFilter === "current"}
              className={`seg-btn ${volumeFilter === "current" ? "active" : ""}`}
              onClick={() => setVolumeFilter("current")}
              data-testid="btn-ignored-filter-current"
            >
              仅 {normalizedSelectedVol} ({countOnCurrentVol})
            </button>
          </div>
        )}
      </div>

      {visibleEntries.length === 0 ? (
        <div className="empty-inline manage-empty" data-testid="ignored-paths-empty">
          <Eye size={15} aria-hidden="true" />
          <div>
            <strong>暂无已忽略路径</strong>
            <p className="detail-muted">
              在工作台、目录树、按软件查看或大文件 Top 列表中右键任意目录/文件，即可快速加入忽略白名单。
            </p>
          </div>
        </div>
      ) : (
        <div className="manage-card-list" data-testid="ignored-paths-list">
          {visibleEntries.map((entry) => {
            const restoring = busyPath === entry.normalized_path;
            return (
              <div
                key={entry.normalized_path}
                className="manage-item-card"
                data-testid="ignored-path-row"
              >
                <div className="manage-item-main">
                  <div className="manage-item-head">
                    <span className="meta-chip mono">{entry.volume}</span>
                    <span className="manage-item-path mono path-break">
                      {entry.display_path}
                    </span>
                  </div>
                  <div className="manage-item-meta">
                    <span className="detail-muted mono">
                      忽略于 {formatTimestamp(entry.created_at_ms)}
                    </span>
                    {entry.note && (
                      <span className="detail-muted">· 备注：{entry.note}</span>
                    )}
                  </div>
                </div>

                <div className="manage-item-actions">
                  {onOpenInExplorer && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => onOpenInExplorer(entry.display_path)}
                      title="在资源管理器中打开"
                      data-testid={`btn-open-ignored-${entry.normalized_path}`}
                    >
                      <FolderOpen size={12} aria-hidden="true" />
                      <span>打开</span>
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    onClick={() => void handleRestore(entry)}
                    disabled={restoring}
                    data-testid={`btn-restore-ignored-${entry.normalized_path}`}
                  >
                    <RotateCcw size={12} aria-hidden="true" />
                    <span>{restoring ? "恢复中…" : "恢复显示"}</span>
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
