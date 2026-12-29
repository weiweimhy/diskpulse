import { Copy, FolderOpen } from "lucide-react";

export interface RowQuickActionsProps {
  fullPath: string;
  displayName?: string;
  onOpenInExplorer: (fullPath: string) => void;
  onCopyPath: (fullPath: string) => void;
}

/**
 * Restrained inline quick actions (Open in Explorer + Copy full path) revealed on parent
 * row `:hover` or `:focus-within` with fixed width reservation so rows never shift layout
 * (Spec 05 §7.2).
 */
export function RowQuickActions({
  fullPath,
  displayName,
  onOpenInExplorer,
  onCopyPath,
}: RowQuickActionsProps) {
  const targetLabel = displayName || fullPath;
  return (
    <span className="row-quick-actions" data-testid="row-quick-actions">
      <button
        type="button"
        className="icon-btn row-quick-btn"
        title={`在资源管理器中打开：${fullPath}`}
        aria-label={`在资源管理器中打开 ${targetLabel}`}
        data-testid="btn-quick-open-explorer"
        onClick={(e) => {
          e.stopPropagation();
          onOpenInExplorer(fullPath);
        }}
      >
        <FolderOpen size={13} aria-hidden="true" />
      </button>
      <button
        type="button"
        className="icon-btn row-quick-btn"
        title={`复制完整路径：${fullPath}`}
        aria-label={`复制完整路径 ${targetLabel}`}
        data-testid="btn-quick-copy-path"
        onClick={(e) => {
          e.stopPropagation();
          onCopyPath(fullPath);
        }}
      >
        <Copy size={13} aria-hidden="true" />
      </button>
    </span>
  );
}
