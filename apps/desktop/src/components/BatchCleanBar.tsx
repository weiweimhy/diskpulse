import { CheckCircle2, Play, X } from "lucide-react";
import { formatBytes } from "../services/format";
import type {
  BatchCleanMode,
  BatchCleanTargetInput,
  QuarantineModePolicy,
} from "../types/ipc";

export interface BatchCleanBarProps {
  selectedItems: BatchCleanTargetInput[];
  cleanMode?: BatchCleanMode;
  quarantinePolicy: QuarantineModePolicy;
  onClearSelection: () => void;
  onOpenDryRunModal: () => void;
}

export function BatchCleanBar({
  selectedItems,
  cleanMode = "direct_delete",
  quarantinePolicy,
  onClearSelection,
  onOpenDryRunModal,
}: BatchCleanBarProps) {
  if (selectedItems.length === 0) {
    return null;
  }

  const totalBytes = selectedItems.reduce(
    (sum, item) => sum + item.allocated_bytes,
    0,
  );

  const policyHint =
    cleanMode === "direct_delete"
      ? "默认直接清理 · 立即释放源卷，弹窗内可切换隔离区"
      : quarantinePolicy === "force_same_drive"
        ? "隔离区 · 同盘暂存模式，清空后释放"
        : quarantinePolicy === "force_cross_drive"
          ? "隔离区 · 跨盘模式，移入即实释"
          : "隔离区 · 自动模式，优先跨盘实释 / 单盘暂存";

  return (
    <div
      className="batch-bar"
      role="region"
      aria-label="批量可直清缓存操作栏"
      data-testid="batch-clean-bar"
    >
      <div className="batch-bar-info">
        <CheckCircle2 size={15} aria-hidden="true" color="var(--green)" />
        <span>
          已勾选 <strong className="mono">{selectedItems.length}</strong> 个{" "}
          <strong>可直清</strong> 安全缓存项，预计涉及{" "}
          <strong className="mono">{formatBytes(totalBytes)}</strong>
        </span>
        <span className="batch-bar-hint">（{policyHint}）</span>
      </div>
      <div className="action-row">
        <button
          type="button"
          className="btn btn-sm"
          onClick={onClearSelection}
          data-testid="btn-batch-clear-selection"
        >
          <X size={12} aria-hidden="true" />
          <span>取消选择</span>
        </button>
        <button
          type="button"
          className="btn btn-sm btn-green"
          onClick={onOpenDryRunModal}
          title="先安全预检（Dry-run），逐项确认后再执行"
          data-testid="btn-batch-open-dryrun"
        >
          <Play size={12} aria-hidden="true" />
          <span>批量安全清理</span>
        </button>
      </div>
    </div>
  );
}
