import {
  AlertTriangle,
  Archive,
  ChevronDown,
  ChevronRight,
  CloudOff,
  FileCheck2,
  FolderOutput,
  Info,
  Loader2,
  Package,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { getDesktopBridge, normalizeCommandError } from "../services/bridge";
import { formatBytes, formatCount, formatTimestamp } from "../services/format";
import type {
  ConfigAdapterProbeItemDto,
  ConfigRelocationProbeReportDto,
  ImArchiveAppKind,
  ImArchiveBatchDto,
  ImArchiveBatchListDto,
  ImArchiveBatchStatus,
  ImArchiveEntryDto,
  ImArchiveEntryStatus,
  ImColdMediaDiscoveryReportDto,
  InspectorPlanLaunchRef,
  KnownFoldersProbeReportDto,
  RelocationKind,
  RelocationRecordDto,
  RelocationRecordListDto,
  RelocationStatus,
  RestoreImArchiveBatchReportDto,
  RollbackRelocationReportDto,
} from "../types/ipc";
import { RowQuickActions } from "./RowQuickActions";

const RELOCATION_KIND_LABELS: Record<RelocationKind, string> = {
  known_folder: "已知文件夹",
  config_relocate: "配置感知改道",
  msix_move: "MSIX 应用移动",
};

const RELOCATION_STATUS_LABELS: Record<RelocationStatus, string> = {
  running: "执行中",
  active: "已生效",
  partial: "部分完成",
  interrupted: "已中断",
  rolled_back: "已回滚",
  failed: "失败",
};

const IM_APP_LABELS: Record<ImArchiveAppKind, string> = {
  wechat_v3: "微信 3.x",
  wechat_v4: "微信 4.0",
  ntqq: "NTQQ",
  qq_legacy: "旧版 QQ",
};

const IM_BATCH_STATUS_LABELS: Record<ImArchiveBatchStatus, string> = {
  running: "归档中",
  completed: "已完成",
  partial: "部分完成",
  interrupted: "已中断（可恢复）",
  cancelled: "已取消（可恢复）",
  restored: "已全部恢复",
  partial_restored: "部分恢复",
};

const IM_ENTRY_STATUS_LABELS: Record<ImArchiveEntryStatus, string> = {
  archived: "已归档（可恢复）",
  failed: "归档失败",
  restored: "已原位恢复",
  restore_skipped_conflict: "跳过（原位已存在同名文件）",
  restore_failed: "恢复失败",
};

function relocationStatusPillClass(status: RelocationStatus): string {
  switch (status) {
    case "active":
      return "status-ok";
    case "partial":
    case "interrupted":
    case "running":
      return "status-warn";
    case "failed":
      return "status-danger";
    case "rolled_back":
      return "status-muted";
  }
}

function imBatchStatusPillClass(status: ImArchiveBatchStatus): string {
  switch (status) {
    case "completed":
      return "status-ok";
    case "partial":
    case "interrupted":
    case "cancelled":
    case "partial_restored":
    case "running":
      return "status-warn";
    case "restored":
      return "status-muted";
  }
}

function formatMechanismShort(
  mechanism: ConfigAdapterProbeItemDto["mechanism"],
): string {
  switch (mechanism) {
    case "env_only":
      return "环境变量";
    case "config_file_only":
      return "工具配置文件";
    case "env_and_config_file":
      return "环境变量 + 配置文件";
  }
}

export interface ConfigAdaptersStripProps {
  selectedVolume: string;
  configProbe: ConfigRelocationProbeReportDto | null;
  onOpenPlanLaunch?: (launch: InspectorPlanLaunchRef) => void;
}

export function ConfigAdaptersStrip({
  selectedVolume,
  configProbe,
  onOpenPlanLaunch,
}: ConfigAdaptersStripProps) {
  const [expandedAll, setExpandedAll] = useState(false);

  const adapters = useMemo(() => {
    const list = configProbe?.adapters ?? [];
    return [...list].sort((a, b) => {
      const score = (x: ConfigAdapterProbeItemDto) =>
        (x.conflicts.length > 0 ? 100 : 0) +
        (x.mechanism !== "env_only" ? 50 : 0) +
        (x.is_tool_installed ? 20 : 0) +
        (x.is_on_system_drive ? 10 : 0);
      return score(b) - score(a);
    });
  }, [configProbe?.adapters]);

  if (!configProbe || adapters.length === 0) {
    return null;
  }

  const visibleAdapters = expandedAll ? adapters : adapters.slice(0, 4);

  return (
    <div
      className="reloc-adapter-strip"
      role="region"
      aria-label="V1.7 配置感知迁移适配器"
      data-testid="gov-config-adapters-strip"
    >
      <div className="reloc-section-head">
        <div className="reloc-section-title-group">
          <SlidersHorizontal size={14} aria-hidden="true" />
          <strong>配置感知迁移适配器（备份原配置 · 冲突检测 · 一键回滚）</strong>
          <span className="meta-chip mono">
            就绪 {configProbe.ready_count}
            {configProbe.conflict_count > 0
              ? ` · 冲突 ${configProbe.conflict_count}`
              : ""}
            {configProbe.downgraded_count > 0
              ? ` · 降级指引 ${configProbe.downgraded_count}`
              : ""}
          </span>
        </div>
        {adapters.length > 4 && (
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setExpandedAll((v) => !v)}
            data-testid="btn-toggle-all-config-adapters"
          >
            <span>
              {expandedAll ? "收起部分适配器" : `展开全部 (${adapters.length})`}
            </span>
          </button>
        )}
      </div>

      <div className="reloc-adapter-grid">
        {visibleAdapters.map((item) => {
          const isDowngraded = item.availability === "downgraded_to_guide";
          return (
            <div
              key={item.adapter_id}
              className="reloc-adapter-card"
              data-testid={`config-adapter-card-${item.adapter}`}
            >
              <div className="reloc-adapter-card-head">
                <span className="gov-cell-title truncate" title={item.display_name}>
                  {item.display_name}
                </span>
                <span className="tiny-tag">
                  {formatMechanismShort(item.mechanism)}
                </span>
              </div>

              <div
                className="mono gov-cell-sub truncate"
                title={item.effective_current_path ?? item.config_file_path ?? ""}
              >
                {item.effective_current_path ??
                  item.config_file_path ??
                  "未检测到活动路径"}
              </div>

              {item.conflicts.length > 0 && (
                <div
                  className="reloc-inline-warn"
                  title={item.conflicts.map((c) => c.message).join("\n")}
                >
                  <AlertTriangle size={12} aria-hidden="true" />
                  <span className="truncate">{item.conflicts[0]!.message}</span>
                </div>
              )}

              {isDowngraded && item.downgrade_reason && (
                <div
                  className="reloc-inline-muted"
                  title={item.downgrade_reason}
                >
                  <Info size={12} aria-hidden="true" />
                  <span className="truncate">{item.downgrade_reason}</span>
                </div>
              )}

              <div className="reloc-adapter-card-foot">
                <span className="mono gov-cell-sub">
                  {typeof item.scanned_allocated_bytes === "number" &&
                  item.scanned_allocated_bytes > 0
                    ? formatBytes(item.scanned_allocated_bytes)
                    : item.is_on_system_drive
                      ? "位于系统盘"
                      : "已离系统盘"}
                </span>
                {onOpenPlanLaunch && !isDowngraded ? (
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    onClick={() =>
                      onOpenPlanLaunch({
                        recipe_kind: "config_aware_relocate",
                        volume: selectedVolume,
                        target_path: item.suggested_target_path ?? null,
                        title: `配置感知迁移 · ${item.display_name}`,
                        options: {
                          adapter_id: item.adapter_id,
                          migration_mode: item.default_migration_mode,
                        },
                      })
                    }
                    data-testid={`btn-launch-config-adapter-${item.adapter}`}
                  >
                    <span>配置感知迁移</span>
                  </button>
                ) : (
                  <span className="tiny-tag" title={item.manual_guide}>
                    {isDowngraded ? "仅人工指引" : "可在抽屉配置"}
                  </span>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export interface KnownFoldersAndRelocationLedgerViewProps {
  selectedVolume: string;
  knownFoldersProbe: KnownFoldersProbeReportDto | null;
  relocationList: RelocationRecordListDto | null;
  loading: boolean;
  loadingMore: boolean;
  kindFilter: "all" | RelocationKind;
  statusFilter: "all" | RelocationStatus;
  onChangeKindFilter: (next: "all" | RelocationKind) => void;
  onChangeStatusFilter: (next: "all" | RelocationStatus) => void;
  onLoadMore: () => void;
  onRefreshProbe: () => void;
  onOpenPlanLaunch?: (launch: InspectorPlanLaunchRef) => void;
  onRollbackCompleted: (
    record: RelocationRecordDto,
    report: RollbackRelocationReportDto,
  ) => void;
  onRollbackFailed: (record: RelocationRecordDto, message: string) => void;
  onOpenInExplorer: (fullPath: string) => void;
  onCopyPath: (fullPath: string) => void;
}

export function KnownFoldersAndRelocationLedgerView({
  selectedVolume,
  knownFoldersProbe,
  relocationList,
  loading,
  loadingMore,
  kindFilter,
  statusFilter,
  onChangeKindFilter,
  onChangeStatusFilter,
  onLoadMore,
  onRefreshProbe,
  onOpenPlanLaunch,
  onRollbackCompleted,
  onRollbackFailed,
  onOpenInExplorer,
  onCopyPath,
}: KnownFoldersAndRelocationLedgerViewProps) {
  const [rollbackTarget, setRollbackTarget] =
    useState<RelocationRecordDto | null>(null);
  const [moveDataBack, setMoveDataBack] = useState(true);
  const [forceOverwriteModified, setForceOverwriteModified] = useState(false);
  const [rollingBack, setRollingBack] = useState(false);
  const [rollbackModalError, setRollbackModalError] = useState<string | null>(
    null,
  );

  useEffect(() => {
    if (!rollbackTarget) return;
    setMoveDataBack(rollbackTarget.relocation_kind === "known_folder");
    setForceOverwriteModified(false);
    setRollbackModalError(null);
  }, [rollbackTarget]);

  useEffect(() => {
    if (!rollbackTarget) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !rollingBack) {
        e.preventDefault();
        setRollbackTarget(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [rollbackTarget, rollingBack]);

  const handleConfirmRollback = useCallback(async () => {
    if (!rollbackTarget || rollingBack) return;
    const bridge = getDesktopBridge();
    if (typeof bridge.rollbackRelocation !== "function") {
      const msg = "当前运行桥接不支持一键回滚原生迁移记录";
      setRollbackModalError(msg);
      onRollbackFailed(rollbackTarget, msg);
      return;
    }
    setRollingBack(true);
    setRollbackModalError(null);
    try {
      const report = await bridge.rollbackRelocation({
        record_id: rollbackTarget.record_id,
        move_data_back:
          rollbackTarget.relocation_kind === "known_folder"
            ? moveDataBack
            : undefined,
        force_overwrite_modified:
          rollbackTarget.relocation_kind === "config_relocate"
            ? forceOverwriteModified
            : undefined,
      });
      const finished = rollbackTarget;
      setRollbackTarget(null);
      onRollbackCompleted(finished, report);
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      const msg = norm.detail
        ? `${norm.message}（${norm.detail}）`
        : norm.message;
      setRollbackModalError(msg);
      onRollbackFailed(rollbackTarget, msg);
    } finally {
      setRollingBack(false);
    }
  }, [
    forceOverwriteModified,
    moveDataBack,
    onRollbackCompleted,
    onRollbackFailed,
    rollbackTarget,
    rollingBack,
  ]);

  const folders = knownFoldersProbe?.folders ?? [];
  const records = relocationList?.items ?? [];
  const summary = relocationList?.summary ?? null;

  return (
    <div
      className="reloc-subview-stack"
      data-testid="relocation-subpanel-known-folders"
    >
      {/* Upper Section: 6 Standard Known Folders */}
      <div className="reloc-section-card">
        <div className="reloc-section-head">
          <div className="reloc-section-title-group">
            <FolderOutput size={14} aria-hidden="true" />
            <strong>已知文件夹原生重定向（IKnownFolderManager · 普通权限）</strong>
            {knownFoldersProbe && (
              <span className="meta-chip mono">
                可迁移 {knownFoldersProbe.redirectable_count} / {folders.length}
                {knownFoldersProbe.onedrive_kfm_blocked_count > 0
                  ? ` · OneDrive 托管 ${knownFoldersProbe.onedrive_kfm_blocked_count}`
                  : ""}
              </span>
            )}
          </div>
          <div className="row-actions">
            {onOpenPlanLaunch && (
              <>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    onOpenPlanLaunch({
                      recipe_kind: "onedrive_dehydrate",
                      volume: selectedVolume,
                      title: "OneDrive 官方脱水计划（仅联机保留）",
                    })
                  }
                  data-testid="btn-gov-launch-onedrive-dehydrate"
                >
                  <CloudOff size={12} aria-hidden="true" />
                  <span>OneDrive 官方脱水</span>
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    onOpenPlanLaunch({
                      recipe_kind: "msix_native_move",
                      volume: selectedVolume,
                      title: "MSIX 应用原生迁移评估",
                    })
                  }
                  data-testid="btn-gov-launch-msix-move"
                >
                  <Package size={12} aria-hidden="true" />
                  <span>MSIX 迁移评估</span>
                </button>
              </>
            )}
            <button
              type="button"
              className="btn btn-sm"
              onClick={onRefreshProbe}
              disabled={loading}
              data-testid="btn-kf-refresh"
            >
              <RefreshCw
                size={12}
                className={loading ? "spin" : undefined}
                aria-hidden="true"
              />
              <span>重新探测</span>
            </button>
          </div>
        </div>

        <p className="card-subtitle">
          仅覆盖 6 个标准用户内容目录（不含 AppData / Profile 根）；命中 OneDrive KFM 备份托管时强制阻断重定向，避免同步灾难并引导改用官方脱水。
        </p>

        {folders.length > 0 ? (
          <div className="gov-table-wrap reloc-compact-table">
            <table className="gov-table" data-testid="known-folders-table">
              <colgroup>
                <col style={{ width: "20%" }} />
                <col style={{ width: "33%" }} />
                <col style={{ width: "11%" }} />
                <col style={{ width: "20%" }} />
                <col style={{ width: "16%" }} />
              </colgroup>
              <thead>
                <tr>
                  <th>已知文件夹</th>
                  <th>当前路径</th>
                  <th className="col-right">已扫占用</th>
                  <th>能力与护栏状态</th>
                  <th className="col-right">操作</th>
                </tr>
              </thead>
              <tbody>
                {folders.map((folder) => (
                  <tr
                    key={folder.folder_id}
                    data-testid={`kf-row-${folder.folder_id}`}
                  >
                    <td>
                      <div className="gov-title-row">
                        <span className="gov-cell-title">
                          {folder.display_name}
                        </span>
                        {folder.is_top_recommended && (
                          <span className="meta-chip env-installed-badge">
                            最推荐
                          </span>
                        )}
                        {folder.requires_app_compat_confirmation && (
                          <span className="tiny-tag">需兼容性确认</span>
                        )}
                      </div>
                    </td>
                    <td>
                      {folder.current_path ? (
                        <div className="gov-path-line">
                          <span
                            className="mono gov-path-cell truncate"
                            title={folder.current_path}
                          >
                            {folder.current_path}
                          </span>
                          <RowQuickActions
                            fullPath={folder.current_path}
                            displayName={folder.display_name}
                            onOpenInExplorer={onOpenInExplorer}
                            onCopyPath={onCopyPath}
                          />
                        </div>
                      ) : (
                        <span className="gov-cell-sub">未探测到路径</span>
                      )}
                    </td>
                    <td className="col-right mono gov-size-cell">
                      {typeof folder.scanned_allocated_bytes === "number"
                        ? formatBytes(folder.scanned_allocated_bytes)
                        : "—"}
                    </td>
                    <td>
                      {folder.managed_by_onedrive ? (
                        <div className="gov-status-stack">
                          <span
                            className="status-pill status-warn"
                            data-testid={`kf-kfm-badge-${folder.folder_id}`}
                          >
                            OneDrive KFM 托管阻断
                          </span>
                          {folder.block_reason && (
                            <span
                              className="gov-cell-sub truncate"
                              title={folder.block_reason}
                            >
                              {folder.block_reason}
                            </span>
                          )}
                        </div>
                      ) : !folder.can_redirect ? (
                        <div className="gov-status-stack">
                          <span className="status-pill status-danger">
                            策略或权限受限
                          </span>
                          {folder.block_reason && (
                            <span
                              className="gov-cell-sub truncate"
                              title={folder.block_reason}
                            >
                              {folder.block_reason}
                            </span>
                          )}
                        </div>
                      ) : !folder.is_on_system_drive ? (
                        <span className="status-pill status-ok">
                          已迁移至非系统盘
                        </span>
                      ) : (
                        <span className="status-pill status-migrate">
                          位于系统盘 · 可原生迁移
                        </span>
                      )}
                    </td>
                    <td className="col-right">
                      {folder.managed_by_onedrive ? (
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={!onOpenPlanLaunch}
                          onClick={() =>
                            onOpenPlanLaunch?.({
                              recipe_kind: "onedrive_dehydrate",
                              volume: selectedVolume,
                              title: `OneDrive 官方脱水（${folder.display_name}）`,
                            })
                          }
                          data-testid={`btn-kf-switch-onedrive-${folder.folder_id}`}
                        >
                          <CloudOff size={12} aria-hidden="true" />
                          <span>改用脱水</span>
                        </button>
                      ) : folder.can_redirect ? (
                        <button
                          type="button"
                          className="btn btn-sm btn-primary"
                          disabled={!onOpenPlanLaunch}
                          onClick={() =>
                            onOpenPlanLaunch?.({
                              recipe_kind: "known_folder_redirect",
                              volume: selectedVolume,
                              title: `已知文件夹原生迁移 · ${folder.display_name}`,
                              options: { folder_id: folder.folder_id },
                            })
                          }
                          data-testid={`btn-kf-migrate-${folder.folder_id}`}
                        >
                          <FolderOutput size={12} aria-hidden="true" />
                          <span>
                            {folder.is_on_system_drive ? "原生迁移" : "更改位置"}
                          </span>
                        </button>
                      ) : (
                        <span className="gov-cell-sub">已保护</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="empty-state">
            暂未获取到本机已知文件夹探测信息，请点击「重新探测」。
          </div>
        )}
      </div>

      {/* Lower Section: Unified Relocation Ledger & One-Click Rollback */}
      <div className="reloc-section-card">
        <div className="reloc-section-head">
          <div className="reloc-section-title-group">
            <RotateCcw size={14} aria-hidden="true" />
            <strong>原生迁移统一台账与一键回滚（relocation_records）</strong>
            {summary && (
              <span className="meta-chip mono">
                生效 {summary.active_records} · 累计跨盘转移{" "}
                {formatBytes(summary.total_moved_bytes)}
                {summary.interrupted_records > 0
                  ? ` · 中断 ${summary.interrupted_records}`
                  : ""}
              </span>
            )}
          </div>
          <div className="row-actions">
            <label className="picker-group">
              <span className="picker-label">类型</span>
              <select
                aria-label="按迁移类型筛选台账"
                className="select-input compact-select"
                value={kindFilter}
                onChange={(e) =>
                  onChangeKindFilter(e.target.value as "all" | RelocationKind)
                }
                data-testid="reloc-kind-filter"
              >
                <option value="all">全部类型</option>
                <option value="known_folder">已知文件夹</option>
                <option value="config_relocate">配置感知改道</option>
                <option value="msix_move">MSIX 应用移动</option>
              </select>
            </label>

            <label className="picker-group">
              <span className="picker-label">状态</span>
              <select
                aria-label="按迁移状态筛选台账"
                className="select-input compact-select-sm"
                value={statusFilter}
                onChange={(e) =>
                  onChangeStatusFilter(
                    e.target.value as "all" | RelocationStatus,
                  )
                }
                data-testid="reloc-status-filter"
              >
                <option value="all">全部状态</option>
                <option value="active">已生效</option>
                <option value="partial">部分完成</option>
                <option value="interrupted">已中断</option>
                <option value="rolled_back">已回滚</option>
                <option value="failed">失败</option>
              </select>
            </label>
          </div>
        </div>

        <div className="gov-table-wrap">
          {records.length > 0 ? (
            <>
              <table className="gov-table" data-testid="relocation-ledger-table">
                <colgroup>
                  <col style={{ width: "18%" }} />
                  <col style={{ width: "36%" }} />
                  <col style={{ width: "13%" }} />
                  <col style={{ width: "17%" }} />
                  <col style={{ width: "16%" }} />
                </colgroup>
                <thead>
                  <tr>
                    <th>迁移对象</th>
                    <th>原路径 → 目标路径 / 备份</th>
                    <th className="col-right">跨盘转移量</th>
                    <th>状态</th>
                    <th className="col-right">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {records.map((rec) => {
                    const canRollback =
                      rec.can_rollback ??
                      (rec.reversible &&
                        rec.status !== "rolled_back" &&
                        rec.status !== "failed");
                    return (
                      <tr
                        key={rec.record_id}
                        data-testid={`reloc-row-${rec.record_id}`}
                      >
                        <td>
                          <div className="gov-title-row">
                            <span className="gov-cell-title truncate">
                              {rec.display_name}
                            </span>
                            <span className="tiny-tag">
                              {RELOCATION_KIND_LABELS[rec.relocation_kind]}
                            </span>
                          </div>
                          <div className="gov-cell-sub mono">
                            {formatTimestamp(rec.updated_at_ms)}
                          </div>
                        </td>
                        <td>
                          <div className="gov-path-line">
                            <span
                              className="mono gov-path-cell truncate"
                              title={rec.source_path}
                            >
                              {rec.source_path}
                            </span>
                            <RowQuickActions
                              fullPath={rec.source_path}
                              displayName={`${rec.display_name} 原路径`}
                              onOpenInExplorer={onOpenInExplorer}
                              onCopyPath={onCopyPath}
                            />
                          </div>
                          <div className="gov-path-line">
                            <span
                              className="mono gov-cell-sub truncate"
                              title={rec.target_path}
                            >
                              → {rec.target_path}
                            </span>
                            <RowQuickActions
                              fullPath={rec.target_path}
                              displayName={`${rec.display_name} 目标路径`}
                              onOpenInExplorer={onOpenInExplorer}
                              onCopyPath={onCopyPath}
                            />
                          </div>
                          {rec.config_backup_path && (
                            <div
                              className="mono gov-cell-sub truncate"
                              title={`配置备份：${rec.config_backup_path}`}
                              data-testid={`reloc-backup-${rec.record_id}`}
                            >
                              备份：{rec.config_backup_path}
                            </div>
                          )}
                        </td>
                        <td className="col-right">
                          <div className="mono gov-size-cell">
                            {formatBytes(rec.moved_bytes)}
                          </div>
                          <div className="gov-cell-sub mono">
                            {rec.moved_bytes > 0
                              ? `跨盘转移 · ${formatCount(rec.file_count)} 文件`
                              : "仅改道（0 B）"}
                          </div>
                        </td>
                        <td>
                          <div className="gov-status-stack">
                            <span
                              className={`status-pill ${relocationStatusPillClass(rec.status)}`}
                            >
                              {RELOCATION_STATUS_LABELS[rec.status]}
                            </span>
                            {rec.note && (
                              <span
                                className="gov-cell-sub truncate"
                                title={rec.note}
                              >
                                {rec.note}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="col-right">
                          {canRollback ? (
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => setRollbackTarget(rec)}
                              data-testid={`btn-reloc-rollback-${rec.record_id}`}
                            >
                              <RotateCcw size={12} aria-hidden="true" />
                              <span>一键回滚</span>
                            </button>
                          ) : (
                            <span className="gov-cell-sub">
                              {rec.status === "rolled_back"
                                ? "已回滚"
                                : "不可回滚"}
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>

              {relocationList?.has_more && (
                <div className="gov-audit-footer">
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={loadingMore || loading}
                    onClick={onLoadMore}
                    data-testid="btn-reloc-load-more"
                  >
                    {loadingMore && (
                      <Loader2 size={12} className="spin" aria-hidden="true" />
                    )}
                    <span>
                      {loadingMore ? "正在加载更多…" : "加载更多迁移记录"}
                    </span>
                  </button>
                </div>
              )}
            </>
          ) : (
            <div className="empty-state" data-testid="relocation-ledger-empty">
              暂无符合条件的原生迁移记录。执行已知文件夹重定向、配置感知迁移或 MSIX 原生移动后将自动写入可回滚台账。
            </div>
          )}
        </div>
      </div>

      {/* Explicit Confirmation Modal: One-Click Relocation Rollback */}
      {rollbackTarget && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="确认一键回滚原生迁移记录"
          data-testid="reloc-rollback-modal"
          onClick={(e) => {
            if (e.target === e.currentTarget && !rollingBack) {
              setRollbackTarget(null);
            }
          }}
        >
          <div className="modal-box">
            <div className="modal-head">
              <div className="modal-title-group">
                <RotateCcw size={16} color="var(--accent)" aria-hidden="true" />
                <span className="modal-title">
                  确认一键回滚「{rollbackTarget.display_name}」？
                </span>
              </div>
              <button
                type="button"
                className="btn btn-icon btn-sm"
                aria-label="关闭回滚确认弹窗"
                disabled={rollingBack}
                onClick={() => setRollbackTarget(null)}
              >
                <X size={14} aria-hidden="true" />
              </button>
            </div>

            <div className="modal-body">
              {rollbackModalError && (
                <div
                  className="callout danger"
                  role="alert"
                  data-testid="reloc-rollback-modal-error"
                >
                  <ShieldAlert size={16} aria-hidden="true" />
                  <div>
                    <strong>回滚失败：</strong>
                    <span>{rollbackModalError}</span>
                  </div>
                </div>
              )}

              <div className="gov-modal-path-list">
                <div className="gov-modal-path-item">
                  <div className="gov-cell-sub">恢复回原路径</div>
                  <div className="mono gov-modal-fullpath">
                    {rollbackTarget.source_path}
                  </div>
                </div>
                <div className="gov-modal-path-item">
                  <div className="gov-cell-sub">当前迁往路径</div>
                  <div className="mono gov-modal-fullpath">
                    {rollbackTarget.target_path}
                  </div>
                </div>
                {rollbackTarget.config_backup_path && (
                  <div className="gov-modal-path-item">
                    <div className="gov-cell-sub">将还原配置备份</div>
                    <div className="mono gov-modal-fullpath">
                      {rollbackTarget.config_backup_path}
                    </div>
                  </div>
                )}
              </div>

              {rollbackTarget.relocation_kind === "known_folder" && (
                <label className="check-row">
                  <input
                    type="checkbox"
                    checked={moveDataBack}
                    disabled={rollingBack}
                    onChange={(e) => setMoveDataBack(e.target.checked)}
                    data-testid="chk-reloc-move-back"
                  />
                  <span>
                    同时将新目录文件回迁至原目录（校验原盘剩余空间与 SHA-256，同名冲突自动跳过）
                  </span>
                </label>
              )}

              {rollbackTarget.relocation_kind === "config_relocate" && (
                <label className="check-row">
                  <input
                    type="checkbox"
                    checked={forceOverwriteModified}
                    disabled={rollingBack}
                    onChange={(e) => setForceOverwriteModified(e.target.checked)}
                    data-testid="chk-reloc-force-overwrite"
                  />
                  <span>
                    若配置文件已被手动修改，强制以备份还原（默认关闭以防覆盖你的后续手改）
                  </span>
                </label>
              )}

              <div className="callout info">
                <ShieldCheck size={16} aria-hidden="true" />
                <div>
                  回滚完成后将同步更新 <code className="mono">relocation_records</code>{" "}
                  并追加不可变审计日志（<code className="mono">relocation_rollback</code>）。
                </div>
              </div>
            </div>

            <div className="modal-foot">
              <button
                type="button"
                className="btn btn-sm"
                disabled={rollingBack}
                onClick={() => setRollbackTarget(null)}
                data-testid="btn-reloc-rollback-cancel"
              >
                取消
              </button>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                disabled={rollingBack}
                onClick={() => void handleConfirmRollback()}
                data-testid="btn-reloc-rollback-confirm"
              >
                {rollingBack ? (
                  <Loader2 size={13} className="spin" aria-hidden="true" />
                ) : (
                  <RotateCcw size={13} aria-hidden="true" />
                )}
                <span>确认执行一键回滚</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export interface ImColdArchiveSubViewProps {
  selectedVolume: string;
  imDiscovery: ImColdMediaDiscoveryReportDto | null;
  imBatchList: ImArchiveBatchListDto | null;
  loading: boolean;
  loadingMore: boolean;
  appFilter: "all" | ImArchiveAppKind;
  statusFilter: "all" | ImArchiveBatchStatus;
  onChangeAppFilter: (next: "all" | ImArchiveAppKind) => void;
  onChangeStatusFilter: (next: "all" | ImArchiveBatchStatus) => void;
  onLoadMore: () => void;
  onRefreshDiscovery: () => void;
  onOpenPlanLaunch?: (launch: InspectorPlanLaunchRef) => void;
  onRestoreCompleted: (
    batch: ImArchiveBatchDto,
    report: RestoreImArchiveBatchReportDto,
  ) => void;
  onRestoreFailed: (batch: ImArchiveBatchDto, message: string) => void;
  onOpenInExplorer: (fullPath: string) => void;
  onCopyPath: (fullPath: string) => void;
}

interface ImRestoreConfirmState {
  batch: ImArchiveBatchDto;
  relPaths: string[] | null;
  targetFileCount: number;
  targetBytes: number;
}

export function ImColdArchiveSubView({
  selectedVolume,
  imDiscovery,
  imBatchList,
  loading,
  loadingMore,
  appFilter,
  statusFilter,
  onChangeAppFilter,
  onChangeStatusFilter,
  onLoadMore,
  onRefreshDiscovery,
  onOpenPlanLaunch,
  onRestoreCompleted,
  onRestoreFailed,
  onOpenInExplorer,
  onCopyPath,
}: ImColdArchiveSubViewProps) {
  const [expandedBatchIds, setExpandedBatchIds] = useState<Set<string>>(
    () => new Set(),
  );
  const [entriesByBatchId, setEntriesByBatchId] = useState<
    Record<string, ImArchiveEntryDto[]>
  >({});
  const [loadingEntriesBatchId, setLoadingEntriesBatchId] = useState<
    string | null
  >(null);
  const [selectedRelPathsByBatch, setSelectedRelPathsByBatch] = useState<
    Record<string, Set<string>>
  >({});

  const [restoreConfirm, setRestoreConfirm] =
    useState<ImRestoreConfirmState | null>(null);
  const [removeArchiveCopy, setRemoveArchiveCopy] = useState(false);
  const [restoring, setRestoring] = useState(false);
  const [restoreModalError, setRestoreModalError] = useState<string | null>(
    null,
  );

  useEffect(() => {
    if (!restoreConfirm) return;
    setRemoveArchiveCopy(false);
    setRestoreModalError(null);
  }, [restoreConfirm]);

  useEffect(() => {
    if (!restoreConfirm) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !restoring) {
        e.preventDefault();
        setRestoreConfirm(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [restoreConfirm, restoring]);

  const handleToggleEntries = useCallback(
    async (batch: ImArchiveBatchDto) => {
      const id = batch.batch_id;
      if (expandedBatchIds.has(id)) {
        setExpandedBatchIds((prev) => {
          const next = new Set(prev);
          next.delete(id);
          return next;
        });
        return;
      }

      setExpandedBatchIds((prev) => new Set(prev).add(id));
      if (batch.entries && batch.entries.length > 0) {
        setEntriesByBatchId((prev) => ({ ...prev, [id]: batch.entries! }));
        return;
      }
      const bridge = getDesktopBridge();
      if (typeof bridge.listImArchiveBatches !== "function") return;
      setLoadingEntriesBatchId(id);
      try {
        const res = await bridge.listImArchiveBatches({
          batch_id: id,
          include_entries: true,
          limit: 1,
        });
        const detail = res.items.find((it) => it.batch_id === id);
        if (detail?.entries) {
          setEntriesByBatchId((prev) => ({ ...prev, [id]: detail.entries! }));
        }
      } catch (err: unknown) {
        const norm = normalizeCommandError(err);
        onRestoreFailed(batch, `加载批次文件索引失败：${norm.message}`);
      } finally {
        setLoadingEntriesBatchId((cur) => (cur === id ? null : cur));
      }
    },
    [expandedBatchIds, onRestoreFailed],
  );

  const handleConfirmRestore = useCallback(async () => {
    if (!restoreConfirm || restoring) return;
    const bridge = getDesktopBridge();
    if (typeof bridge.restoreImArchiveBatch !== "function") {
      const msg = "当前运行桥接不支持精确原位恢复微信/QQ 冷媒体归档";
      setRestoreModalError(msg);
      onRestoreFailed(restoreConfirm.batch, msg);
      return;
    }
    setRestoring(true);
    setRestoreModalError(null);
    try {
      const report = await bridge.restoreImArchiveBatch({
        batch_id: restoreConfirm.batch.batch_id,
        rel_paths: restoreConfirm.relPaths,
        remove_archive_copy_after_verify: removeArchiveCopy,
      });
      const finishedBatch = restoreConfirm.batch;
      if (report.batch.entries) {
        setEntriesByBatchId((prev) => ({
          ...prev,
          [finishedBatch.batch_id]: report.batch.entries!,
        }));
      }
      setSelectedRelPathsByBatch((prev) => {
        const next = { ...prev };
        delete next[finishedBatch.batch_id];
        return next;
      });
      setRestoreConfirm(null);
      onRestoreCompleted(finishedBatch, report);
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      const msg = norm.detail
        ? `${norm.message}（${norm.detail}）`
        : norm.message;
      setRestoreModalError(msg);
      onRestoreFailed(restoreConfirm.batch, msg);
    } finally {
      setRestoring(false);
    }
  }, [
    onRestoreCompleted,
    onRestoreFailed,
    removeArchiveCopy,
    restoreConfirm,
    restoring,
  ]);

  const batches = imBatchList?.items ?? [];
  const summary = imBatchList?.summary ?? null;
  const accounts = imDiscovery?.accounts ?? [];

  return (
    <div
      className="reloc-subview-stack"
      data-testid="relocation-subpanel-im-archive"
    >
      {/* Upper Section: IM Cold Media Discovery */}
      <div className="reloc-section-card">
        <div className="reloc-section-head">
          <div className="reloc-section-title-group">
            <Archive size={14} aria-hidden="true" />
            <strong>微信 / QQ 冷媒体跨盘归档（严格媒体白名单 · 严禁触碰聊天数据库）</strong>
            {imDiscovery && (
              <span className="meta-chip mono">
                账号 {imDiscovery.total_accounts} · 候选{" "}
                {formatCount(imDiscovery.total_candidate_files)} 文件（
                {formatBytes(imDiscovery.total_physical_bytes)}）
              </span>
            )}
          </div>
          <div className="row-actions">
            <button
              type="button"
              className="btn btn-sm"
              onClick={onRefreshDiscovery}
              disabled={loading}
              data-testid="btn-im-refresh-discovery"
            >
              <RefreshCw
                size={12}
                className={loading ? "spin" : undefined}
                aria-hidden="true"
              />
              <span>重新扫描账号</span>
            </button>
            {onOpenPlanLaunch && (
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() =>
                  onOpenPlanLaunch({
                    recipe_kind: "im_cold_media_archive",
                    volume: selectedVolume,
                    title: "微信 / QQ 冷媒体跨盘归档计划",
                  })
                }
                data-testid="btn-im-open-archive-plan"
              >
                <Archive size={12} aria-hidden="true" />
                <span>配置并归档冷媒体</span>
              </button>
            )}
          </div>
        </div>

        <p className="card-subtitle">
          {imDiscovery?.transparency_notice ??
            "归档后旧视频/文件将跨盘移至目标盘 DiskPulseArchive 并落盘 SQLite + manifest.json 双份索引，支持整批或单文件 SHA-256 校验精确原位恢复；引擎层硬禁止触碰 Msg*.db / db_storage / nt_db。"}
        </p>

        {accounts.length > 0 && (
          <div className="reloc-im-account-list">
            {accounts.map((acc) => (
              <div
                key={`${acc.app_kind}:${acc.account_hash8}`}
                className="reloc-im-account-card"
                data-testid={`im-account-card-${acc.app_kind}`}
              >
                <div className="gov-title-row">
                  <span className="gov-cell-title">
                    {acc.app_display_name} · {acc.account_label}
                  </span>
                  <span className="meta-chip mono">
                    {formatCount(acc.total_candidate_files)} 项 ·{" "}
                    {formatBytes(acc.total_physical_bytes)}
                  </span>
                  {acc.running_processes.length > 0 && (
                    <span className="status-pill status-warn">
                      客户端运行中（归档前需关闭）
                    </span>
                  )}
                </div>
                <div className="gov-path-line">
                  <span
                    className="mono gov-cell-sub truncate"
                    title={acc.source_root}
                  >
                    {acc.source_root}
                  </span>
                  <RowQuickActions
                    fullPath={acc.source_root}
                    displayName={`${acc.app_display_name} 数据目录`}
                    onOpenInExplorer={onOpenInExplorer}
                    onCopyPath={onCopyPath}
                  />
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Lower Section: IM Archive Batches & Per-File Exact Restore */}
      <div className="reloc-section-card">
        <div className="reloc-section-head">
          <div className="reloc-section-title-group">
            <FileCheck2 size={14} aria-hidden="true" />
            <strong>归档批次与逐文件精确恢复索引（im_archive_batches）</strong>
            {summary && (
              <span className="meta-chip mono">
                可恢复批次 {summary.restorable_batches} / {summary.total_batches}{" "}
                · 累计跨盘归档 {formatBytes(summary.total_archived_bytes)}
              </span>
            )}
          </div>
          <div className="row-actions">
            <label className="picker-group">
              <span className="picker-label">客户端</span>
              <select
                aria-label="按 IM 客户端筛选归档批次"
                className="select-input compact-select-sm"
                value={appFilter}
                onChange={(e) =>
                  onChangeAppFilter(e.target.value as "all" | ImArchiveAppKind)
                }
                data-testid="im-app-filter"
              >
                <option value="all">全部客户端</option>
                <option value="wechat_v3">微信 3.x</option>
                <option value="wechat_v4">微信 4.0</option>
                <option value="ntqq">NTQQ</option>
                <option value="qq_legacy">旧版 QQ</option>
              </select>
            </label>

            <label className="picker-group">
              <span className="picker-label">批次状态</span>
              <select
                aria-label="按状态筛选归档批次"
                className="select-input compact-select"
                value={statusFilter}
                onChange={(e) =>
                  onChangeStatusFilter(
                    e.target.value as "all" | ImArchiveBatchStatus,
                  )
                }
                data-testid="im-status-filter"
              >
                <option value="all">全部状态</option>
                <option value="completed">已完成</option>
                <option value="partial">部分完成</option>
                <option value="partial_restored">部分恢复</option>
                <option value="interrupted">已中断</option>
                <option value="restored">已全部恢复</option>
              </select>
            </label>
          </div>
        </div>

        {batches.length > 0 ? (
          <div className="reloc-im-batch-list" data-testid="im-archive-batch-list">
            {batches.map((batch) => {
              const isExpanded = expandedBatchIds.has(batch.batch_id);
              const entries =
                entriesByBatchId[batch.batch_id] ?? batch.entries ?? [];
              const restorableFiles =
                batch.restorable_files ??
                Math.max(0, batch.archived_files - batch.restored_files);
              const restorableBytes =
                batch.restorable_bytes ?? batch.archived_bytes;
              const canRestore = batch.can_restore ?? restorableFiles > 0;
              const selectedSet =
                selectedRelPathsByBatch[batch.batch_id] ?? new Set<string>();
              const selectedEntries = entries.filter(
                (e) => e.status === "archived" && selectedSet.has(e.rel_path),
              );

              return (
                <div
                  key={batch.batch_id}
                  className="reloc-im-batch-card"
                  data-testid={`im-batch-card-${batch.batch_id}`}
                >
                  <div className="reloc-im-batch-head">
                    <div className="reloc-im-batch-info">
                      <div className="gov-title-row">
                        <span className="gov-cell-title">
                          {IM_APP_LABELS[batch.app_kind]} · {batch.account_label}
                        </span>
                        <span
                          className={`status-pill ${imBatchStatusPillClass(batch.status)}`}
                        >
                          {IM_BATCH_STATUS_LABELS[batch.status]}
                        </span>
                        <span className="tiny-tag mono">
                          ≥ {batch.min_age_days} 天冷媒体
                        </span>
                      </div>
                      <div className="gov-cell-sub mono">
                        批次 {batch.batch_id} ·{" "}
                        {formatTimestamp(batch.created_at_ms)} · 已归档{" "}
                        {formatCount(batch.archived_files)} / 已恢复{" "}
                        {formatCount(batch.restored_files)} / 可恢复{" "}
                        {formatCount(restorableFiles)} 文件（跨盘归档{" "}
                        {formatBytes(batch.archived_bytes)}）
                      </div>
                      <div className="gov-path-line">
                        <span
                          className="mono gov-cell-sub truncate"
                          title={`归档目录：${batch.archive_root}`}
                        >
                          归档位置：{batch.archive_root}
                        </span>
                        <RowQuickActions
                          fullPath={batch.archive_root}
                          displayName={`${batch.batch_id} 归档目录`}
                          onOpenInExplorer={onOpenInExplorer}
                          onCopyPath={onCopyPath}
                        />
                      </div>
                    </div>

                    <div className="row-actions">
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => void handleToggleEntries(batch)}
                        data-testid={`btn-im-toggle-entries-${batch.batch_id}`}
                      >
                        {isExpanded ? (
                          <ChevronDown size={12} aria-hidden="true" />
                        ) : (
                          <ChevronRight size={12} aria-hidden="true" />
                        )}
                        <span>{isExpanded ? "收起文件索引" : "精确选文件恢复"}</span>
                      </button>

                      {canRestore && (
                        <button
                          type="button"
                          className="btn btn-sm btn-primary"
                          onClick={() =>
                            setRestoreConfirm({
                              batch,
                              relPaths: null,
                              targetFileCount: restorableFiles,
                              targetBytes: restorableBytes,
                            })
                          }
                          data-testid={`btn-im-restore-batch-${batch.batch_id}`}
                        >
                          <RotateCcw size={12} aria-hidden="true" />
                          <span>整批精确恢复 ({restorableFiles})</span>
                        </button>
                      )}
                    </div>
                  </div>

                  {isExpanded && (
                    <div
                      className="reloc-im-entries-box"
                      data-testid={`im-entries-box-${batch.batch_id}`}
                    >
                      {loadingEntriesBatchId === batch.batch_id ? (
                        <div className="empty-inline">
                          <Loader2
                            size={13}
                            className="spin"
                            aria-hidden="true"
                          />
                          <span>正在读取批次逐文件 SHA-256 索引…</span>
                        </div>
                      ) : entries.length > 0 ? (
                        <>
                          <div className="reloc-im-entries-bar">
                            <span className="gov-cell-sub mono">
                              共 {entries.length} 条文件索引 · 已选{" "}
                              {selectedEntries.length} 个待恢复文件 ·{" "}
                              <span title={batch.manifest_path}>
                                含独立 manifest.json
                              </span>
                            </span>
                            {selectedEntries.length > 0 && (
                              <button
                                type="button"
                                className="btn btn-sm btn-primary"
                                onClick={() =>
                                  setRestoreConfirm({
                                    batch,
                                    relPaths: selectedEntries.map(
                                      (e) => e.rel_path,
                                    ),
                                    targetFileCount: selectedEntries.length,
                                    targetBytes: selectedEntries.reduce(
                                      (acc, e) => acc + e.physical_bytes,
                                      0,
                                    ),
                                  })
                                }
                                data-testid={`btn-im-restore-selected-${batch.batch_id}`}
                              >
                                <RotateCcw size={12} aria-hidden="true" />
                                <span>
                                  精确恢复所选 ({selectedEntries.length})
                                </span>
                              </button>
                            )}
                          </div>

                          <table
                            className="gov-table reloc-im-entries-table"
                            data-testid={`im-entries-table-${batch.batch_id}`}
                          >
                            <thead>
                              <tr>
                                <th className="gov-check-col" />
                                <th>相对路径与 SHA-256</th>
                                <th>分类</th>
                                <th className="col-right">体积</th>
                                <th>恢复状态</th>
                              </tr>
                            </thead>
                            <tbody>
                              {entries.map((entry) => {
                                const canPick = entry.status === "archived";
                                const checked = selectedSet.has(entry.rel_path);
                                return (
                                  <tr
                                    key={entry.rel_path}
                                    data-testid={`im-entry-row-${entry.rel_path}`}
                                  >
                                    <td className="gov-check-col">
                                      {canPick ? (
                                        <input
                                          type="checkbox"
                                          aria-label={`选择恢复文件 ${entry.rel_path}`}
                                          checked={checked}
                                          onChange={(e) => {
                                            const nextChecked = e.target.checked;
                                            setSelectedRelPathsByBatch((prev) => {
                                              const cur = new Set(
                                                prev[batch.batch_id] ?? [],
                                              );
                                              if (nextChecked) {
                                                cur.add(entry.rel_path);
                                              } else {
                                                cur.delete(entry.rel_path);
                                              }
                                              return {
                                                ...prev,
                                                [batch.batch_id]: cur,
                                              };
                                            });
                                          }}
                                        />
                                      ) : (
                                        <span className="gov-cell-sub">—</span>
                                      )}
                                    </td>
                                    <td>
                                      <div
                                        className="mono gov-path-cell truncate"
                                        title={entry.orig_full_path}
                                      >
                                        {entry.rel_path}
                                      </div>
                                      <div className="mono gov-cell-sub">
                                        SHA256:{entry.sha256.slice(0, 12)}…
                                      </div>
                                    </td>
                                    <td>
                                      <span className="tiny-tag">
                                        {entry.media_category === "video"
                                          ? "视频"
                                          : entry.media_category === "file"
                                            ? "文件"
                                            : "图片"}
                                      </span>
                                    </td>
                                    <td className="col-right mono">
                                      {formatBytes(entry.physical_bytes)}
                                    </td>
                                    <td>
                                      <span
                                        className={`status-pill ${
                                          entry.status === "restored"
                                            ? "status-ok"
                                            : entry.status === "archived"
                                              ? "status-muted"
                                              : entry.status ===
                                                  "restore_skipped_conflict"
                                                ? "status-warn"
                                                : "status-danger"
                                        }`}
                                      >
                                        {IM_ENTRY_STATUS_LABELS[entry.status]}
                                      </span>
                                    </td>
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </>
                      ) : (
                        <div className="empty-inline">
                          <Info size={13} aria-hidden="true" />
                          <span>该批次暂无逐文件明细条目。</span>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}

            {imBatchList?.has_more && (
              <div className="gov-audit-footer">
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={loadingMore || loading}
                  onClick={onLoadMore}
                  data-testid="btn-im-load-more"
                >
                  {loadingMore && (
                    <Loader2 size={12} className="spin" aria-hidden="true" />
                  )}
                  <span>
                    {loadingMore ? "正在加载更多…" : "加载更多归档批次"}
                  </span>
                </button>
              </div>
            )}
          </div>
        ) : (
          <div className="empty-state" data-testid="im-archive-empty">
            暂无微信 / QQ 冷媒体归档批次记录。点击上方「配置并归档冷媒体」可安全归档历史旧视频与接收文件。
          </div>
        )}
      </div>

      {/* Explicit Confirmation Modal: IM Cold Media Exact Restore */}
      {restoreConfirm && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="确认精确原位恢复微信/QQ 冷媒体"
          data-testid="im-restore-confirm-modal"
          onClick={(e) => {
            if (e.target === e.currentTarget && !restoring) {
              setRestoreConfirm(null);
            }
          }}
        >
          <div className="modal-box">
            <div className="modal-head">
              <div className="modal-title-group">
                <RotateCcw size={16} color="var(--accent)" aria-hidden="true" />
                <span className="modal-title">
                  {restoreConfirm.relPaths
                    ? `确认精确原位恢复所选 ${restoreConfirm.targetFileCount} 个文件？`
                    : `确认整批精确原位恢复 ${restoreConfirm.targetFileCount} 个归档文件？`}
                </span>
              </div>
              <button
                type="button"
                className="btn btn-icon btn-sm"
                aria-label="关闭恢复确认弹窗"
                disabled={restoring}
                onClick={() => setRestoreConfirm(null)}
              >
                <X size={14} aria-hidden="true" />
              </button>
            </div>

            <div className="modal-body">
              {restoreModalError && (
                <div
                  className="callout danger"
                  role="alert"
                  data-testid="im-restore-modal-error"
                >
                  <ShieldAlert size={16} aria-hidden="true" />
                  <div>
                    <strong>原位恢复失败：</strong>
                    <span>{restoreModalError}</span>
                  </div>
                </div>
              )}

              <div className="gov-modal-path-list">
                <div className="gov-modal-path-item">
                  <div className="gov-cell-sub">归档来源批次</div>
                  <div className="mono gov-modal-fullpath">
                    {restoreConfirm.batch.archive_root}
                  </div>
                </div>
                <div className="gov-modal-path-item">
                  <div className="gov-cell-sub">原位还原目标目录</div>
                  <div className="mono gov-modal-fullpath">
                    {restoreConfirm.batch.source_root}
                  </div>
                </div>
              </div>

              <div className="callout info">
                <ShieldCheck size={16} aria-hidden="true" />
                <div>
                  将预检源盘剩余空间（需 ≥{" "}
                  <strong className="mono">
                    {formatBytes(restoreConfirm.targetBytes)}
                  </strong>{" "}
                  + 64 MiB）、逐文件核验 <strong>SHA-256</strong> 并还原原始修改时间；若原位已存在同名新文件，将自动标记{" "}
                  <code className="mono">restore_skipped_conflict</code> 安全跳过，绝不覆盖新数据。
                </div>
              </div>

              <label className="check-row">
                <input
                  type="checkbox"
                  checked={removeArchiveCopy}
                  disabled={restoring}
                  onChange={(e) => setRemoveArchiveCopy(e.target.checked)}
                  data-testid="chk-im-remove-archive-copy"
                />
                <span>
                  SHA-256 复验原位恢复成功后，移除目标盘对应的归档副本（默认保留作为双重备份）
                </span>
              </label>
            </div>

            <div className="modal-foot">
              <button
                type="button"
                className="btn btn-sm"
                disabled={restoring}
                onClick={() => setRestoreConfirm(null)}
                data-testid="btn-im-restore-cancel"
              >
                取消
              </button>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                disabled={restoring}
                onClick={() => void handleConfirmRestore()}
                data-testid="btn-im-restore-confirm"
              >
                {restoring ? (
                  <Loader2 size={13} className="spin" aria-hidden="true" />
                ) : (
                  <RotateCcw size={13} aria-hidden="true" />
                )}
                <span>开始 SHA-256 校验恢复</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
