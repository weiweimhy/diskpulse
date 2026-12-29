import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  Loader2,
  Play,
  RefreshCw,
  ShieldCheck,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { getDesktopBridge, normalizeCommandError } from "../services/bridge";
import { formatBytes } from "../services/format";
import { notifyLongTaskIfEligible } from "../services/notifications";
import type {
  BatchCleanMode,
  BatchCleanPlanItemDto,
  BatchCleanProgressEvent,
  BatchCleanTargetInput,
  BatchSafeCleanPlanDto,
  BatchSafeCleanResultDto,
  PathHashHex,
  QuarantineLocationMode,
  QuarantineModePolicy,
} from "../types/ipc";

export interface BatchCleanModalProps {
  open: boolean;
  volume: string;
  items: BatchCleanTargetInput[];
  /** Global default clean mode used to initialize local session state when opening the modal. */
  cleanMode?: BatchCleanMode;
  /** Explicitly persists the current clean mode as the global default (ONLY on user click). */
  onPromoteCleanModeDefault?: (mode: BatchCleanMode) => void;
  /** Deprecated alias kept for standalone tests; invoked ONLY when promoting global default. */
  onChangeCleanMode?: (mode: BatchCleanMode) => void;
  hasCrossDriveQuarantineTarget?: boolean;
  /** Global default quarantine policy used to initialize local session state when opening the modal. */
  quarantinePolicy: QuarantineModePolicy;
  /** Explicitly persists the current quarantine policy as the global default (ONLY on user click). */
  onPromoteQuarantinePolicyDefault?: (policy: QuarantineModePolicy) => void;
  /** Deprecated alias kept for standalone tests; invoked ONLY when promoting global default. */
  onChangeQuarantinePolicy?: (policy: QuarantineModePolicy) => void;
  onRemoveItem: (pathHash: PathHashHex) => void;
  onClose: () => void;
  onCompleted: (result: BatchSafeCleanResultDto) => void;
}

function formatProgressPhase(phase: string): string {
  switch (phase) {
    case "scanning":
      return "校验与查锁中";
    case "copying":
      return "流式复制到隔离区";
    case "deleting":
      return "并行删除中";
    case "done":
      return "已完成";
    case "skipped":
      return "已跳过";
    case "failed":
      return "失败";
    default:
      return "处理中";
  }
}

function normalizePathForOverlap(raw: string): string {
  return raw.replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
}

function pathsOverlap(a: string, b: string): boolean {
  const na = normalizePathForOverlap(a);
  const nb = normalizePathForOverlap(b);
  if (!na || !nb) return false;
  return na === nb || na.startsWith(`${nb}\\`) || nb.startsWith(`${na}\\`);
}

/**
 * Pure 0ms in-memory projection of a fetched batch preflight plan across
 * `direct_delete` / `quarantine` (`auto` / `force_cross_drive` / `force_same_drive`)
 * and item removals — eliminates redundant backend IPC and disk scans on mode switches.
 */
function projectBatchPlan(
  basePlan: BatchSafeCleanPlanDto,
  activeItems: BatchCleanTargetInput[],
  cleanMode: BatchCleanMode,
  quarantinePolicy: QuarantineModePolicy,
): BatchSafeCleanPlanDto {
  const activeHashes = new Set(activeItems.map((it) => it.path_hash));
  const filteredBaseItems =
    activeItems.length > 0
      ? basePlan.items.filter((it) => activeHashes.has(it.path_hash))
      : basePlan.items;

  const snap = basePlan.volume_snapshot;
  const canProjectQuarantine = Boolean(snap);
  const marginPct = snap?.free_space_margin_percent ?? 10;
  const sameDriveRoot =
    snap?.same_drive_root ??
    `${basePlan.volume}\\ProgramData\\DiskPulse\\Quarantine`;
  const candidates = snap?.cross_drive_candidates ?? [];
  const reservedByVol = new Map<string, number>();

  let readyCount = 0;
  let blockedCount = 0;
  let totalSize = 0;
  let totalImmediate = 0;
  let totalStaged = 0;
  let sawCross = false;
  let sawSame = false;
  let firstRoot: string | null = null;
  let requiresElevation = false;

  const projectedItems: BatchCleanPlanItemDto[] = filteredBaseItems.map((it) => {
    const isBaseEligible =
      it.status === "ready" || Boolean(it.blocked_by_cross_drive_budget);
    if (!isBaseEligible) {
      blockedCount += 1;
      if (it.requires_elevation) requiresElevation = true;
      return it;
    }

    const sizeBytes = it.size_bytes;
    const itemElev = Boolean(it.requires_elevation);
    const childrenOnly = Boolean(it.children_only);
    if (itemElev) requiresElevation = true;

    if (cleanMode === "direct_delete") {
      readyCount += 1;
      totalSize += sizeBytes;
      totalImmediate += sizeBytes;
      const reason = itemElev
        ? "受系统 ACL 保护，执行时将按需通过 UAC 提权清理"
        : childrenOnly
          ? "保壳清理子项，执行时自动跳过正被占用的活跃子项"
          : null;
      return {
        ...it,
        status: "ready",
        immediate_reclaim_bytes: sizeBytes,
        staged_pending_bytes: 0,
        location_mode: null,
        staged_destination: null,
        reason,
        blocked_by_cross_drive_budget: false,
      };
    }

    // Quarantine projection
    if (!canProjectQuarantine && quarantinePolicy !== "force_same_drive") {
      // Legacy fallback when a test mock omitted `volume_snapshot`
      const mode: QuarantineLocationMode =
        it.location_mode ?? "cross_drive";
      const imm = mode === "cross_drive" ? sizeBytes : 0;
      const stg = mode === "same_drive" ? sizeBytes : 0;
      const dest =
        it.staged_destination ??
        basePlan.quarantine_root ??
        (mode === "cross_drive" ? "D:\\.DiskPulseQuarantine" : sameDriveRoot);
      readyCount += 1;
      totalSize += sizeBytes;
      totalImmediate += imm;
      totalStaged += stg;
      if (mode === "cross_drive") sawCross = true;
      else sawSame = true;
      if (firstRoot === null) firstRoot = dest;
      return {
        ...it,
        status: "ready",
        immediate_reclaim_bytes: imm,
        staged_pending_bytes: stg,
        location_mode: mode,
        staged_destination: dest,
      };
    }

    const margin =
      sizeBytes === 0 ? 0 : Math.ceil((sizeBytes * marginPct) / 100);
    const needed = sizeBytes + margin;

    let effMode: QuarantineLocationMode;
    let effImm: number;
    let effStaged: number;
    let effDest: string;
    let budgetNote: string | null = null;

    if (quarantinePolicy === "force_same_drive") {
      effMode = "same_drive";
      effImm = 0;
      effStaged = sizeBytes;
      effDest = sameDriveRoot;
    } else {
      let chosen: { drive: string; root: string } | null = null;
      for (const cand of candidates) {
        const key = cand.drive.toUpperCase();
        const reserved = reservedByVol.get(key) ?? 0;
        const remaining = Math.max(0, cand.available_bytes - reserved);
        if (remaining >= needed) {
          reservedByVol.set(key, reserved + sizeBytes);
          chosen = { drive: cand.drive, root: cand.quarantine_root };
          break;
        }
      }

      if (chosen) {
        effMode = "cross_drive";
        effImm = sizeBytes;
        effStaged = 0;
        effDest = chosen.root;
      } else if (quarantinePolicy === "force_cross_drive") {
        blockedCount += 1;
        const firstCand = candidates[0];
        return {
          ...it,
          status: "blocked",
          immediate_reclaim_bytes: 0,
          staged_pending_bytes: 0,
          location_mode: "cross_drive",
          staged_destination: firstCand?.quarantine_root ?? null,
          reason: firstCand
            ? `批量累计体积超出目标隔离盘 ${firstCand.drive} 剩余安全余量（跨盘严格模式下已阻断）`
            : "未检测到可用的非系统固定盘用于跨盘隔离（跨盘严格模式下已阻断）",
          blocked_by_cross_drive_budget: true,
        };
      } else {
        effMode = "same_drive";
        effImm = 0;
        effStaged = sizeBytes;
        effDest = sameDriveRoot;
        const firstCand = candidates[0];
        if (firstCand) {
          budgetNote = `批量累计体积超出 ${firstCand.drive} 剩余安全余量，预计回退同盘暂存（需手动清空后实释）`;
        }
      }
    }

    if (pathsOverlap(it.full_path, effDest)) {
      blockedCount += 1;
      return {
        ...it,
        status: "blocked",
        immediate_reclaim_bytes: 0,
        staged_pending_bytes: 0,
        location_mode: null,
        staged_destination: null,
        reason: `目标路径与隔离区目录 '${effDest}' 重叠，已拦截`,
        blocked_by_cross_drive_budget: false,
      };
    }

    if (!budgetNote && itemElev) {
      budgetNote = "受系统 ACL 保护，执行时将按需通过 UAC 提权移入隔离区";
    } else if (!budgetNote && childrenOnly) {
      budgetNote = "保壳清理子项，执行时自动跳过正被占用的活跃子项";
    }

    readyCount += 1;
    totalSize += sizeBytes;
    totalImmediate += effImm;
    totalStaged += effStaged;
    if (effMode === "cross_drive") sawCross = true;
    else sawSame = true;
    if (firstRoot === null) firstRoot = effDest;

    return {
      ...it,
      status: "ready",
      immediate_reclaim_bytes: effImm,
      staged_pending_bytes: effStaged,
      location_mode: effMode,
      staged_destination: effDest,
      reason: budgetNote,
      blocked_by_cross_drive_budget: false,
    };
  });

  const effectiveLocationMode =
    cleanMode === "direct_delete"
      ? readyCount > 0
        ? "direct_delete"
        : "none"
      : sawCross && sawSame
        ? "mixed"
        : sawCross
          ? "cross_drive"
          : sawSame
            ? "same_drive"
            : "none";

  return {
    ...basePlan,
    clean_mode: cleanMode,
    quarantine_policy: quarantinePolicy,
    effective_location_mode: effectiveLocationMode,
    quarantine_root: cleanMode === "quarantine" ? firstRoot : null,
    total_items: projectedItems.length,
    ready_count: readyCount,
    blocked_count: blockedCount,
    total_size_bytes: totalSize,
    total_immediate_reclaim_bytes: totalImmediate,
    total_staged_pending_bytes: totalStaged,
    requires_elevation: requiresElevation,
    items: projectedItems,
  };
}

export function BatchCleanModal({
  open,
  volume,
  items,
  cleanMode: globalDefaultCleanMode,
  onPromoteCleanModeDefault,
  onChangeCleanMode,
  hasCrossDriveQuarantineTarget = false,
  quarantinePolicy: globalDefaultQuarantinePolicy,
  onPromoteQuarantinePolicyDefault,
  onChangeQuarantinePolicy,
  onRemoveItem,
  onClose,
  onCompleted,
}: BatchCleanModalProps) {
  const defaultCleanMode: BatchCleanMode =
    globalDefaultCleanMode ?? "direct_delete";
  const [localCleanMode, setLocalCleanMode] =
    useState<BatchCleanMode>(defaultCleanMode);
  const [localQuarantinePolicy, setLocalQuarantinePolicy] =
    useState<QuarantineModePolicy>(globalDefaultQuarantinePolicy);

  const effectiveCleanMode: BatchCleanMode = localCleanMode;

  useEffect(() => {
    setLocalCleanMode(defaultCleanMode);
  }, [defaultCleanMode]);

  useEffect(() => {
    setLocalQuarantinePolicy(globalDefaultQuarantinePolicy);
  }, [globalDefaultQuarantinePolicy]);

  const handleSelectCleanMode = useCallback((next: BatchCleanMode) => {
    setLocalCleanMode(next);
  }, []);

  const handleSelectQuarantinePolicy = useCallback(
    (next: QuarantineModePolicy) => {
      setLocalQuarantinePolicy(next);
    },
    [],
  );

  const handlePromoteCleanMode = useCallback(() => {
    (onPromoteCleanModeDefault ?? onChangeCleanMode)?.(localCleanMode);
  }, [localCleanMode, onChangeCleanMode, onPromoteCleanModeDefault]);

  const handlePromoteQuarantinePolicy = useCallback(() => {
    (onPromoteQuarantinePolicyDefault ?? onChangeQuarantinePolicy)?.(
      localQuarantinePolicy,
    );
  }, [
    localQuarantinePolicy,
    onChangeQuarantinePolicy,
    onPromoteQuarantinePolicyDefault,
  ]);

  const [basePlan, setBasePlan] = useState<BatchSafeCleanPlanDto | null>(null);
  const [loadingPlan, setLoadingPlan] = useState(false);
  const [planError, setPlanError] = useState<string | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);

  const [executing, setExecuting] = useState(false);
  const [progress, setProgress] = useState<BatchCleanProgressEvent | null>(
    null,
  );
  const [execResult, setExecResult] = useState<BatchSafeCleanResultDto | null>(
    null,
  );
  const [execError, setExecError] = useState<string | null>(null);

  const reqIdRef = useRef(0);
  const execSeqRef = useRef(0);
  const isOpenRef = useRef(open);
  const fetchedSessionKeyRef = useRef<string | null>(null);
  const fetchedHashesRef = useRef<Set<string>>(new Set());
  const effectiveModeRef = useRef<BatchCleanMode>(effectiveCleanMode);
  const quarantinePolicyRef = useRef<QuarantineModePolicy>(
    localQuarantinePolicy,
  );

  useEffect(() => {
    isOpenRef.current = open;
  }, [open]);

  useEffect(() => {
    effectiveModeRef.current = effectiveCleanMode;
  }, [effectiveCleanMode]);

  useEffect(() => {
    quarantinePolicyRef.current = localQuarantinePolicy;
  }, [localQuarantinePolicy]);

  useEffect(() => {
    if (!open) {
      reqIdRef.current += 1;
      execSeqRef.current += 1;
      fetchedSessionKeyRef.current = null;
      fetchedHashesRef.current = new Set();
      setLoadingPlan(false);
      setExecuting(false);
      setProgress(null);
      setBasePlan(null);
      setPlanError(null);
      setExecResult(null);
      setExecError(null);
      setLocalCleanMode(defaultCleanMode);
      setLocalQuarantinePolicy(globalDefaultQuarantinePolicy);
      return;
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !executing) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    defaultCleanMode,
    executing,
    globalDefaultQuarantinePolicy,
    onClose,
    open,
  ]);

  useEffect(() => {
    if (!open || items.length === 0 || execResult) {
      return;
    }

    const sessionKey = `${volume}#${refreshTick}`;
    const hasNewHash = items.some(
      (it) => !fetchedHashesRef.current.has(it.path_hash),
    );
    const sameSessionAndCovered =
      fetchedSessionKeyRef.current === sessionKey && !hasNewHash;

    // Zero-latency switching: once the base preflight for this modal session + item set is fetched,
    // mode switches (`direct_delete` <-> `quarantine`), policy changes, and item removals are
    // projected purely in memory in 0ms without re-invoking backend preflight.
    // Only fall back to IPC if a legacy test mock omitted `volume_snapshot` and we switched into
    // a quarantine mode that wasn't fetched yet.
    const needsLegacyQuarantineRefetch =
      sameSessionAndCovered &&
      basePlan !== null &&
      !basePlan.volume_snapshot &&
      effectiveCleanMode === "quarantine" &&
      basePlan.clean_mode !== "quarantine" &&
      localQuarantinePolicy !== "force_same_drive";

    if (sameSessionAndCovered && !needsLegacyQuarantineRefetch) {
      return;
    }

    const reqId = ++reqIdRef.current;
    fetchedSessionKeyRef.current = sessionKey;
    fetchedHashesRef.current = new Set(items.map((it) => it.path_hash));
    setLoadingPlan(true);
    setPlanError(null);

    void getDesktopBridge()
      .previewBatchSafeClean({
        volume,
        items,
        clean_mode: effectiveModeRef.current,
        quarantine_policy: quarantinePolicyRef.current,
      })
      .then((res) => {
        if (reqIdRef.current !== reqId) return;
        setBasePlan(res);
      })
      .catch((err: unknown) => {
        if (reqIdRef.current !== reqId) return;
        const norm = normalizeCommandError(err);
        fetchedSessionKeyRef.current = null;
        fetchedHashesRef.current = new Set();
        setBasePlan(null);
        setPlanError(norm.message);
      })
      .finally(() => {
        if (reqIdRef.current === reqId) {
          setLoadingPlan(false);
        }
      });
  }, [
    basePlan,
    effectiveCleanMode,
    execResult,
    items,
    open,
    localQuarantinePolicy,
    refreshTick,
    volume,
  ]);

  const plan = useMemo(() => {
    if (!basePlan) return null;
    return projectBatchPlan(
      basePlan,
      items,
      effectiveCleanMode,
      localQuarantinePolicy,
    );
  }, [basePlan, effectiveCleanMode, items, localQuarantinePolicy]);

  const handleConfirmExecute = useCallback(async () => {
    if (items.length === 0 || executing) return;
    const execSeq = ++execSeqRef.current;
    const startedAt = Date.now();
    setExecuting(true);
    setExecError(null);
    setProgress(null);

    const bridge = getDesktopBridge();
    let unlisten: (() => void) | null = null;
    try {
      if (bridge.subscribeBatchCleanProgress) {
        unlisten = await bridge.subscribeBatchCleanProgress((evt) => {
          if (!isOpenRef.current || execSeqRef.current !== execSeq) return;
          setProgress(evt);
        });
      }
      const res = await bridge.executeBatchSafeClean({
        volume,
        items,
        clean_mode: effectiveCleanMode,
        quarantine_policy: localQuarantinePolicy,
      });
      const elapsedMs = Date.now() - startedAt;
      const okCount = res.items.filter((it) => it.status === "ok").length;
      const failCount = res.items.length - okCount;
      notifyLongTaskIfEligible({
        elapsedMs,
        title:
          failCount > 0 ? "批量清理部分完成" : "批量安全清理完成",
        body:
          res.total_immediate_reclaim_bytes > 0
            ? `已处理 ${okCount}/${res.items.length} 项，真实释放 ${formatBytes(res.total_immediate_reclaim_bytes)}${failCount > 0 ? `（${failCount} 项跳过）` : ""}`
            : `已处理 ${okCount}/${res.items.length} 项，同盘暂存 ${formatBytes(res.total_staged_pending_bytes)} 待清空${failCount > 0 ? `（${failCount} 项跳过）` : ""}`,
        severity: failCount > 0 ? "warning" : "info",
      });
      onCompleted(res);
      if (!isOpenRef.current || execSeqRef.current !== execSeq) return;
      setExecResult(res);
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      if (norm.code !== "operation_cancelled") {
        notifyLongTaskIfEligible({
          elapsedMs: Date.now() - startedAt,
          title: "批量安全清理失败",
          body: `${volume}\\ 批量清理未完成：${norm.message}`,
          severity: "error",
        });
      }
      if (!isOpenRef.current || execSeqRef.current !== execSeq) return;
      setExecError(norm.message);
    } finally {
      unlisten?.();
      if (execSeqRef.current === execSeq) {
        setExecuting(false);
        setProgress(null);
      }
    }
  }, [
    effectiveCleanMode,
    executing,
    items,
    localQuarantinePolicy,
    onCompleted,
    volume,
  ]);

  if (!open) {
    return null;
  }

  const isDirectMode = effectiveCleanMode === "direct_delete";
  const resultIsDirect =
    (execResult?.clean_mode ?? effectiveCleanMode) === "direct_delete";

  const progressPct = (() => {
    if (!progress || progress.total_items <= 0) return 0;
    const baseRatio = progress.completed_items / progress.total_items;
    const inFlightBoost =
      progress.phase === "copying" || progress.phase === "deleting"
        ? 0.5 / progress.total_items
        : 0;
    return Math.min(100, Math.round((baseRatio + inFlightBoost) * 100));
  })();

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget && !executing) {
          onClose();
        }
      }}
      data-testid="batch-clean-modal-backdrop"
    >
      <div
        className="modal-box"
        role="dialog"
        aria-modal="true"
        aria-labelledby="batch-modal-title"
        data-testid="batch-clean-modal"
      >
        <div className="modal-head">
          <div className="modal-title-group">
            <ShieldCheck size={16} aria-hidden="true" color="var(--green)" />
            <h2
              id="batch-modal-title"
              className="modal-title"
              title="先安全预检（Dry-run），逐项确认后再执行"
            >
              {execResult
                ? `批量清理执行结果（共处理 ${execResult.items.length} 项）`
                : `批量安全清理确认清单（${items.length} 项可直清缓存）`}
            </h2>
          </div>
          <button
            type="button"
            className="icon-btn"
            aria-label="关闭批量清理弹窗"
            onClick={onClose}
            disabled={executing}
            data-testid="btn-close-batch-modal"
          >
            <X size={15} aria-hidden="true" />
          </button>
        </div>

        <div className="modal-body">
          {!execResult && (
            <div className="batch-mode-panel">
              <div className="batch-mode-row">
                <div
                  className="batch-mode-switch"
                  role="radiogroup"
                  aria-label="批量清理执行方式"
                >
                  <button
                    type="button"
                    role="radio"
                    aria-checked={isDirectMode}
                    className={`batch-mode-option ${isDirectMode ? "is-active" : ""}`}
                    onClick={() => handleSelectCleanMode("direct_delete")}
                    disabled={executing}
                    data-testid="batch-mode-direct"
                  >
                    <Zap size={13} aria-hidden="true" />
                    <span className="batch-mode-label">直接彻底清理</span>
                    <span className="batch-mode-tag">
                      {hasCrossDriveQuarantineTarget
                        ? "立即实释"
                        : "推荐 · 立即实释"}
                    </span>
                  </button>
                  <button
                    type="button"
                    role="radio"
                    aria-checked={!isDirectMode}
                    className={`batch-mode-option ${!isDirectMode ? "is-active" : ""}`}
                    onClick={() => handleSelectCleanMode("quarantine")}
                    disabled={executing}
                    data-testid="batch-mode-quarantine"
                  >
                    <Archive size={13} aria-hidden="true" />
                    <span className="batch-mode-label">移入隔离区</span>
                    <span className="batch-mode-tag">
                      {hasCrossDriveQuarantineTarget
                        ? "推荐 · 7 天可恢复"
                        : "7 天可恢复"}
                    </span>
                  </button>
                </div>

                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setRefreshTick((n) => n + 1)}
                  disabled={loadingPlan || executing}
                  title="重新检查进程占用与目标余量"
                >
                  <RefreshCw
                    size={12}
                    className={loadingPlan ? "spin" : undefined}
                    aria-hidden="true"
                  />
                  <span>重新预检</span>
                </button>
              </div>

              {localCleanMode !== defaultCleanMode && (
                <div
                  className="pref-scope-hint"
                  data-testid="batch-clean-mode-scope-hint"
                >
                  <span>当前切换仅本次生效</span>
                  {(onPromoteCleanModeDefault || onChangeCleanMode) && (
                    <button
                      type="button"
                      className="btn-link-inline"
                      onClick={handlePromoteCleanMode}
                      disabled={executing}
                      data-testid="btn-promote-clean-mode-default"
                    >
                      设为全局默认
                    </button>
                  )}
                </div>
              )}

              {!isDirectMode && (
                <>
                  <div className="batch-policy-bar">
                    <label className="param-label" htmlFor="batch-q-policy">
                      隔离区策略（诚实空间口径）：
                    </label>
                    <select
                      id="batch-q-policy"
                      className="volume-select compact-select"
                      value={localQuarantinePolicy}
                      onChange={(e) =>
                        handleSelectQuarantinePolicy(
                          e.target.value as QuarantineModePolicy,
                        )
                      }
                      disabled={executing}
                      data-testid="batch-select-policy"
                    >
                      <option value="auto">
                        自动（优先跨盘立即实释，单盘自动回退暂存）
                      </option>
                      <option value="force_cross_drive">
                        跨盘隔离（非系统盘\.DiskPulseQuarantine · 立即实释）
                      </option>
                      <option value="force_same_drive">
                        同盘暂存（清空隔离区后实释）
                      </option>
                    </select>
                  </div>
                  {localQuarantinePolicy !== globalDefaultQuarantinePolicy && (
                    <div
                      className="pref-scope-hint"
                      data-testid="batch-quarantine-policy-scope-hint"
                    >
                      <span>当前切换仅本次生效</span>
                      {(onPromoteQuarantinePolicyDefault ||
                        onChangeQuarantinePolicy) && (
                        <button
                          type="button"
                          className="btn-link-inline"
                          onClick={handlePromoteQuarantinePolicy}
                          disabled={executing}
                          data-testid="btn-promote-quarantine-policy-default"
                        >
                          设为全局默认
                        </button>
                      )}
                    </div>
                  )}
                </>
              )}
            </div>
          )}

          {loadingPlan && !plan && !execResult && (
            <div className="empty-state" aria-busy="true">
              <Loader2 size={15} className="spin" aria-hidden="true" />{" "}
              正在执行安全边界校验与盘符余量预检…
            </div>
          )}

          {planError && (
            <div className="callout danger" role="alert">
              <AlertTriangle size={15} aria-hidden="true" />
              <span>执行前安全预检（Dry-run）失败：{planError}</span>
            </div>
          )}

          {execError && (
            <div className="callout danger" role="alert">
              <AlertTriangle size={15} aria-hidden="true" />
              <span>批量执行失败：{execError}</span>
            </div>
          )}

          {/* Live Execution Progress Card */}
          {executing && !execResult && (
            <div
              className="batch-progress-card"
              role="status"
              aria-live="polite"
              data-testid="batch-exec-progress"
            >
              <div className="batch-progress-head">
                <div className="batch-progress-title">
                  <Loader2 size={14} className="spin" aria-hidden="true" />
                  <strong>
                    {progress
                      ? `正在处理 ${progress.current_index} / ${progress.total_items}：${progress.current_identity}`
                      : isDirectMode
                        ? "正在并行直接清理可重建缓存…"
                        : "正在流式移入隔离区…"}
                  </strong>
                </div>
                {progress && (
                  <span className="meta-chip batch-status-ready">
                    {formatProgressPhase(progress.phase)}
                  </span>
                )}
              </div>

              <div className="batch-progress-track" aria-hidden="true">
                <div
                  className={`batch-progress-fill ${
                    !progress || progressPct === 0 ? "is-indeterminate" : ""
                  }`}
                  style={
                    progress && progressPct > 0
                      ? { width: `${progressPct}%` }
                      : undefined
                  }
                />
              </div>

              {progress && (
                <div className="batch-progress-meta">
                  <span className="drawer-path path-break">
                    {progress.current_path}
                  </span>
                  <div className="batch-progress-stats mono">
                    {progress.current_item_files_done > 0 && (
                      <span>
                        当前项已处理{" "}
                        {progress.current_item_files_done.toLocaleString()}{" "}
                        个文件（{formatBytes(progress.current_item_bytes_done)}）
                      </span>
                    )}
                    <span>
                      本批已完成 {progress.completed_items}/
                      {progress.total_items} 项 · 累计{" "}
                      {formatBytes(progress.completed_bytes)}
                    </span>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Dry-Run Preview State */}
          {!execResult && plan && (
            <>
              <div
                className={`batch-honest-summary ${
                  !isDirectMode &&
                  plan.total_staged_pending_bytes > 0 &&
                  plan.total_immediate_reclaim_bytes === 0
                    ? "is-staged"
                    : "is-reclaim"
                }`}
                data-testid="batch-honest-summary"
              >
                <div className="batch-summary-metrics">
                  <div>
                    <span className="detail-muted">就绪 / 拦截：</span>
                    <strong className="mono">
                      {plan.ready_count} / {plan.blocked_count}
                    </strong>
                  </div>
                  <div>
                    <span className="detail-muted">
                      立即实释 {plan.volume}：
                    </span>
                    <strong
                      className="mono"
                      style={{ color: "var(--green)" }}
                      data-testid="batch-immediate-reclaim"
                    >
                      {formatBytes(plan.total_immediate_reclaim_bytes)}
                    </strong>
                  </div>
                  {!isDirectMode && (
                    <div>
                      <span className="detail-muted">同盘暂存待清空：</span>
                      <strong
                        className="mono"
                        style={{
                          color:
                            plan.total_staged_pending_bytes > 0
                              ? "var(--amber)"
                              : "var(--text-2)",
                        }}
                        data-testid="batch-staged-pending"
                      >
                        {formatBytes(plan.total_staged_pending_bytes)}
                      </strong>
                    </div>
                  )}
                  {plan.requires_elevation && (
                    <span
                      className="meta-chip pinned"
                      data-testid="batch-elevation-tag"
                    >
                      含系统 ACL 路径 · 需 UAC 按需提权 Helper
                    </span>
                  )}
                </div>
                <div className="batch-summary-note">
                  {plan.ready_count === 0 ? (
                    <span>
                      当前无可执行就绪项，请先解除占用或检查拦截原因。
                    </span>
                  ) : isDirectMode ? (
                    <span>
                      按最新扫描体积预估；直接永久删除已验证可重建缓存，不复制至隔离区、不占用其他盘空间；执行时自动跳过被进程占用的活跃项，全程受系统黑名单与不可变审计日志保护（删除后不可从隔离区恢复）。
                    </span>
                  ) : plan.quarantine_root ? (
                    <span>
                      按最新扫描体积预估；目标隔离目录：
                      <code className="mono path-break">
                        {plan.quarantine_root}
                      </code>
                      （保留 {plan.retention_days}{" "}
                      天观察期，到期仅提醒、绝不后台静默自动删除；执行时遇进程占用将自动安全跳过）
                    </span>
                  ) : (
                    <span>
                      当前无可执行就绪项，请先解除占用或检查拦截原因。
                    </span>
                  )}
                </div>
              </div>

              <div className="batch-item-list" data-testid="batch-plan-items">
                {plan.items.map((it) => (
                  <div
                    key={it.path_hash}
                    className={`batch-item-row status-${it.status}`}
                    data-testid="batch-plan-item-row"
                  >
                    <div className="batch-item-main">
                      <div className="batch-item-head">
                        <strong>{it.identity}</strong>
                        <span className={`meta-chip batch-status-${it.status}`}>
                          {it.status === "ready"
                            ? isDirectMode
                              ? "就绪 · 直接清理"
                              : it.location_mode === "same_drive"
                                ? "就绪 · 同盘暂存"
                                : "就绪 · 跨盘实释"
                            : it.status === "locked"
                              ? "进程占用"
                              : "已拦截"}
                        </span>
                      </div>
                      <div className="drawer-path path-break">
                        {it.full_path}
                      </div>
                      {it.reason && (
                        <div className="batch-item-reason">{it.reason}</div>
                      )}
                    </div>
                    <div className="batch-item-right">
                      <span className="mono">{formatBytes(it.size_bytes)}</span>
                      <button
                        type="button"
                        className="icon-btn"
                        aria-label={`移出批量清单 ${it.identity}`}
                        onClick={() => onRemoveItem(it.path_hash)}
                        disabled={executing}
                        title="从此批次移出"
                      >
                        <Trash2 size={12} aria-hidden="true" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}

          {/* Execution Complete State */}
          {execResult && (
            <div
              className="exec-result-card"
              data-testid="batch-exec-result"
            >
              <div className="exec-result-head">
                <CheckCircle2
                  size={16}
                  aria-hidden="true"
                  color="var(--green)"
                />
                <strong>
                  批量清理完成：成功 {execResult.succeeded_count} 项
                  {execResult.blocked_count > 0
                    ? ` · 跳过/占用 ${execResult.blocked_count} 项`
                    : ""}
                  {execResult.failed_count > 0
                    ? ` · 失败 ${execResult.failed_count} 项`
                    : ""}
                </strong>
              </div>
              <div className="batch-summary-metrics">
                <div>
                  <span className="detail-muted">
                    立即实释 {execResult.volume}：
                  </span>
                  <strong className="mono" style={{ color: "var(--green)" }}>
                    {formatBytes(execResult.total_immediate_reclaim_bytes)}
                  </strong>
                </div>
                {!resultIsDirect && (
                  <div>
                    <span className="detail-muted">同盘暂存待清空：</span>
                    <strong
                      className="mono"
                      style={{
                        color:
                          execResult.total_staged_pending_bytes > 0
                            ? "var(--amber)"
                            : "var(--text-2)",
                      }}
                    >
                      {formatBytes(execResult.total_staged_pending_bytes)}
                    </strong>
                  </div>
                )}
              </div>
              <div className="progress-log">
                {execResult.items.map((it) => (
                  <div
                    key={it.path_hash}
                    className={
                      it.status === "ok"
                        ? "log-ok"
                        : it.status === "blocked"
                          ? "log-warn"
                          : "log-fail"
                    }
                  >
                    [{it.status.toUpperCase()}] {it.identity} —{" "}
                    {it.status === "ok"
                      ? resultIsDirect && !it.quarantine_item_id
                        ? `已直接清理并实释 ${formatBytes(it.immediate_reclaim_bytes)}`
                        : it.location_mode === "same_drive"
                          ? `同盘暂存 ${formatBytes(it.staged_pending_bytes)}（待清空）`
                          : `跨盘实释 ${formatBytes(it.immediate_reclaim_bytes)}`
                      : (it.error_message ?? "已跳过")}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="modal-foot">
          {execResult ? (
            <button
              type="button"
              className="btn btn-primary"
              onClick={onClose}
              data-testid="btn-batch-done"
            >
              完成并关闭
            </button>
          ) : isDirectMode ? (
            <div
              className="batch-direct-delete-foot"
              data-testid="batch-direct-delete-footer"
            >
              <div className="batch-direct-delete-left">
                <button
                  type="button"
                  className="btn"
                  onClick={onClose}
                  disabled={executing}
                  data-testid="btn-batch-cancel"
                >
                  取消
                </button>
                <button
                  type="button"
                  className="btn"
                  onClick={() => handleSelectCleanMode("quarantine")}
                  disabled={executing}
                  title="切换为可恢复的 7 天隔离区模式"
                  data-testid="btn-batch-switch-to-quarantine"
                >
                  <Archive size={13} aria-hidden="true" />
                  <span>改用 7 天隔离区</span>
                </button>
              </div>
              <button
                type="button"
                className="btn btn-danger btn-danger-solid"
                onClick={() => void handleConfirmExecute()}
                disabled={
                  executing || loadingPlan || !plan || plan.ready_count === 0
                }
                data-testid="btn-batch-confirm"
              >
                {executing ? (
                  <>
                    <Loader2 size={13} className="spin" aria-hidden="true" />
                    <span>正在直接清理…</span>
                  </>
                ) : loadingPlan && !plan ? (
                  <>
                    <Loader2 size={13} className="spin" aria-hidden="true" />
                    <span>正在安全预检…</span>
                  </>
                ) : (
                  <>
                    <Trash2 size={13} aria-hidden="true" />
                    <span>
                      {plan && plan.ready_count > 0
                        ? `永久清理 ${plan.ready_count} 项 · ${formatBytes(plan.total_immediate_reclaim_bytes)}（不可恢复）`
                        : "永久清理（0 项就绪）"}
                    </span>
                  </>
                )}
              </button>
            </div>
          ) : (
            <>
              <button
                type="button"
                className="btn"
                onClick={onClose}
                disabled={executing}
                data-testid="btn-batch-cancel"
              >
                取消
              </button>
              <button
                type="button"
                className="btn btn-green"
                onClick={() => void handleConfirmExecute()}
                disabled={
                  executing || loadingPlan || !plan || plan.ready_count === 0
                }
                data-testid="btn-batch-confirm"
              >
                {executing ? (
                  <>
                    <Loader2 size={13} className="spin" aria-hidden="true" />
                    <span>正在批量隔离…</span>
                  </>
                ) : (
                  <>
                    <Play size={13} aria-hidden="true" />
                    <span>
                      {`确认批量隔离（${plan?.ready_count ?? 0} 项就绪）`}
                    </span>
                  </>
                )}
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
