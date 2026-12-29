import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  Link2,
  Loader2,
  Play,
  ShieldCheck,
  Square,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { getDesktopBridge, normalizeCommandError } from "../services/bridge";
import { formatBytes } from "../services/format";
import { formatEstimatedReclaim } from "../services/softwarePlanHints";
import type {
  ActionPlan,
  MeasuredDelta,
  PlanReceipt,
  PlanStep,
  ProjectEcosystem,
  QuarantineModePolicy,
  StepStatus,
} from "../types/ipc";

export interface DormantQuarantinePlanModalProps {
  open: boolean;
  volume: string;
  artifactPaths: string[];
  minDormantDays: number;
  ecosystems: ProjectEcosystem[];
  includeUnknownActivity: boolean;
  initialQuarantinePolicy?: QuarantineModePolicy;
  onClose: () => void;
  onCompleted?: (receipt: PlanReceipt) => void;
}

function formatMeasuredDeltaText(delta: MeasuredDelta | null | undefined): string {
  if (!delta || delta.bytes === null || delta.bytes === undefined) {
    return "无法测量";
  }
  if (delta.bytes === 0) {
    return "0 B";
  }
  if (delta.bytes < 0) {
    return `减少 ${formatBytes(Math.abs(delta.bytes))}`;
  }
  return `增加 ${formatBytes(delta.bytes)}`;
}

function formatVolumeFreeDeltaText(delta: MeasuredDelta | null | undefined): string {
  if (!delta || delta.bytes === null || delta.bytes === undefined) {
    return "无法测量";
  }
  if (delta.bytes === 0) {
    return "0 B";
  }
  if (delta.bytes > 0) {
    return `+${formatBytes(delta.bytes)} 可用`;
  }
  return `-${formatBytes(Math.abs(delta.bytes))} 可用`;
}

function formatStepStatusLabel(status: StepStatus): string {
  switch (status) {
    case "succeeded":
      return "已完成";
    case "partial":
      return "部分完成";
    case "skipped":
      return "已跳过";
    case "cancelled":
      return "已取消";
    case "failed":
      return "失败";
  }
}

export function DormantQuarantinePlanModal({
  open,
  volume,
  artifactPaths,
  minDormantDays,
  ecosystems,
  includeUnknownActivity,
  initialQuarantinePolicy = "auto",
  onClose,
  onCompleted,
}: DormantQuarantinePlanModalProps) {
  const [quarantinePolicy, setQuarantinePolicy] =
    useState<QuarantineModePolicy>(initialQuarantinePolicy);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [plan, setPlan] = useState<ActionPlan | null>(null);
  const [selectedStepIds, setSelectedStepIds] = useState<Set<string>>(
    () => new Set(),
  );
  const [acceptedConfirmKeys, setAcceptedConfirmKeys] = useState<Set<string>>(
    () => new Set(),
  );
  const [executing, setExecuting] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [receipt, setReceipt] = useState<PlanReceipt | null>(null);

  const reqSeqRef = useRef(0);
  const activeTaskIdRef = useRef<string | null>(null);
  const artifactPathsKey = useMemo(
    () => artifactPaths.join("\u0000"),
    [artifactPaths],
  );
  const ecosystemsKey = useMemo(() => ecosystems.join(","), [ecosystems]);

  useEffect(() => {
    if (!open) return;
    setQuarantinePolicy(initialQuarantinePolicy);
    setReceipt(null);
    setError(null);
    setExecuting(false);
    setCancelling(false);
    activeTaskIdRef.current = null;
  }, [open, volume, artifactPathsKey, initialQuarantinePolicy]);

  useEffect(() => {
    if (!open || receipt || artifactPaths.length === 0) return;
    const bridge = getDesktopBridge();
    if (typeof bridge.previewSoftwarePlan !== "function") {
      setPlan(null);
      setError("当前运行环境不支持休眠项目隔离计划预检");
      return;
    }

    const seq = ++reqSeqRef.current;
    setLoading(true);
    setError(null);
    setAcceptedConfirmKeys(new Set());

    const options: Record<string, unknown> = {
      artifact_paths: artifactPaths,
      min_dormant_days: minDormantDays,
      include_unknown_activity: includeUnknownActivity,
    };
    if (ecosystems.length > 0) {
      options.ecosystems = ecosystems;
    }

    void bridge
      .previewSoftwarePlan({
        recipe_kind: "dormant_project_artifacts",
        volume,
        clean_mode: "quarantine",
        quarantine_policy: quarantinePolicy,
        options,
      })
      .then((nextPlan) => {
        if (reqSeqRef.current !== seq) return;
        setPlan(nextPlan);
        const defaults = new Set<string>();
        for (const step of nextPlan.steps) {
          if (!step.required && step.default_enabled) {
            defaults.add(step.step_id);
          }
        }
        setSelectedStepIds(defaults);
      })
      .catch((err: unknown) => {
        if (reqSeqRef.current !== seq) return;
        const norm = normalizeCommandError(err);
        setPlan(null);
        setError(norm.message || "生成休眠项目隔离计划失败");
      })
      .finally(() => {
        if (reqSeqRef.current === seq) {
          setLoading(false);
        }
      });
  }, [
    artifactPaths,
    artifactPathsKey,
    ecosystems,
    ecosystemsKey,
    includeUnknownActivity,
    minDormantDays,
    open,
    quarantinePolicy,
    receipt,
    volume,
  ]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !executing) {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [executing, onClose, open]);

  const optionalSteps = useMemo<PlanStep[]>(
    () => (plan?.steps ?? []).filter((s) => !s.required),
    [plan],
  );
  const requiredSteps = useMemo<PlanStep[]>(
    () => (plan?.steps ?? []).filter((s) => s.required),
    [plan],
  );

  const activeConfirmations = useMemo(() => {
    if (!plan) return [];
    return plan.confirmations.filter((c) =>
      c.required_by_step_ids.some(
        (id) =>
          selectedStepIds.has(id) ||
          requiredSteps.some((rs) => rs.step_id === id),
      ),
    );
  }, [plan, requiredSteps, selectedStepIds]);

  const selectedOptionalCount = useMemo(
    () => optionalSteps.filter((s) => selectedStepIds.has(s.step_id)).length,
    [optionalSteps, selectedStepIds],
  );

  const selectedBytesTotal = useMemo(() => {
    let sum = 0;
    for (const step of optionalSteps) {
      if (!selectedStepIds.has(step.step_id)) continue;
      const parsed = Number(step.params_preview.bytes ?? 0);
      if (Number.isFinite(parsed) && parsed > 0) {
        sum += parsed;
      }
    }
    return sum;
  }, [optionalSteps, selectedStepIds]);

  const allConfirmationsAccepted = useMemo(
    () => activeConfirmations.every((c) => acceptedConfirmKeys.has(c.key)),
    [acceptedConfirmKeys, activeConfirmations],
  );

  const canExecute =
    Boolean(plan) &&
    !loading &&
    !executing &&
    !receipt &&
    selectedOptionalCount > 0 &&
    allConfirmationsAccepted;

  const toggleStep = useCallback((stepId: string) => {
    setSelectedStepIds((prev) => {
      const next = new Set(prev);
      if (next.has(stepId)) {
        next.delete(stepId);
      } else {
        next.add(stepId);
      }
      return next;
    });
  }, []);

  const toggleConfirmation = useCallback((key: string) => {
    setAcceptedConfirmKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) {
        next.delete(key);
      } else {
        next.add(key);
      }
      return next;
    });
  }, []);

  const handleExecute = useCallback(async () => {
    if (!plan || !canExecute) return;
    const bridge = getDesktopBridge();
    if (typeof bridge.executeSoftwarePlan !== "function") {
      setError("当前运行环境不支持执行休眠项目隔离计划");
      return;
    }

    const taskId = `dormant-plan-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    activeTaskIdRef.current = taskId;
    setExecuting(true);
    setCancelling(false);
    setError(null);

    try {
      const nextReceipt = await bridge.executeSoftwarePlan({
        plan_id: plan.plan_id,
        selected_optional_step_ids: optionalSteps
          .filter((s) => selectedStepIds.has(s.step_id))
          .map((s) => s.step_id),
        accepted_confirmation_keys: activeConfirmations
          .filter((c) => acceptedConfirmKeys.has(c.key))
          .map((c) => c.key),
        task_id: taskId,
      });
      setReceipt(nextReceipt);
      onCompleted?.(nextReceipt);
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      setError(norm.message || "执行休眠项目隔离计划失败");
    } finally {
      activeTaskIdRef.current = null;
      setExecuting(false);
      setCancelling(false);
    }
  }, [
    acceptedConfirmKeys,
    activeConfirmations,
    canExecute,
    onCompleted,
    optionalSteps,
    plan,
    selectedStepIds,
  ]);

  const handleCancel = useCallback(async () => {
    const taskId = activeTaskIdRef.current;
    const bridge = getDesktopBridge();
    if (!taskId || typeof bridge.cancelOperation !== "function") return;
    setCancelling(true);
    try {
      await bridge.cancelOperation(taskId);
    } catch {
      // Best-effort cancellation; backend settles completed steps cleanly.
    }
  }, []);

  if (!open) {
    return null;
  }

  const estimateMeta = formatEstimatedReclaim(plan?.estimated_reclaim);

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !executing) {
          onClose();
        }
      }}
    >
      <div
        className="modal-box software-plan-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="dormant-quarantine-plan-title"
        data-testid="dormant-quarantine-plan-modal"
      >
        <div className="modal-head">
          <div className="modal-title-group">
            <Archive size={16} color="var(--amber)" aria-hidden="true" />
            <h2 id="dormant-quarantine-plan-title" className="modal-title">
              休眠项目隔离计划 · <span className="mono">{volume}\</span>
            </h2>
          </div>
          <button
            type="button"
            className="icon-btn"
            aria-label="关闭休眠项目隔离计划弹窗"
            disabled={executing}
            onClick={onClose}
            data-testid="btn-close-dormant-plan-modal"
          >
            <X size={14} aria-hidden="true" />
          </button>
        </div>

        <div className="modal-body software-plan-modal-body">
          {/* Strict V1.6 quarantine-only & per-volume guardrail banner */}
          <div
            className="callout callout-compact software-plan-scope-banner"
            data-testid="dormant-plan-quarantine-only-banner"
          >
            <ShieldCheck size={14} color="var(--amber)" aria-hidden="true" />
            <div className="callout-body">
              <span>
                按卷隔离边界：本计划仅作用于已扫描卷{" "}
                <strong className="mono">{volume}\</strong>，且 V1.6{" "}
                <strong>仅支持移入双模式诚实隔离区（不提供直接彻底清理）</strong>
                ；如需永久释放，请在「治理与安全网 → 隔离区」核验后手动清空。
              </span>
            </div>
          </div>

          {/* Quarantine policy selector only (NO direct-delete toggle by design) */}
          {!receipt && (
            <div className="software-plan-mode-bar">
              <div className="dormant-plan-mode-readonly">
                <Archive size={12} aria-hidden="true" />
                <span>处置模式：7 天诚实隔离区（可原位恢复）</span>
              </div>
              <label className="software-plan-policy-label">
                <span>隔离策略：</span>
                <select
                  aria-label="休眠项目隔离策略"
                  className="volume-select compact-select-sm"
                  value={quarantinePolicy}
                  disabled={executing}
                  onChange={(e) =>
                    setQuarantinePolicy(e.target.value as QuarantineModePolicy)
                  }
                  data-testid="select-dormant-plan-quarantine-policy"
                >
                  <option value="auto">智能优先跨盘</option>
                  <option value="force_cross_drive">仅允许跨盘立即实释</option>
                  <option value="force_same_drive">同盘暂存（不立释源卷）</option>
                </select>
              </label>
            </div>
          )}

          {loading && (
            <div
              className="software-plan-loading"
              aria-busy="true"
              data-testid="dormant-plan-loading"
            >
              <Loader2 size={16} className="spin" aria-hidden="true" />
              <span>正在为 {volume}\ 生成休眠项目隔离计划…</span>
            </div>
          )}

          {error && (
            <div
              className="callout danger callout-compact"
              role="alert"
              data-testid="dormant-plan-error"
            >
              <AlertTriangle size={14} aria-hidden="true" />
              <div className="callout-body">{error}</div>
            </div>
          )}

          {!loading && plan && !receipt && (
            <>
              <div
                className="software-plan-metrics"
                data-testid="dormant-plan-metrics"
              >
                <div className="software-plan-metric-card">
                  <span className="software-plan-metric-label">本卷已选产物</span>
                  <strong className="mono">{formatBytes(selectedBytesTotal)}</strong>
                  <span className="software-plan-metric-sub">
                    已选 {selectedOptionalCount} / {optionalSteps.length} 项
                  </span>
                </div>
                <div className="software-plan-metric-card">
                  <span className="software-plan-metric-label">预计立即释放</span>
                  <strong
                    className={`mono ${estimateMeta.isMeasured ? "tone-safe-text" : ""}`}
                    data-testid="dormant-plan-estimated-reclaim"
                  >
                    {estimateMeta.text}
                  </strong>
                  <span className="software-plan-metric-sub">
                    {plan.estimated_reclaim?.basis === "same_drive_quarantine_staged"
                      ? "同盘暂存不立释源卷空间"
                      : estimateMeta.confidenceLabel
                        ? `${estimateMeta.confidenceLabel} · 已保守扣除硬链接共享下界`
                        : "待执行测量"}
                  </span>
                </div>
                <div className="software-plan-metric-card">
                  <span className="software-plan-metric-label">可逆性</span>
                  <strong>可恢复（7 天隔离）</strong>
                  <span className="software-plan-metric-sub">
                    {plan.requires_elevation ? "执行时按需 UAC 提权" : "普通权限执行"}
                  </span>
                </div>
              </div>

              {plan.interrupted_entities.length > 0 && (
                <div
                  className="callout warn callout-compact"
                  role="status"
                  data-testid="dormant-plan-interrupted-entities"
                >
                  <AlertTriangle size={14} aria-hidden="true" />
                  <div className="callout-body">
                    <strong>检测到相关占用进程：</strong>
                    <span className="mono">
                      {plan.interrupted_entities.join("、")}
                    </span>
                    <span>（建议先关闭 IDE / 构建守护进程后再隔离）</span>
                  </div>
                </div>
              )}

              {plan.warnings.length > 0 && (
                <div
                  className="callout warn callout-compact"
                  role="status"
                  data-testid="dormant-plan-warnings"
                >
                  <AlertTriangle size={14} aria-hidden="true" />
                  <div className="callout-body">
                    {plan.warnings.map((w, idx) => (
                      <div key={idx}>{w}</div>
                    ))}
                  </div>
                </div>
              )}

              <div className="software-plan-steps" data-testid="dormant-plan-steps">
                {optionalSteps.map((step) => {
                  const checked = selectedStepIds.has(step.step_id);
                  const stepPath = step.params_preview.path ?? "";
                  const stepBytes = Number(step.params_preview.bytes ?? 0);
                  const hasHardlinks =
                    step.params_preview.has_shared_hardlinks === "true";
                  const rmTruncated =
                    step.params_preview.lock_check_truncated === "true";
                  const lockIncomplete =
                    step.params_preview.is_confirmed_unlocked === "false" &&
                    step.params_preview.lock_check_status !== "locked";
                  return (
                    <label
                      key={step.step_id}
                      className="software-plan-step-row"
                      data-testid={`dormant-plan-step-${step.step_id}`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={executing}
                        onChange={() => toggleStep(step.step_id)}
                        data-testid={`dormant-plan-step-chk-${step.step_id}`}
                      />
                      <div className="software-plan-step-main">
                        <div className="software-plan-step-title">
                          <span>{step.label}</span>
                          {hasHardlinks && (
                            <span className="meta-chip dormant-chip-warn">
                              <Link2 size={10} aria-hidden="true" />
                              <span>含硬链接共享</span>
                            </span>
                          )}
                          {(rmTruncated || lockIncomplete) && (
                            <span className="meta-chip dormant-chip-warn">
                              占用检查未完整
                            </span>
                          )}
                          {step.requires_elevation && (
                            <span className="meta-chip">按需提权</span>
                          )}
                        </div>
                        {stepPath && (
                          <div
                            className="software-plan-step-path mono"
                            title={stepPath}
                          >
                            {stepPath}
                          </div>
                        )}
                      </div>
                      <span className="software-plan-step-bytes mono">
                        {Number.isFinite(stepBytes) && stepBytes > 0
                          ? formatBytes(stepBytes)
                          : "—"}
                      </span>
                    </label>
                  );
                })}

                {requiredSteps.map((step) => (
                  <div
                    key={step.step_id}
                    className="software-plan-step-row is-required"
                    data-testid={`dormant-plan-step-${step.step_id}`}
                  >
                    <input type="checkbox" checked disabled readOnly />
                    <div className="software-plan-step-main">
                      <div className="software-plan-step-title">
                        <span>{step.label}</span>
                        <span className="meta-chip">必跑结算</span>
                      </div>
                    </div>
                  </div>
                ))}
              </div>

              {activeConfirmations.length > 0 && (
                <div
                  className="callout danger callout-compact software-plan-confirm-box"
                  data-testid="dormant-plan-confirmations"
                >
                  <AlertTriangle size={14} aria-hidden="true" />
                  <div className="callout-body">
                    {activeConfirmations.map((conf) => (
                      <label key={conf.key} className="software-plan-confirm-check">
                        <input
                          type="checkbox"
                          checked={acceptedConfirmKeys.has(conf.key)}
                          disabled={executing}
                          onChange={() => toggleConfirmation(conf.key)}
                          data-testid={`dormant-plan-confirm-${conf.key}`}
                        />
                        <span>{conf.label}</span>
                      </label>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}

          {receipt && (
            <div
              className="software-plan-receipt"
              data-testid="dormant-plan-receipt"
            >
              <div className="callout callout-compact">
                <CheckCircle2
                  size={15}
                  color={
                    receipt.overall_status === "succeeded"
                      ? "var(--green)"
                      : receipt.overall_status === "failed"
                        ? "var(--red)"
                        : "var(--amber)"
                  }
                  aria-hidden="true"
                />
                <div className="callout-body">
                  <strong>
                    {receipt.overall_status === "succeeded"
                      ? `${volume} 休眠项目隔离计划已执行完成`
                      : receipt.overall_status === "partial"
                        ? `${volume} 休眠项目隔离计划部分完成`
                        : receipt.overall_status === "cancelled"
                          ? `${volume} 休眠项目隔离计划已安全取消并完成结算`
                          : `${volume} 休眠项目隔离计划执行失败`}
                  </strong>
                </div>
              </div>

              <div className="software-plan-receipt-grid">
                <div className="software-plan-metric-card">
                  <span className="software-plan-metric-label">目标物理变化（观测）</span>
                  <strong className="mono" data-testid="dormant-receipt-target-delta">
                    {formatMeasuredDeltaText(receipt.space_delta.target_physical_delta)}
                  </strong>
                  {receipt.space_delta.target_physical_delta.note && (
                    <span className="software-plan-metric-sub">
                      {receipt.space_delta.target_physical_delta.note}
                    </span>
                  )}
                </div>
                <div className="software-plan-metric-card">
                  <span className="software-plan-metric-label">源卷净余量变化（对照）</span>
                  <strong className="mono" data-testid="dormant-receipt-volume-delta">
                    {formatVolumeFreeDeltaText(
                      receipt.space_delta.source_volume_free_delta,
                    )}
                  </strong>
                  <span className="software-plan-metric-sub">
                    仅作参考对照，受系统后台写入影响
                  </span>
                </div>
                {receipt.space_delta.cross_volume_moved_bytes > 0 && (
                  <div className="software-plan-metric-card">
                    <span className="software-plan-metric-label">跨盘隔离转移量</span>
                    <strong className="mono">
                      {formatBytes(receipt.space_delta.cross_volume_moved_bytes)}
                    </strong>
                    <span className="software-plan-metric-sub">
                      已立即释放 {volume}，非全机净减少
                    </span>
                  </div>
                )}
                {receipt.space_delta.same_volume_staged_bytes > 0 && (
                  <div className="software-plan-metric-card">
                    <span className="software-plan-metric-label">同盘暂存待清空</span>
                    <strong
                      className="mono"
                      data-testid="dormant-receipt-same-volume-staged"
                    >
                      {formatBytes(receipt.space_delta.same_volume_staged_bytes)}
                    </strong>
                    <span className="software-plan-metric-sub">
                      未计入已释放，请在隔离区手动清空
                    </span>
                  </div>
                )}
              </div>

              <div className="software-plan-steps">
                {receipt.steps.map((st) => (
                  <div key={st.step_id} className="software-plan-step-row is-receipt">
                    <span className={`meta-chip step-status-${st.status}`}>
                      {formatStepStatusLabel(st.status)}
                    </span>
                    <div className="software-plan-step-main">
                      <div className="software-plan-step-title">{st.summary}</div>
                      {st.detail && (
                        <div className="software-plan-step-path">{st.detail}</div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="modal-foot">
          {executing ? (
            <button
              type="button"
              className="btn btn-sm"
              disabled={cancelling}
              onClick={() => void handleCancel()}
              data-testid="btn-dormant-plan-cancel"
            >
              <Square size={11} aria-hidden="true" />
              <span>{cancelling ? "正在取消…" : "安全取消"}</span>
            </button>
          ) : receipt ? (
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={onClose}
              data-testid="btn-dormant-plan-done"
            >
              <span>完成</span>
            </button>
          ) : (
            <>
              <button
                type="button"
                className="btn btn-sm"
                onClick={onClose}
                data-testid="btn-dormant-plan-dismiss"
              >
                <span>取消</span>
              </button>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                disabled={!canExecute}
                onClick={() => void handleExecute()}
                data-testid="btn-dormant-plan-execute"
              >
                <Play size={12} aria-hidden="true" />
                <span>
                  移入隔离区 ({selectedOptionalCount} 项)
                </span>
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
