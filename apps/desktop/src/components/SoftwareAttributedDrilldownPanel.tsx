import {
  AlertTriangle,
  ChevronRight,
  Cpu,
  FolderSearch,
  Info,
  Loader2,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { getDesktopBridge, normalizeCommandError } from "../services/bridge";
import { formatBytes, formatCount } from "../services/format";
import type {
  AdapterCapabilityStatus,
  AttributedSubdirCandidateDto,
  InspectorTargetRef,
  RecipeKind,
  SoftwareAdapterCapabilityDto,
  SoftwareAttributedDataInspectionDto,
  SoftwareUsageGroupDto,
} from "../types/ipc";
import { RiskBadge } from "./RiskBadge";

export interface SoftwareAttributedDrilldownPanelProps {
  volume: string;
  group: SoftwareUsageGroupDto;
  onInspectTarget?: (target: InspectorTargetRef) => void;
  onLaunchPlan?: (params: {
    recipe_kind: RecipeKind;
    target_path?: string | null;
    title?: string | null;
    options?: Record<string, unknown>;
  }) => void;
}

function formatCapabilityStatusLabel(status: AdapterCapabilityStatus): string {
  switch (status) {
    case "available":
      return "可执行";
    case "degraded":
      return "已降级指引";
    case "blocked":
      return "受护栏阻断";
  }
}

function capabilityStatusClass(status: AdapterCapabilityStatus): string {
  switch (status) {
    case "available":
      return "is-available";
    case "degraded":
      return "is-degraded";
    case "blocked":
      return "is-blocked";
  }
}

function formatSharePercent(shareBps: number): string {
  const pct = Math.max(0, Math.min(100, shareBps / 100));
  return pct >= 10 ? `${Math.round(pct)}%` : `${pct.toFixed(1)}%`;
}

export function SoftwareAttributedDrilldownPanel({
  volume,
  group,
  onInspectTarget,
  onLaunchPlan,
}: SoftwareAttributedDrilldownPanelProps) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [inspection, setInspection] =
    useState<SoftwareAttributedDataInspectionDto | null>(null);
  const [reloadTick, setReloadTick] = useState(0);
  const reqIdRef = useRef(0);

  useEffect(() => {
    const bridge = getDesktopBridge();
    if (typeof bridge.inspectSoftwareAttributedData !== "function") {
      setLoading(false);
      setError("当前运行桥接不支持未知归属目录可执行下钻");
      return;
    }

    const reqId = ++reqIdRef.current;
    setLoading(true);
    setError(null);

    void bridge
      .inspectSoftwareAttributedData({
        volume,
        software_id: group.software_id,
        max_subdirs: 20,
      })
      .then((res) => {
        if (reqIdRef.current !== reqId) return;
        setInspection(res);
      })
      .catch((err: unknown) => {
        if (reqIdRef.current !== reqId) return;
        const norm = normalizeCommandError(err);
        setInspection(null);
        setError(norm.message || "下钻分析未知归属目录失败");
      })
      .finally(() => {
        if (reqIdRef.current === reqId) {
          setLoading(false);
        }
      });
  }, [group.software_id, reloadTick, volume]);

  const handleLaunchCapability = useCallback(
    (cap: SoftwareAdapterCapabilityDto) => {
      if (!onLaunchPlan || !cap.is_executable || cap.status !== "available") {
        return;
      }
      const primaryPath = cap.matched_paths[0] ?? null;
      const options: Record<string, unknown> = {};
      if (cap.adapter_kind === "config_aware_relocate") {
        options.adapter_id = cap.adapter_id;
      } else if (cap.adapter_kind === "version_family") {
        options.family_id = cap.adapter_id;
      }
      onLaunchPlan({
        recipe_kind: cap.recipe_kind,
        target_path: primaryPath,
        title: `${group.display_name} · ${cap.title}`,
        options,
      });
    },
    [group.display_name, onLaunchPlan],
  );

  const handleLaunchSubdirAdapter = useCallback(
    (sub: AttributedSubdirCandidateDto) => {
      const match = sub.matched_adapter;
      if (!onLaunchPlan || !match || !match.can_launch_plan) {
        return;
      }
      onLaunchPlan({
        recipe_kind: match.recipe_kind,
        target_path: sub.full_path,
        title: `${group.display_name} · ${match.label}`,
        options: match.plan_options,
      });
    },
    [group.display_name, onLaunchPlan],
  );

  const handleInspectSubdir = useCallback(
    (sub: AttributedSubdirCandidateDto) => {
      if (!onInspectTarget) return;
      onInspectTarget({
        volume,
        path_hash: sub.path_hash,
        full_path: sub.full_path,
        display_name: sub.name,
        delta_bytes: null,
        allocated_bytes: sub.allocated_bytes,
        is_dir: true,
      });
    },
    [onInspectTarget, volume],
  );

  return (
    <div
      className="attributed-drilldown-panel"
      data-testid={`software-attributed-drilldown-${group.software_id}`}
    >
      <div className="attributed-drilldown-head">
        <div className="attributed-drilldown-title-group">
          <FolderSearch size={13} aria-hidden="true" color="var(--purple)" />
          <span className="attributed-drilldown-title">
            未知归属目录（AttributedData）只读下钻与适配器能力卡
          </span>
          {inspection && (
            <span className="meta-chip mono">
              {inspection.attributed_root_count} 个根目录 ·{" "}
              {formatBytes(inspection.total_attributed_bytes)}
            </span>
          )}
        </div>
        <button
          type="button"
          className="btn btn-sm btn-ghost"
          disabled={loading}
          onClick={() => setReloadTick((n) => n + 1)}
          data-testid={`btn-refresh-drilldown-${group.software_id}`}
        >
          <RefreshCw size={11} className={loading ? "spin" : ""} aria-hidden="true" />
          <span>重新分析</span>
        </button>
      </div>

      {loading && (
        <div
          className="attributed-drilldown-loading"
          aria-busy="true"
          data-testid={`software-drilldown-loading-${group.software_id}`}
        >
          <Loader2 size={14} className="spin" aria-hidden="true" />
          <span>正在只读展开 Top 20 未知子目录并匹配 V1.7 适配器…</span>
        </div>
      )}

      {!loading && error && (
        <div
          className="callout danger callout-compact"
          role="alert"
          data-testid={`software-drilldown-error-${group.software_id}`}
        >
          <AlertTriangle size={13} aria-hidden="true" />
          <div className="callout-body">{error}</div>
        </div>
      )}

      {!loading && inspection && (
        <div className="attributed-drilldown-body">
          {/* Adapter Metadata Card (Spec 09 §8.2 & §10.2) */}
          <div
            className="adapter-metadata-card"
            data-testid={`software-adapter-metadata-${group.software_id}`}
          >
            <div className="adapter-metadata-head">
              <div className="adapter-metadata-title">
                <Cpu size={13} aria-hidden="true" />
                <span>已挂载 V1.7 适配器元数据</span>
              </div>
              <span
                className={`meta-chip mono ${
                  inspection.adapter_metadata.executable_adapter_count > 0
                    ? "adapter-count-ready"
                    : "is-quiet"
                }`}
              >
                可执行能力 {inspection.adapter_metadata.executable_adapter_count} 项
              </span>
            </div>
            <div className="adapter-metadata-summary">
              {inspection.adapter_metadata.summary}
            </div>

            {inspection.adapter_metadata.capabilities.length > 0 && (
              <div className="adapter-capability-grid">
                {inspection.adapter_metadata.capabilities.map((cap) => (
                  <div
                    key={`${cap.adapter_kind}:${cap.adapter_id}`}
                    className={`adapter-capability-item ${capabilityStatusClass(cap.status)}`}
                    data-testid={`software-adapter-cap-${cap.adapter_id}`}
                  >
                    <div className="adapter-capability-top">
                      <span className="adapter-capability-name">{cap.title}</span>
                      <span
                        className={`meta-chip adapter-status-pill ${capabilityStatusClass(cap.status)}`}
                      >
                        {cap.status === "available" ? (
                          <ShieldCheck size={10} aria-hidden="true" />
                        ) : (
                          <ShieldAlert size={10} aria-hidden="true" />
                        )}
                        <span>{formatCapabilityStatusLabel(cap.status)}</span>
                      </span>
                    </div>
                    <div className="adapter-capability-reason">{cap.reason}</div>
                    <div className="adapter-capability-foot">
                      <span className="mono detail-muted">
                        {cap.candidate_count > 0
                          ? `候选 ${cap.candidate_count} 项 · ${formatBytes(cap.candidate_bytes)}`
                          : cap.adapter_id}
                      </span>
                      {cap.is_executable &&
                        cap.status === "available" &&
                        onLaunchPlan && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => handleLaunchCapability(cap)}
                            data-testid={`btn-adapter-cap-launch-${cap.adapter_id}`}
                          >
                            <Play size={10} aria-hidden="true" />
                            <span>打开计划</span>
                          </button>
                        )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {inspection.warnings.length > 0 && (
            <div className="callout warn callout-compact" role="status">
              <Info size={13} aria-hidden="true" />
              <div className="callout-body">
                {inspection.warnings.map((w, idx) => (
                  <div key={idx}>{w}</div>
                ))}
              </div>
            </div>
          )}

          {/* Top Subdirectories List */}
          <div
            className="attributed-subdirs-list"
            data-testid={`software-attributed-subdirs-${group.software_id}`}
          >
            {inspection.subdirs.length === 0 ? (
              <div className="attributed-subdirs-empty">
                当前软件的未知归属目录下暂无可继续展开的大子目录；未命中适配器的目录仍保持 🟣 未识别保护态。
              </div>
            ) : (
              inspection.subdirs.map((sub) => {
                const match = sub.matched_adapter ?? null;
                return (
                  <div
                    key={sub.path_hash}
                    className="attributed-subdir-row"
                    data-testid={`attributed-subdir-row-${sub.path_hash}`}
                  >
                    <div className="attributed-subdir-main">
                      <div className="attributed-subdir-title-row">
                        <span
                          className="attributed-subdir-name truncate"
                          title={sub.full_path}
                        >
                          {sub.relative_path || sub.name}
                        </span>
                        {sub.is_reparse_point && (
                          <span className="meta-chip">
                            {sub.reparse_tag_label || "重解析点"}
                          </span>
                        )}
                        {match ? (
                          <span
                            className={`meta-chip attributed-match-pill ${
                              match.can_launch_plan ? "is-executable" : "is-blocked"
                            }`}
                            title={match.detail}
                            data-testid={`attributed-subdir-match-${sub.path_hash}`}
                          >
                            {match.label}
                          </span>
                        ) : (
                          <RiskBadge state="unknown" />
                        )}
                      </div>

                      <div
                        className="attributed-subdir-path mono truncate"
                        title={sub.full_path}
                      >
                        {sub.full_path}
                      </div>

                      <div className="attributed-subdir-meta">
                        <span className="mono">
                          {formatCount(sub.file_count)} 文件
                        </span>
                        {sub.last_modified_days_ago != null && (
                          <span>
                            · 最近修改 {sub.last_modified_days_ago} 天前
                          </span>
                        )}
                        {sub.extensions_top.length > 0 && (
                          <span className="mono">
                            · 成分：
                            {sub.extensions_top
                              .slice(0, 3)
                              .map(
                                (ext) =>
                                  `${ext.extension || "(无扩展名)"} ${formatSharePercent(ext.share_bps)}`,
                              )
                              .join(" / ")}
                          </span>
                        )}
                      </div>

                      {match && !match.can_launch_plan && (
                        <div
                          className="attributed-subdir-blocked-note"
                          data-testid={`attributed-subdir-blocked-${sub.path_hash}`}
                        >
                          <ShieldAlert size={11} aria-hidden="true" />
                          <span>{match.blocked_reason || match.detail}</span>
                        </div>
                      )}
                    </div>

                    <div className="attributed-subdir-size mono">
                      {formatBytes(sub.allocated_bytes)}
                    </div>

                    <div className="attributed-subdir-actions">
                      {match?.can_launch_plan && onLaunchPlan && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => handleLaunchSubdirAdapter(sub)}
                          data-testid={`btn-attributed-launch-${sub.path_hash}`}
                        >
                          <Play size={10} aria-hidden="true" />
                          <span>生成计划</span>
                        </button>
                      )}
                      {onInspectTarget && (
                        <button
                          type="button"
                          className="btn btn-sm btn-ghost"
                          onClick={() => handleInspectSubdir(sub)}
                          data-testid={`btn-attributed-inspect-${sub.path_hash}`}
                          title="在处置抽屉中查看详情或复制脱敏诊断摘要交由外部 AI Agent 分析"
                        >
                          <span>详情</span>
                          <ChevronRight size={11} aria-hidden="true" />
                        </button>
                      )}
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}
    </div>
  );
}
