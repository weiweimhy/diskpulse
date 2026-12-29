import {
  AlertTriangle,
  ArrowRight,
  BellOff,
  Clock,
  FolderSearch,
  Loader2,
  ShieldCheck,
  TrendingUp,
} from "lucide-react";
import { formatBytes, formatSignedDelta } from "../services/format";
import type {
  RecipeKind,
  UsnAdvisoryEscalationReason,
  UsnAdvisoryMatchSource,
  UsnAdvisorySnoozePreset,
  UsnGovernanceAdvisoryDto,
  UsnGovernanceAdvisoryListDto,
} from "../types/ipc";

const RECIPE_LABELS: Partial<Record<RecipeKind, string>> = {
  software_safe_cache: "安全缓存隔离/清理",
  dormant_project_artifacts: "休眠构建产物隔离",
  docker_wsl_slim: "Docker / WSL 瘦身",
  wof_in_place_compress: "WOF 原地压缩",
  onedrive_dehydrate: "OneDrive 官方脱水",
  known_folder_redirect: "已知文件夹迁移",
  config_aware_relocate: "配置感知迁移改道",
  im_cold_media_archive: "微信 / QQ 冷归档",
  version_family_quarantine: "旧版本隔离清理",
  msix_native_move: "MSIX 原生迁移",
  uninstall_residue_reclaim: "卸载残留回收",
  duplicate_quarantine: "重复文件隔离",
};

const MATCH_SOURCE_LABELS: Record<UsnAdvisoryMatchSource, string> = {
  safe_rule: "命中安全缓存规则",
  docker_wsl: "Docker / WSL 虚拟盘",
  one_drive_sync_root: "OneDrive 本地水合",
  known_folder: "系统已知文件夹",
  config_relocate_adapter: "模型 / 工具链目录",
  im_cold_media: "微信 / QQ 媒体目录",
  system_blacklist: "系统核心目录（只读）",
  unknown_directory: "未识别增长目录",
};

function formatEscalationReason(
  reason: UsnAdvisoryEscalationReason | null | undefined,
): string {
  switch (reason) {
    case "delta_surge_exceeded":
      return "冷却期内再增 ≥ 5 GiB 升级提醒";
    case "low_volume_free_space":
      return "卷剩余空间 < 5 GiB 高优提醒";
    case "delta_and_low_free_space":
      return "暴涨且低余量双高优提醒";
    default:
      return "高优升级提醒";
  }
}

export interface UsnAdvisoriesPanelProps {
  advisoryList: UsnGovernanceAdvisoryListDto | null;
  busyKey?: string | null;
  onPreviewRecipe?: (advisory: UsnGovernanceAdvisoryDto) => void;
  onInspectInExplorer?: (advisory: UsnGovernanceAdvisoryDto) => void;
  onSnooze?: (
    advisory: UsnGovernanceAdvisoryDto,
    preset: UsnAdvisorySnoozePreset,
  ) => void;
  onMutePath?: (advisory: UsnGovernanceAdvisoryDto) => void;
  onOpenMutedSettings?: () => void;
}

export function UsnAdvisoriesPanel({
  advisoryList,
  busyKey = null,
  onPreviewRecipe,
  onInspectInExplorer,
  onSnooze,
  onMutePath,
  onOpenMutedSettings,
}: UsnAdvisoriesPanelProps) {
  const advisories = advisoryList?.advisories ?? [];
  const mutedCount = advisoryList?.muted_path_count ?? 0;
  const suppressedCooldown =
    advisoryList?.suppression_counts.suppressed_by_cooldown ?? 0;
  const suppressedSelf =
    advisoryList?.suppression_counts.suppressed_by_self_mutation ?? 0;

  if (advisories.length === 0) {
    if (mutedCount === 0 && suppressedCooldown === 0) {
      return null;
    }
    return (
      <div
        className="usn-advisory-muted-strip"
        role="status"
        data-testid="home-usn-advisory-suppressed-strip"
      >
        <BellOff size={13} aria-hidden="true" />
        <span>
          当前暴涨建议均已受保护静默
          {suppressedCooldown > 0 ? `（冷却中 ${suppressedCooldown} 项` : ""}
          {suppressedCooldown > 0 && mutedCount > 0 ? " · " : ""}
          {mutedCount > 0
            ? `${suppressedCooldown > 0 ? "" : "（"}已静音路径 ${mutedCount} 条`
            : ""}
          {suppressedCooldown > 0 || mutedCount > 0 ? "）" : ""}
        </span>
        {onOpenMutedSettings && (
          <button
            type="button"
            className="btn-link-subtle"
            onClick={onOpenMutedSettings}
            data-testid="btn-home-usn-manage-muted"
          >
            管理冷却 / 静音列表
          </button>
        )}
      </div>
    );
  }

  return (
    <div
      className="usn-advisories-panel"
      role="region"
      aria-label="USN 增长联动治理建议"
      data-testid="home-usn-advisories-panel"
    >
      <div className="usn-advisories-head">
        <div className="usn-advisories-title">
          <TrendingUp size={13} aria-hidden="true" />
          <strong>
            USN 暴涨联动治理建议（{advisories.length} 条 · 只读预检绝不自动删）
          </strong>
          {suppressedSelf > 0 && (
            <span className="meta-chip">
              已自抑制本工具写入 {suppressedSelf} 项
            </span>
          )}
        </div>
        <div className="usn-advisories-head-right">
          {mutedCount > 0 && onOpenMutedSettings && (
            <button
              type="button"
              className="btn-link-subtle"
              onClick={onOpenMutedSettings}
              data-testid="btn-home-usn-manage-muted"
            >
              已静音 {mutedCount} 条路径 · 恢复
            </button>
          )}
        </div>
      </div>

      <div className="usn-advisories-list">
        {advisories.map((adv) => {
          const isBusy = busyKey === adv.advisory_id;
          const windowLabel =
            adv.window_kind === "ten_minutes" ? "10 分钟" : "1 小时";
          const recipeLabel = adv.suggested_recipe_kind
            ? RECIPE_LABELS[adv.suggested_recipe_kind] ??
              adv.suggested_recipe_kind
            : null;
          const canPreviewRecipe =
            adv.action_kind === "recipe" &&
            Boolean(adv.suggested_recipe_kind) &&
            Boolean(onPreviewRecipe);
          const canInspectExplorer =
            adv.follow_up_actions.includes("inspect_in_explorer") &&
            Boolean(onInspectInExplorer);

          return (
            <article
              key={adv.advisory_id}
              className={`usn-advisory-card ${adv.priority === "high" || adv.is_escalated ? "is-high-priority" : ""}`}
              data-testid={`home-usn-advisory-card-${adv.advisory_id}`}
            >
              <div className="usn-advisory-main">
                <div className="usn-advisory-top">
                  <strong className="usn-advisory-card-title">
                    {adv.title}
                  </strong>
                  <span className="meta-chip">
                    {MATCH_SOURCE_LABELS[adv.match_source] ?? adv.match_source}
                  </span>
                  {recipeLabel && (
                    <span
                      className="meta-chip usn-advisory-recipe-chip"
                      data-testid={`usn-adv-recipe-${adv.advisory_id}`}
                    >
                      推荐：{recipeLabel}
                    </span>
                  )}
                  {adv.is_escalated && (
                    <span
                      className="status-pill status-danger"
                      data-testid={`usn-adv-escalated-${adv.advisory_id}`}
                    >
                      <AlertTriangle size={11} aria-hidden="true" />
                      <span>
                        {formatEscalationReason(adv.escalation_reason)}
                      </span>
                    </span>
                  )}
                  <span className="delta-inline-up mono">
                    {windowLabel} {formatSignedDelta(adv.delta_bytes)}
                  </span>
                  <span className="detail-muted mono">
                    余 {formatBytes(adv.volume_free_bytes)}
                  </span>
                </div>

                <div
                  className="usn-advisory-path mono truncate"
                  title={adv.contributor_path}
                >
                  {adv.contributor_path}
                </div>

                <div className="usn-advisory-summary">{adv.summary}</div>

                <div className="usn-advisory-safety">
                  <ShieldCheck size={11} aria-hidden="true" />
                  <span>{adv.safety_note}</span>
                </div>
              </div>

              <div className="usn-advisory-actions">
                <div className="usn-advisory-primary-actions">
                  {canPreviewRecipe && (
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={isBusy}
                      onClick={() => onPreviewRecipe?.(adv)}
                      data-testid={`btn-usn-adv-preview-${adv.advisory_id}`}
                    >
                      <span>预检计划</span>
                      <ArrowRight size={12} aria-hidden="true" />
                    </button>
                  )}
                  {canInspectExplorer && !canPreviewRecipe && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={isBusy}
                      onClick={() => onInspectInExplorer?.(adv)}
                      data-testid={`btn-usn-adv-explore-${adv.advisory_id}`}
                    >
                      <FolderSearch size={12} aria-hidden="true" />
                      <span>只读探索</span>
                    </button>
                  )}
                </div>

                <div className="usn-advisory-cooldown-actions">
                  {onSnooze && (
                    <>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={isBusy}
                        onClick={() => onSnooze(adv, "6h")}
                        title="6 小时内静默同路径同方案建议（遇 ≥5 GiB 暴涨或低余量自动升级）"
                        data-testid={`btn-usn-adv-snooze-6h-${adv.advisory_id}`}
                      >
                        <Clock size={11} aria-hidden="true" />
                        <span>6h</span>
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={isBusy}
                        onClick={() => onSnooze(adv, "24h")}
                        title="24 小时内不再提醒此建议（默认冷却期）"
                        data-testid={`btn-usn-adv-snooze-24h-${adv.advisory_id}`}
                      >
                        {isBusy ? (
                          <Loader2
                            size={11}
                            className="spin"
                            aria-hidden="true"
                          />
                        ) : (
                          <Clock size={11} aria-hidden="true" />
                        )}
                        <span>稍后 24h</span>
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={isBusy}
                        onClick={() => onSnooze(adv, "7d")}
                        title="7 天内不再提醒此建议"
                        data-testid={`btn-usn-adv-snooze-7d-${adv.advisory_id}`}
                      >
                        <span>7 天</span>
                      </button>
                    </>
                  )}
                  {onMutePath && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={isBusy}
                      onClick={() => onMutePath(adv)}
                      title="永久静音此路径建议（可随时在设置页「自治定时治理与 CLI」恢复）"
                      data-testid={`btn-usn-adv-mute-${adv.advisory_id}`}
                    >
                      <BellOff size={11} aria-hidden="true" />
                      <span>静音路径</span>
                    </button>
                  )}
                </div>
              </div>
            </article>
          );
        })}
      </div>
    </div>
  );
}
