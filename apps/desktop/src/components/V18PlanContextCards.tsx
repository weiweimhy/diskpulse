import {
  AlertTriangle,
  Clock,
  Copy,
  FileCode2,
  History,
  Info,
  Link2,
  Lock,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { formatBytes } from "../services/format";
import type { ActionPlan, InspectorPlanLaunchRef } from "../types/ipc";

interface SharedProtectedOptionItem {
  path: string;
  conflicting_display_names?: string[];
  reason?: string;
}

function parseSharedProtectedList(
  raw: unknown,
): SharedProtectedOptionItem[] {
  if (!Array.isArray(raw)) return [];
  const out: SharedProtectedOptionItem[] = [];
  for (const item of raw) {
    if (
      item &&
      typeof item === "object" &&
      typeof (item as Record<string, unknown>).path === "string"
    ) {
      const rec = item as Record<string, unknown>;
      out.push({
        path: rec.path as string,
        conflicting_display_names: Array.isArray(rec.conflicting_display_names)
          ? rec.conflicting_display_names.filter(
              (n): n is string => typeof n === "string",
            )
          : undefined,
        reason: typeof rec.reason === "string" ? rec.reason : undefined,
      });
    }
  }
  return out;
}

export interface UninstallResiduePlanContextProps {
  launch: InspectorPlanLaunchRef;
  plan: ActionPlan | null;
}

export function UninstallResiduePlanContext({
  launch,
  plan,
}: UninstallResiduePlanContextProps) {
  const residueSteps = (plan?.steps ?? []).filter(
    (s) => s.kind === "reclaim_uninstall_residue",
  );
  const displayName =
    (typeof launch.options?.display_name === "string" &&
      launch.options.display_name) ||
    residueSteps[0]?.params_preview.display_name ||
    launch.title ||
    "目标软件";
  const verificationReason =
    typeof launch.options?.verification_reason === "string"
      ? launch.options.verification_reason
      : null;
  const sharedPaths = parseSharedProtectedList(
    launch.options?.protected_shared_paths,
  );
  const sharedCount =
    typeof launch.options?.protected_shared_count === "number"
      ? launch.options.protected_shared_count
      : sharedPaths.length;

  const manualReviewCount = residueSteps.filter(
    (s) =>
      s.params_preview.requires_manual_review === "true" ||
      s.params_preview.has_personal_documents === "true",
  ).length;
  const hasPersonalDocs = residueSteps.some(
    (s) => s.params_preview.has_personal_documents === "true",
  );

  return (
    <div
      className="plan-context-card"
      data-testid="plan-v18-uninstall-residue-card"
    >
      <div className="detail-panel-head">
        <span className="detail-panel-title">
          <History size={13} aria-hidden="true" />
          <span>官方卸载残留审查与共享厂商保护</span>
        </span>
        <span className="meta-chip is-safe">仅走诚实隔离区 · 禁直删</span>
      </div>

      <div className="plan-context-lines">
        <div className="plan-context-line">
          <ShieldCheck size={12} aria-hidden="true" color="var(--green)" />
          <span>
            已复验「<strong>{displayName}</strong>」完成官方卸载
            {verificationReason ? `（${verificationReason}）` : ""}，
            全部残留仅移入双模式诚实隔离区（7 天可一键原位恢复），严禁绕过隔离直删或激进清注册表。
          </span>
        </div>

        {/* Shared vendor / sibling software protection summary */}
        <div
          className="callout info callout-compact"
          role="note"
          data-testid="plan-uninstall-shared-vendor-protection"
        >
          <ShieldCheck size={13} aria-hidden="true" color="var(--accent)" />
          <div className="callout-body">
            <strong>同厂商共享目录保护：</strong>
            {sharedCount > 0 ? (
              <span>
                已自动交叉核验剩余在装软件并剥离保护{" "}
                <strong className="mono">{sharedCount}</strong>{" "}
                个共享父目录，绝不误删兄弟软件依赖。
              </span>
            ) : (
              <span>
                已完成全机仍在装软件反向交叉校验，任何被兄弟软件声明占用的共享父目录均已自动剥离保护。
              </span>
            )}
            {sharedPaths.length > 0 && (
              <div className="plan-v18-sublist">
                {sharedPaths.slice(0, 3).map((sp) => (
                  <div key={sp.path} className="plan-v18-subitem mono">
                    <span>{sp.path}</span>
                    {sp.conflicting_display_names &&
                      sp.conflicting_display_names.length > 0 && (
                        <span className="detail-muted">
                          （受保护于：{sp.conflicting_display_names.join("、")}）
                        </span>
                      )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {manualReviewCount > 0 && (
          <div
            className="callout warn callout-compact"
            role="note"
            data-testid="plan-uninstall-manual-review-notice"
          >
            <AlertTriangle size={13} aria-hidden="true" />
            <div className="callout-body">
              <strong>
                {manualReviewCount} 项配置或用户数据目录已默认取消勾选：
              </strong>
              <span>
                {hasPersonalDocs
                  ? "检测到包含个人文档或数据库文件，请核对路径确认无需保留后再手动勾选隔离。"
                  : "中置信配置目录默认不勾选，请按需核对后再纳入隔离计划。"}
              </span>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export interface DuplicateQuarantinePlanContextProps {
  launch: InspectorPlanLaunchRef;
  plan: ActionPlan | null;
}

export function DuplicateQuarantinePlanContext({
  launch,
  plan,
}: DuplicateQuarantinePlanContextProps) {
  const dupSteps = (plan?.steps ?? []).filter(
    (s) => s.kind === "quarantine_duplicates_verified",
  );

  // Deduplicate protected primary paths per duplicate group from authoritative backend params_preview.
  const primaryMap = new Map<
    string,
    { groupId: string; primaryPath: string; shaShort: string; copyCount: number }
  >();
  for (const step of dupSteps) {
    const groupId = step.params_preview.group_id ?? step.step_id;
    const primaryPath = step.params_preview.primary_path ?? "";
    const sha = step.params_preview.sha256 ?? "";
    const existing = primaryMap.get(groupId);
    if (existing) {
      existing.copyCount += 1;
    } else if (primaryPath) {
      primaryMap.set(groupId, {
        groupId,
        primaryPath,
        shaShort: sha.slice(0, 12),
        copyCount: 1,
      });
    }
  }
  const primaryGroups = Array.from(primaryMap.values());
  const hardlinkSkipped =
    typeof launch.options?.already_hardlinked_skipped === "number"
      ? launch.options.already_hardlinked_skipped
      : null;

  return (
    <div
      className="plan-context-card"
      data-testid="plan-v18-duplicate-quarantine-card"
    >
      <div className="detail-panel-head">
        <span className="detail-panel-title">
          <Copy size={13} aria-hidden="true" />
          <span>重复文件主本保护与诚实隔离摘要</span>
        </span>
        <span className="meta-chip is-safe">主本不灭铁律 · 禁硬链接合并</span>
      </div>

      <div className="plan-context-lines">
        <div
          className="callout info callout-compact"
          role="note"
          data-testid="plan-duplicate-primary-summary"
        >
          <Lock size={13} aria-hidden="true" color="var(--green)" />
          <div className="callout-body">
            <strong>
              主本保护摘要（已锁定{" "}
              <span className="mono">{primaryGroups.length}</span> 组保留主本 /
              待隔离 <span className="mono">{dupSteps.length}</span> 份副本）：
            </strong>
            <span>
              后端强制每组保留 ≥ 1 份存活主本，隔离每一份副本前均会实时复验主本仍存在且{" "}
              <code className="mono">SHA-256</code> 与大小未变化，不符即安全跳过。
            </span>
            {primaryGroups.length > 0 && (
              <div className="plan-v18-sublist">
                {primaryGroups.slice(0, 4).map((g) => (
                  <div key={g.groupId} className="plan-v18-subitem mono">
                    <span className="meta-chip duplicate-primary-badge">
                      保留主本
                    </span>{" "}
                    <span className="path-break">{g.primaryPath}</span>
                    {g.shaShort && (
                      <span className="detail-muted">
                        {" "}
                        ({g.shaShort}… · 隔离 {g.copyCount} 份)
                      </span>
                    )}
                  </div>
                ))}
                {primaryGroups.length > 4 && (
                  <div className="detail-muted">
                    其余 {primaryGroups.length - 4} 组保留主本已同样受后端锁保护
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        <div className="plan-context-line">
          <Link2 size={12} aria-hidden="true" color="var(--accent)" />
          <span>
            <strong>默认不做自动硬链接合并：</strong>
            所有选定副本仅通过双模式诚实隔离区可逆回收（7 天内可原位恢复），避免跨副本误改与 ACL 串味。
            {hardlinkSkipped !== null && hardlinkSkipped > 0 && (
              <>
                {" "}
                （发现阶段已跳过{" "}
                <strong className="mono">{hardlinkSkipped}</strong>{" "}
                项同 FRN 硬链接共享文件）
              </>
            )}
          </span>
        </div>
      </div>
    </div>
  );
}

export interface CustomPlaybookPlanContextProps {
  launch: InspectorPlanLaunchRef;
  plan: ActionPlan | null;
}

export function CustomPlaybookPlanContext({
  launch,
  plan,
}: CustomPlaybookPlanContextProps) {
  const playbookId =
    typeof launch.options?.playbook_id === "string"
      ? launch.options.playbook_id
      : plan?.steps.find((s) => s.params_preview.playbook_id)?.params_preview
          .playbook_id ?? null;

  const recipeSteps = (plan?.steps ?? []).filter(
    (s) => s.kind !== "settle_and_audit",
  );
  const distinctPlaybookStepIds = Array.from(
    new Set(
      recipeSteps
        .map((s) => s.params_preview.playbook_step_id)
        .filter((v): v is string => Boolean(v)),
    ),
  );

  return (
    <div
      className="plan-context-card"
      data-testid="plan-v18-custom-playbook-card"
    >
      <div className="detail-panel-head">
        <span className="detail-panel-title">
          <FileCode2 size={13} aria-hidden="true" />
          <span>自定义 YAML 剧本受控编译摘要</span>
        </span>
        {playbookId && (
          <span className="meta-chip mono" data-testid="plan-playbook-id-chip">
            {playbookId}
          </span>
        )}
      </div>

      <div className="plan-context-lines">
        <div className="plan-context-line">
          <ShieldCheck size={12} aria-hidden="true" color="var(--green)" />
          <span>
            已由封闭受控枚举编译为标准不可变 <code className="mono">ActionPlan</code>
            （零任意 Shell 命令、15 分钟 TTL、SHA-256 指纹防重放），完整继承确认门禁与强归因回执。
          </span>
        </div>
        <div className="plan-context-line mono">
          <span>
            编译步骤：{recipeSteps.length} 步
            {distinctPlaybookStepIds.length > 0 && (
              <> · 来源剧本段：{distinctPlaybookStepIds.join(" → ")}</>
            )}
          </span>
        </div>
        {plan?.plan_fingerprint && (
          <div className="plan-context-line mono detail-muted">
            <span>计划指纹：{plan.plan_fingerprint.slice(0, 20)}…</span>
          </div>
        )}
      </div>
    </div>
  );
}

export interface AutopilotScheduledRunPlanContextProps {
  launch: InspectorPlanLaunchRef;
  plan: ActionPlan | null;
}

export function AutopilotScheduledRunPlanContext({
  launch,
  plan,
}: AutopilotScheduledRunPlanContextProps) {
  const scheduleName =
    typeof launch.options?.schedule_name === "string"
      ? launch.options.schedule_name
      : launch.title ?? "受控定时治理策略";
  const mode =
    typeof launch.options?.mode === "string"
      ? launch.options.mode
      : "preflight_only";
  const maxReclaimBytes =
    typeof launch.options?.max_reclaim_bytes === "number"
      ? launch.options.max_reclaim_bytes
      : null;
  const maxItems =
    typeof launch.options?.max_items === "number"
      ? launch.options.max_items
      : null;
  const policyFingerprint =
    typeof launch.options?.policy_fingerprint === "string"
      ? launch.options.policy_fingerprint
      : plan?.plan_fingerprint ?? null;

  return (
    <div
      className="plan-context-card"
      data-testid="plan-v18-autopilot-run-card"
    >
      <div className="detail-panel-head">
        <span className="detail-panel-title">
          <Clock size={13} aria-hidden="true" />
          <span>受控定时自治治理边界摘要</span>
        </span>
        <span
          className={`meta-chip ${
            mode === "auto_execute" ? "dormant-chip-warn" : "is-safe"
          }`}
        >
          {mode === "auto_execute" ? "受控自动执行" : "仅预检模式"}
        </span>
      </div>

      <div className="plan-context-lines">
        <div className="plan-context-line">
          <ShieldAlert size={12} aria-hidden="true" color="var(--amber)" />
          <span>
            策略「<strong>{scheduleName}</strong>」仅在普通用户态受{" "}
            <code className="mono">autopilot.lock</code>{" "}
            独占文件锁与策略指纹校验保护运行；<code className="mono">DiskPulseSvc.exe</code>{" "}
            零自治写权限。
          </span>
        </div>
        {(maxReclaimBytes !== null || maxItems !== null) && (
          <div className="plan-context-line mono">
            <Info size={11} aria-hidden="true" />
            <span>
              单次熔断上限：
              {maxReclaimBytes !== null ? formatBytes(maxReclaimBytes) : "默认"}
              {maxItems !== null ? ` / 最多 ${maxItems} 项` : ""}
            </span>
          </div>
        )}
        {policyFingerprint && (
          <div className="plan-context-line mono detail-muted">
            <span>策略指纹：{policyFingerprint.slice(0, 20)}…</span>
          </div>
        )}
      </div>
    </div>
  );
}
