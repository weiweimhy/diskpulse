import {
  AlertTriangle,
  Archive,
  CloudOff,
  ExternalLink,
  FolderOutput,
  HardDrive,
  History,
  Info,
  Package,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
} from "lucide-react";
import { formatBytes, formatCount } from "../services/format";
import type {
  ConfigAdapterProbeItemDto,
  ConfigRelocationProbeReportDto,
  EnvMigrationMode,
  ImArchiveMediaCategory,
  ImColdMediaDiscoveryReportDto,
  InspectorPlanLaunchRef,
  KnownFolderId,
  KnownFolderProbeItemDto,
  KnownFolderRedirectMode,
  KnownFoldersProbeReportDto,
  MsixCapabilityStatus,
  MsixRelocationProbeDto,
  OneDriveCandidatesReportDto,
  VersionFamilyDiscoveryReportDto,
} from "../types/ipc";

export const ONEDRIVE_AGE_PRESETS = [0, 7, 14, 30, 90] as const;
export const IM_AGE_PRESETS = [30, 60, 90, 180, 365] as const;

export const KNOWN_FOLDER_LABELS: Record<KnownFolderId, string> = {
  downloads: "下载 (Downloads)",
  documents: "文档 (Documents)",
  desktop: "桌面 (Desktop)",
  pictures: "图片 (Pictures)",
  videos: "视频 (Videos)",
  music: "音乐 (Music)",
};

export const CONFIG_MIGRATION_MODE_OPTIONS: ReadonlyArray<{
  value: EnvMigrationMode;
  label: string;
  desc: string;
}> = [
  {
    value: "move_to_target",
    label: "迁移旧数据并切换配置（推荐）",
    desc: "复制旧数据并做 SHA-256 校验，切换配置与环境变量后清理旧目录，立即释放源盘",
  },
  {
    value: "copy_and_keep_source",
    label: "复制并切换配置（保留旧目录观察）",
    desc: "保留源盘旧数据副本作为观察期备份，源盘暂不立即释放",
  },
  {
    value: "redirect_only",
    label: "仅改道未来新写入（不动旧数据）",
    desc: "仅备份并改写配置/环境变量，后续新增数据落入目标盘，当前源盘释放 0 B",
  },
];

export const IM_CATEGORY_OPTIONS: ReadonlyArray<{
  value: ImArchiveMediaCategory;
  label: string;
  note: string;
}> = [
  { value: "video", label: "视频（Video）", note: "默认勾选，通常占比最大" },
  { value: "file", label: "接收文件（File）", note: "默认勾选，保留原目录层级" },
  {
    value: "image",
    label: "图片（Image / Pic）",
    note: "默认不勾（微信含 .dat 加密图，请按需勾选）",
  },
];

function formatMsixCapabilityBadge(status: MsixCapabilityStatus): {
  label: string;
  className: string;
} {
  switch (status) {
    case "ready_elevated_same_user":
      return { label: "Gate A · 同账号提权就绪", className: "is-available" };
    case "requires_same_user_elevation":
      return { label: "需同账号提权验证", className: "is-degraded" };
    case "blocked_cross_account_or_service":
      return { label: "Gate B · 跨账号/服务态阻断", className: "is-blocked" };
    case "blocked_by_unpackaged_identity":
      return { label: "Gate B · 便携无包身份受限", className: "is-blocked" };
  }
}

function formatMechanismLabel(mechanism: ConfigAdapterProbeItemDto["mechanism"]): string {
  switch (mechanism) {
    case "env_only":
      return "HKCU 环境变量改道";
    case "config_file_only":
      return "工具配置文件原子改写";
    case "env_and_config_file":
      return "环境变量 + 配置文件联合协调";
  }
}

export interface OneDrivePlanContextProps {
  probe: OneDriveCandidatesReportDto | null;
  minAgeDays: number;
  includePinned: boolean;
  executing: boolean;
  onChangeMinAgeDays: (days: number) => void;
  onChangeIncludePinned: (next: boolean) => void;
}

export function OneDrivePlanContext({
  probe,
  minAgeDays,
  includePinned,
  executing,
  onChangeMinAgeDays,
  onChangeIncludePinned,
}: OneDrivePlanContextProps) {
  return (
    <div
      className="plan-context-card"
      data-testid="plan-onedrive-probe-card"
    >
      <div className="detail-panel-head">
        <span className="detail-panel-title">
          <CloudOff size={13} aria-hidden="true" />
          <span>OneDrive 官方脱水探测（Cloud Filter）</span>
        </span>
        <span className="meta-chip is-quiet">普通权限 · IN_SYNC 硬门禁</span>
      </div>

      {probe ? (
        <div className="plan-context-lines">
          <div className="plan-context-line mono">
            <span>
              活跃同步根：{probe.active_roots_on_volume} 个 · 候选水合文件：
              {formatCount(probe.total_candidate_files)} 个（
              {formatBytes(probe.total_candidate_bytes)}）
            </span>
          </div>
          <div className="plan-context-line">
            <ShieldCheck size={12} aria-hidden="true" color="var(--green)" />
            <span>
              逐文件校验 <code className="mono">CF_PLACEHOLDER_STATE_IN_SYNC</code>
              ，未同步或上传中文件自动跳过，绝不删除云端副本。
            </span>
          </div>

          {(probe.pinned_files > 0 || includePinned) && (
            <div
              className="callout warn callout-compact"
              role="note"
              data-testid="plan-onedrive-pinned-notice"
            >
              <AlertTriangle size={13} aria-hidden="true" />
              <div className="callout-body">
                {includePinned ? (
                  <span>
                    已开启包含“始终保留在此设备上”固定文件（共{" "}
                    <strong className="mono">{probe.pinned_files}</strong> 个 /{" "}
                    <strong className="mono">{formatBytes(probe.pinned_bytes)}</strong>
                    ）：执行前必须勾选 <code className="mono">confirm_unpin_onedrive_files</code> 二次确认取消固定。
                  </span>
                ) : (
                  <span>
                    已默认保护{" "}
                    <strong className="mono">{probe.pinned_files}</strong> 个“始终保留在此设备上”的固定文件（
                    <strong className="mono">{formatBytes(probe.pinned_bytes)}</strong>
                    ，如需释放请在下方显式勾选并二次确认）。
                  </span>
                )}
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="detail-muted">
          将严格在普通用户权限下调用 Windows Cloud Filter 官方接口执行脱水。
        </div>
      )}

      <div
        className="plan-v17-controls"
        data-testid="plan-expert-onedrive-body"
      >
        <label className="param-row">
          <span className="param-label">冷文件未修改天数阈值：</span>
          <select
            aria-label="OneDrive 冷文件天数阈值"
            className="volume-select compact-select"
            value={minAgeDays}
            disabled={executing}
            onChange={(e) => onChangeMinAgeDays(Number(e.target.value))}
            data-testid="select-plan-onedrive-min-age"
          >
            {ONEDRIVE_AGE_PRESETS.map((d) => (
              <option key={d} value={d}>
                {d === 0 ? "0 天（包含近期水合文件）" : `至少 ${d} 天未修改`}
              </option>
            ))}
          </select>
        </label>

        <label className="check-row">
          <input
            type="checkbox"
            checked={includePinned}
            disabled={executing}
            onChange={(e) => onChangeIncludePinned(e.target.checked)}
            data-testid="chk-plan-onedrive-include-pinned"
          />
          <span>
            包含“始终保留在此设备上”的固定文件（需二次确认取消固定）
          </span>
        </label>
      </div>
    </div>
  );
}

export interface KnownFolderPlanContextProps {
  volume: string;
  probe: KnownFoldersProbeReportDto | null;
  selectedFolderId: KnownFolderId;
  selectedFolder: KnownFolderProbeItemDto | null;
  mode: KnownFolderRedirectMode;
  targetPath: string;
  dirty: boolean;
  executing: boolean;
  loading: boolean;
  onChangeFolderId: (id: KnownFolderId) => void;
  onChangeMode: (mode: KnownFolderRedirectMode) => void;
  onChangeTargetPath: (path: string) => void;
  onApplyRepreview: () => void;
  onSwitchToOneDriveDehydrate?: (launch: InspectorPlanLaunchRef) => void;
}

export function KnownFolderPlanContext({
  volume,
  probe,
  selectedFolderId,
  selectedFolder,
  mode,
  targetPath,
  dirty,
  executing,
  loading,
  onChangeFolderId,
  onChangeMode,
  onChangeTargetPath,
  onApplyRepreview,
  onSwitchToOneDriveDehydrate,
}: KnownFolderPlanContextProps) {
  const isKfmBlocked = Boolean(
    selectedFolder &&
      (selectedFolder.managed_by_onedrive ||
        selectedFolder.block_code === "known_folder_managed_by_onedrive"),
  );
  const isPolicyBlocked = Boolean(
    selectedFolder &&
      !isKfmBlocked &&
      !selectedFolder.can_redirect &&
      selectedFolder.block_code,
  );

  return (
    <div
      className="plan-context-card"
      data-testid="plan-known-folder-probe-card"
    >
      <div className="detail-panel-head">
        <span className="detail-panel-title">
          <FolderOutput size={13} aria-hidden="true" />
          <span>已知文件夹原生重定向（IKnownFolderManager）</span>
        </span>
        <span className="meta-chip is-quiet">普通权限 COM STA</span>
      </div>

      <div
        className="plan-v17-controls"
        data-testid="plan-expert-known-folder-body"
      >
        <label className="param-row">
          <span className="param-label">目标已知文件夹：</span>
          <select
            aria-label="目标已知文件夹"
            className="volume-select compact-select"
            value={selectedFolderId}
            disabled={executing}
            onChange={(e) => onChangeFolderId(e.target.value as KnownFolderId)}
            data-testid="select-plan-kf-folder"
          >
            {(probe?.folders.length
              ? probe.folders
              : (Object.keys(KNOWN_FOLDER_LABELS) as KnownFolderId[]).map(
                  (id) => ({
                    folder_id: id,
                    display_name: KNOWN_FOLDER_LABELS[id],
                    managed_by_onedrive: false,
                    can_redirect: true,
                    scanned_allocated_bytes: null,
                  }),
                )
            ).map((f) => (
              <option key={f.folder_id} value={f.folder_id}>
                {f.display_name}
                {f.managed_by_onedrive ? "（OneDrive KFM 托管）" : ""}
                {f.scanned_allocated_bytes != null
                  ? ` · ${formatBytes(f.scanned_allocated_bytes)}`
                  : ""}
              </option>
            ))}
          </select>
        </label>

        {selectedFolder?.current_path && (
          <div className="plan-context-line mono">
            <span>当前路径：{selectedFolder.current_path}</span>
          </div>
        )}

        {/* Hard OneDrive KFM Mutual-Exclusion Blocking Card */}
        {isKfmBlocked && selectedFolder && (
          <div
            className="callout danger callout-compact"
            role="alert"
            data-testid="plan-known-folder-kfm-blocked"
          >
            <ShieldAlert size={14} aria-hidden="true" />
            <div className="callout-body">
              <strong>OneDrive KFM 互斥阻断（严禁强行重定向）：</strong>
              <div>
                {selectedFolder.block_reason ??
                  "该文件夹正由 OneDrive 备份托管：请优先使用 OneDrive 官方脱水，或先在 OneDrive 设置中停止同步备份后再迁移。"}
              </div>
              {onSwitchToOneDriveDehydrate && (
                <div className="plan-inline-cta-row">
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() =>
                      onSwitchToOneDriveDehydrate({
                        recipe_kind: "onedrive_dehydrate",
                        volume,
                        target_path: selectedFolder.current_path ?? null,
                        title: `OneDrive 官方脱水 · ${selectedFolder.display_name}`,
                      })
                    }
                    data-testid="btn-kfm-switch-onedrive-dehydrate"
                  >
                    <CloudOff size={12} aria-hidden="true" />
                    <span>改为 OneDrive 官方脱水</span>
                  </button>
                </div>
              )}
            </div>
          </div>
        )}

        {isPolicyBlocked && selectedFolder && (
          <div
            className="callout warn callout-compact"
            role="alert"
            data-testid="plan-known-folder-policy-blocked"
          >
            <ShieldAlert size={14} aria-hidden="true" />
            <div className="callout-body">
              <strong>策略或权限限制：</strong>
              <span>
                {selectedFolder.block_reason ??
                  "Windows 组策略或文件夹能力不允许重定向当前目录。"}
              </span>
            </div>
          </div>
        )}

        {!isKfmBlocked && !isPolicyBlocked && (
          <>
            {selectedFolder?.requires_app_compat_confirmation && (
              <div className="drawer-warning-line">
                <Info size={12} aria-hidden="true" />
                <span>
                  {selectedFolder.display_name} 可能被部分软件硬编码引用，执行前需二次确认，迁移后支持一键回滚。
                </span>
              </div>
            )}

            <label className="param-row">
              <span className="param-label">迁移策略：</span>
              <select
                aria-label="已知文件夹迁移策略"
                className="volume-select compact-select"
                value={mode}
                disabled={executing}
                onChange={(e) =>
                  onChangeMode(e.target.value as KnownFolderRedirectMode)
                }
                data-testid="select-plan-kf-mode"
              >
                <option value="move_existing_data">
                  迁移旧数据并切换源头（推荐，SHA-256 校验后清源）
                </option>
                <option value="redirect_only">
                  仅改道未来新文件（不动旧数据，源盘实释 0 B）
                </option>
              </select>
            </label>

            <label className="param-row">
              <span className="param-label">
                目标专用子目录（严禁直接指向盘符根目录）：
              </span>
              <input
                type="text"
                className="text-input mono"
                value={targetPath}
                disabled={executing}
                onChange={(e) => onChangeTargetPath(e.target.value)}
                placeholder="例如 D:\UserData\Downloads"
                data-testid="input-plan-kf-target-path"
              />
            </label>

            <div className="plan-expert-actions">
              <button
                type="button"
                className="btn btn-sm"
                disabled={executing || loading || !targetPath.trim() || !dirty}
                onClick={onApplyRepreview}
                data-testid="btn-plan-kf-repreview"
              >
                <RefreshCw size={12} aria-hidden="true" />
                <span>应用并重新预检</span>
              </button>
              {dirty && (
                <span className="detail-muted">
                  目标或模式已变更，请重新预检以刷新计划指纹
                </span>
              )}
            </div>
          </>
        )}
      </div>
    </div>
  );
}

export interface ConfigRelocatePlanContextProps {
  probe: ConfigRelocationProbeReportDto | null;
  adapter: ConfigAdapterProbeItemDto | null;
  mode: EnvMigrationMode;
  targetPath: string;
  resolveConflicts: boolean;
  dirty: boolean;
  executing: boolean;
  loading: boolean;
  onChangeMode: (mode: EnvMigrationMode) => void;
  onChangeTargetPath: (path: string) => void;
  onChangeResolveConflicts: (next: boolean) => void;
  onApplyRepreview: () => void;
}

export function ConfigRelocatePlanContext({
  adapter,
  mode,
  targetPath,
  resolveConflicts,
  dirty,
  executing,
  loading,
  onChangeMode,
  onChangeTargetPath,
  onChangeResolveConflicts,
  onApplyRepreview,
}: ConfigRelocatePlanContextProps) {
  const isDowngraded = adapter?.availability === "downgraded_to_guide";

  return (
    <div
      className="plan-context-card"
      data-testid="plan-config-probe-card"
    >
      <div className="detail-panel-head">
        <span className="detail-panel-title">
          <SlidersHorizontal size={13} aria-hidden="true" />
          <span>
            配置感知迁移探测
            {adapter ? ` · ${adapter.display_name}` : ""}
          </span>
        </span>
        {adapter && (
          <span className="meta-chip mono">{adapter.adapter_id}</span>
        )}
      </div>

      {adapter && (
        <div className="plan-context-lines">
          <div className="plan-context-line">
            <span>改道机制：{formatMechanismLabel(adapter.mechanism)}</span>
            {adapter.primary_env_var && (
              <span className="meta-chip mono">{adapter.primary_env_var}</span>
            )}
          </div>
          {adapter.config_file_path && (
            <div className="plan-context-line mono">
              <span>配置文件：{adapter.config_file_path}</span>
            </div>
          )}
          {adapter.effective_current_path && (
            <div className="plan-context-line mono">
              <span>当前生效路径：{adapter.effective_current_path}</span>
            </div>
          )}
          {adapter.running_processes.length > 0 && (
            <div className="drawer-warning-line">
              <AlertTriangle size={12} aria-hidden="true" />
              <span>
                检测到相关进程运行中：
                {adapter.running_processes
                  .map((p) => `${p.exe_name} (PID ${p.pid})`)
                  .join("、")}
                ，建议先关闭后再执行迁移。
              </span>
            </div>
          )}

          {/* High-Precedence Configuration Conflict Alert */}
          {adapter.conflicts.length > 0 && (
            <div
              className="callout warn callout-compact"
              role="status"
              data-testid="plan-config-conflicts-card"
            >
              <AlertTriangle size={13} aria-hidden="true" />
              <div className="callout-body">
                <strong>
                  检测到 {adapter.conflicts.length} 项配置优先级冲突：
                </strong>
                {adapter.conflicts.map((c, idx) => (
                  <div key={idx} className="plan-conflict-item">
                    <span className="mono">[{c.source_label}]</span>{" "}
                    <span>{c.message}</span>
                    {c.current_value && (
                      <span className="mono detail-muted">
                        （当前值：{c.current_value}）
                      </span>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Schema Drift / Downgraded to Read-Only Guide */}
          {isDowngraded && (
            <div
              className="callout danger callout-compact"
              role="alert"
              data-testid="plan-config-downgraded-card"
            >
              <ShieldAlert size={14} aria-hidden="true" />
              <div className="callout-body">
                <strong>配置结构校验未通过，已自动降级为只读指引：</strong>
                <div>
                  {adapter.downgrade_reason ??
                    "配置文件格式或键名与已知 Schema 不一致，为防损坏配置已拒绝自动写入。"}
                </div>
                <div className="detail-muted">人工指引：{adapter.manual_guide}</div>
              </div>
            </div>
          )}

          {adapter.advisories.map((adv, idx) => (
            <div key={idx} className="plan-context-line">
              <Info size={11} aria-hidden="true" />
              <span>{adv}</span>
            </div>
          ))}
        </div>
      )}

      {!isDowngraded && (
        <div
          className="plan-v17-controls"
          data-testid="plan-expert-config-body"
        >
          <label className="param-row">
            <span className="param-label">迁移与改道模式：</span>
            <select
              aria-label="配置感知迁移模式"
              className="volume-select compact-select"
              value={mode}
              disabled={executing}
              onChange={(e) => onChangeMode(e.target.value as EnvMigrationMode)}
              data-testid="select-plan-config-mode"
            >
              {CONFIG_MIGRATION_MODE_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </label>
          <div className="detail-muted">
            {CONFIG_MIGRATION_MODE_OPTIONS.find((o) => o.value === mode)?.desc}
          </div>

          <label className="param-row">
            <span className="param-label">目标迁移路径：</span>
            <input
              type="text"
              className="text-input mono"
              value={targetPath}
              disabled={executing}
              onChange={(e) => onChangeTargetPath(e.target.value)}
              placeholder="例如 D:\AIModels\Ollama（留空按首选数据盘自动生成）"
              data-testid="input-plan-config-target-path"
            />
          </label>

          <label className="check-row">
            <input
              type="checkbox"
              checked={resolveConflicts}
              disabled={executing}
              onChange={(e) => onChangeResolveConflicts(e.target.checked)}
              data-testid="chk-plan-config-resolve-conflicts"
            />
            <span>
              自动协调高优先级配置文件冲突，并在修改前生成 SHA-256 备份支持一键回滚
            </span>
          </label>

          <div className="plan-expert-actions">
            <button
              type="button"
              className="btn btn-sm"
              disabled={executing || loading || !dirty}
              onClick={onApplyRepreview}
              data-testid="btn-plan-config-repreview"
            >
              <RefreshCw size={12} aria-hidden="true" />
              <span>应用并重新预检</span>
            </button>
            {dirty && (
              <span className="detail-muted">
                参数已修改，请重新预检以刷新计划指纹
              </span>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export interface ImColdMediaPlanContextProps {
  probe: ImColdMediaDiscoveryReportDto | null;
  minAgeDays: number;
  selectedCategories: ImArchiveMediaCategory[];
  selectedMonths: string[];
  targetDrive: string;
  dirty: boolean;
  executing: boolean;
  loading: boolean;
  onChangeMinAgeDays: (days: number) => void;
  onToggleCategory: (cat: ImArchiveMediaCategory) => void;
  onToggleMonth: (monthYm: string) => void;
  onChangeTargetDrive: (drive: string) => void;
  onApplyRepreview: () => void;
}

export function ImColdMediaPlanContext({
  probe,
  minAgeDays,
  selectedCategories,
  selectedMonths,
  targetDrive,
  dirty,
  executing,
  loading,
  onChangeMinAgeDays,
  onToggleCategory,
  onToggleMonth,
  onChangeTargetDrive,
  onApplyRepreview,
}: ImColdMediaPlanContextProps) {
  const uniqueMonths = Array.from(
    new Set(
      (probe?.accounts ?? []).flatMap((a) =>
        a.month_buckets.map((b) => b.month_ym),
      ),
    ),
  ).sort();

  const runningProcs = (probe?.accounts ?? []).flatMap(
    (a) => a.running_processes,
  );

  return (
    <div
      className="plan-context-card"
      data-testid="plan-im-probe-card"
    >
      <div className="detail-panel-head">
        <span className="detail-panel-title">
          <Archive size={13} aria-hidden="true" />
          <span>微信 / QQ 冷媒体跨盘归档探测</span>
        </span>
        <span className="meta-chip is-quiet">聊天数据库绝对禁区</span>
      </div>

      {probe && (
        <div className="plan-context-lines">
          <div className="plan-context-line mono">
            <span>
              已探测账号：{probe.total_accounts} 个 · 候选冷媒体：
              {formatCount(probe.total_candidate_files)} 文件（
              {formatBytes(probe.total_physical_bytes)}）
            </span>
          </div>
          <div className="plan-context-line">
            <ShieldCheck size={12} aria-hidden="true" color="var(--green)" />
            <span>
              硬排除 <code className="mono">Msg*.db / db_storage / nt_db</code>{" "}
              与配置目录；逐文件 SHA-256 校验后落盘 SQLite + 独立{" "}
              <code className="mono">manifest.json</code> 恢复索引。
            </span>
          </div>
          {runningProcs.length > 0 && (
            <div className="drawer-warning-line">
              <AlertTriangle size={12} aria-hidden="true" />
              <span>
                检测到客户端正在运行：
                {runningProcs
                  .map((p) => `${p.exe_name} (PID ${p.pid})`)
                  .join("、")}
                ，请先关闭客户端后再归档。
              </span>
            </div>
          )}
        </div>
      )}

      <div
        className="plan-v17-controls"
        data-testid="plan-expert-im-body"
      >
        <div className="plan-expert-grid">
          <label className="param-row">
            <span className="param-label">冷媒体最小天龄：</span>
            <select
              aria-label="冷媒体最小天龄"
              className="volume-select compact-select"
              value={minAgeDays}
              disabled={executing}
              onChange={(e) => onChangeMinAgeDays(Number(e.target.value))}
              data-testid="select-plan-im-min-age"
            >
              {IM_AGE_PRESETS.map((d) => (
                <option key={d} value={d}>
                  {d} 天前及更早
                </option>
              ))}
            </select>
          </label>

          {probe && probe.available_target_drives.length > 0 && (
            <label className="param-row">
              <span className="param-label">跨盘归档目标盘：</span>
              <select
                aria-label="跨盘归档目标盘"
                className="volume-select compact-select"
                value={targetDrive}
                disabled={executing}
                onChange={(e) => onChangeTargetDrive(e.target.value)}
                data-testid="select-plan-im-target-drive"
              >
                {probe.available_target_drives.map((d) => (
                  <option key={d.volume} value={d.volume}>
                    {d.volume} {d.label ? `(${d.label})` : ""} · 剩{" "}
                    {formatBytes(d.free_bytes)}
                  </option>
                ))}
              </select>
            </label>
          )}
        </div>

        <div className="param-row">
          <span className="param-label">媒体白名单分类（至少选 1 项）：</span>
          <div className="plan-chip-checks">
            {IM_CATEGORY_OPTIONS.map((opt) => {
              const checked = selectedCategories.includes(opt.value);
              return (
                <label
                  key={opt.value}
                  className="check-row"
                  title={opt.note}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    disabled={
                      executing ||
                      (checked && selectedCategories.length <= 1)
                    }
                    onChange={() => onToggleCategory(opt.value)}
                    data-testid={`chk-plan-im-cat-${opt.value}`}
                  />
                  <span>{opt.label}</span>
                </label>
              );
            })}
          </div>
        </div>

        {uniqueMonths.length > 0 && (
          <div className="param-row">
            <span className="param-label">
              按月份筛选（留空默认归档全部符合天龄月份）：
            </span>
            <div className="plan-month-chips">
              {uniqueMonths.map((ym) => {
                const checked = selectedMonths.includes(ym);
                return (
                  <label
                    key={ym}
                    className={`plan-month-chip ${checked ? "is-selected" : ""}`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={executing}
                      onChange={() => onToggleMonth(ym)}
                      data-testid={`chk-plan-im-month-${ym}`}
                    />
                    <span className="mono">{ym}</span>
                  </label>
                );
              })}
            </div>
          </div>
        )}

        <div className="plan-expert-actions">
          <button
            type="button"
            className="btn btn-sm"
            disabled={
              executing || loading || !dirty || selectedCategories.length === 0
            }
            onClick={onApplyRepreview}
            data-testid="btn-plan-im-repreview"
          >
            <RefreshCw size={12} aria-hidden="true" />
            <span>应用筛选并重新预检</span>
          </button>
          {dirty && (
            <span className="detail-muted">
              筛选条件已调整，请重新预检以刷新计划指纹
            </span>
          )}
        </div>
      </div>
    </div>
  );
}

export interface VersionFamilyPlanContextProps {
  probe: VersionFamilyDiscoveryReportDto | null;
}

export function VersionFamilyPlanContext({
  probe,
}: VersionFamilyPlanContextProps) {
  const protectedMembers = (probe?.families ?? []).flatMap((fam) =>
    fam.members
      .filter((m) => m.disposition === "protected_active")
      .map((m) => ({
        familyName: fam.display_name,
        version: m.version_label,
        reasons: m.protection_reasons,
      })),
  );

  return (
    <div
      className="plan-context-card"
      data-testid="plan-version-family-probe-card"
    >
      <div className="detail-panel-head">
        <span className="detail-panel-title">
          <History size={13} aria-hidden="true" />
          <span>多版本家族旧版本探测（仅隔离区处置）</span>
        </span>
        <span className="meta-chip is-quiet">活跃版本硬保护</span>
      </div>

      {probe ? (
        <div className="plan-context-lines">
          <div className="plan-context-line mono">
            <span>
              识别多版本家族：{probe.families.length} 组 · 候选旧版本总计：
              {formatBytes(probe.total_reclaimable_bytes)}
            </span>
          </div>
          <div className="plan-context-line">
            <ShieldCheck size={12} aria-hidden="true" color="var(--green)" />
            <span>
              唯一版本、正在运行版本及最高语义版本已强制锁定为{" "}
              <code className="mono">ProtectedActive</code>，旧版本仅移入双模式诚实隔离区，永不直删。
            </span>
          </div>
          {protectedMembers.length > 0 && (
            <div className="plan-entity-chips">
              {protectedMembers.slice(0, 6).map((pm, idx) => (
                <span
                  key={`${pm.familyName}-${pm.version}-${idx}`}
                  className="meta-chip"
                  title={pm.reasons.join("；")}
                >
                  已保护：{pm.familyName} {pm.version}
                </span>
              ))}
            </div>
          )}
        </div>
      ) : (
        <div className="detail-muted">
          将仅针对已扫描卷中的多版本历史旧目录生成隔离区清理计划。
        </div>
      )}
    </div>
  );
}

export interface MsixPlanContextProps {
  probe: MsixRelocationProbeDto | null;
  selectedPackageFullName: string;
  selectedTargetVolume: string;
  probingElevated: boolean;
  dirty: boolean;
  executing: boolean;
  loading: boolean;
  onChangePackage: (pkgFullName: string) => void;
  onChangeTargetVolume: (vol: string) => void;
  onProbeWithElevation: () => void;
  onApplyRepreview: () => void;
  onOpenWindowsAppsSettings: () => void;
}

export function MsixPlanContext({
  probe,
  selectedPackageFullName,
  selectedTargetVolume,
  probingElevated,
  dirty,
  executing,
  loading,
  onChangePackage,
  onChangeTargetVolume,
  onProbeWithElevation,
  onApplyRepreview,
  onOpenWindowsAppsSettings,
}: MsixPlanContextProps) {
  if (!probe) {
    return (
      <div
        className="plan-context-card"
        data-testid="plan-msix-probe-card"
      >
        <div className="detail-panel-head">
          <span className="detail-panel-title">
            <Package size={13} aria-hidden="true" />
            <span>MSIX 便携可行性双门禁探测</span>
          </span>
        </div>
        <div className="detail-muted">正在探测 MSIX 包卷与可移动第三方应用…</div>
      </div>
    );
  }

  const badge = formatMsixCapabilityBadge(probe.capability_status);
  const isGateAReady =
    probe.capability_status === "ready_elevated_same_user" &&
    probe.can_execute_native_move;
  const needsSameUserElevation =
    probe.capability_status === "requires_same_user_elevation";
  const targetVolumes = probe.volumes.filter(
    (v) => v.is_ntfs_local_fixed && !v.is_offline && !v.is_system_volume,
  );
  const selectedVolInfo = targetVolumes.find(
    (v) => v.volume_letter.toUpperCase() === selectedTargetVolume.toUpperCase(),
  );

  return (
    <div
      className="plan-context-card"
      data-testid="plan-msix-probe-card"
    >
      <div className="detail-panel-head">
        <span className="detail-panel-title">
          <Package size={13} aria-hidden="true" />
          <span>MSIX 原生包卷移动（双门禁可行性）</span>
        </span>
        <span
          className={`meta-chip adapter-status-pill ${badge.className}`}
          data-testid="plan-msix-capability-status"
        >
          {badge.label}
        </span>
      </div>

      <div className="plan-context-lines">
        <div className="plan-context-line">{probe.capability_reason}</div>
        <div className="plan-context-line mono">
          <span>
            可移动第三方应用：{probe.movable_packages.length} 个（已安全过滤系统/收件箱/框架包{" "}
            {probe.filtered_out_count} 个）
          </span>
        </div>
      </div>

      {isGateAReady ? (
        <div
          className="plan-v17-controls"
          data-testid="plan-expert-msix-body"
        >
          {probe.movable_packages.length > 0 && (
            <label className="param-row">
              <span className="param-label">选择可移动 MSIX 应用：</span>
              <select
                aria-label="选择可移动 MSIX 应用"
                className="volume-select compact-select"
                value={selectedPackageFullName}
                disabled={executing}
                onChange={(e) => onChangePackage(e.target.value)}
                data-testid="select-plan-msix-package"
              >
                {probe.movable_packages.map((pkg) => (
                  <option
                    key={pkg.package_full_name}
                    value={pkg.package_full_name}
                  >
                    {pkg.display_name}（{pkg.current_volume ?? "C:"} ·{" "}
                    {formatBytes(pkg.estimated_bytes)}）
                  </option>
                ))}
              </select>
            </label>
          )}

          {targetVolumes.length > 0 && (
            <label className="param-row">
              <span className="param-label">目标 NTFS 卷：</span>
              <select
                aria-label="MSIX 目标 NTFS 卷"
                className="volume-select compact-select"
                value={selectedTargetVolume}
                disabled={executing}
                onChange={(e) => onChangeTargetVolume(e.target.value)}
                data-testid="select-plan-msix-target-volume"
              >
                {targetVolumes.map((v) => (
                  <option key={v.volume_letter} value={v.volume_letter}>
                    {v.volume_letter}
                    {v.is_registered_package_volume
                      ? "（已注册包卷）"
                      : "（未注册包卷 · 需二次确认初始化）"}
                    {v.free_bytes != null
                      ? ` · 剩 ${formatBytes(v.free_bytes)}`
                      : ""}
                  </option>
                ))}
              </select>
            </label>
          )}

          {selectedVolInfo && !selectedVolInfo.is_registered_package_volume && (
            <div className="drawer-warning-line">
              <Info size={12} aria-hidden="true" />
              <span>
                目标卷 {selectedVolInfo.volume_letter} 尚未注册为 PackageVolume，计划将先要求独立确认{" "}
                <code className="mono">confirm_add_msix_package_volume</code>。
              </span>
            </div>
          )}

          <div className="plan-expert-actions">
            <button
              type="button"
              className="btn btn-sm"
              disabled={
                executing ||
                loading ||
                !dirty ||
                !selectedPackageFullName ||
                !selectedTargetVolume
              }
              onClick={onApplyRepreview}
              data-testid="btn-plan-msix-repreview"
            >
              <RefreshCw size={12} aria-hidden="true" />
              <span>生成 MSIX 迁移计划</span>
            </button>
          </div>
        </div>
      ) : (
        <div
          className="callout warn callout-compact"
          role="note"
          data-testid="plan-msix-gate-b-fallback"
        >
          <ShieldAlert size={14} aria-hidden="true" />
          <div className="callout-body">
            <strong>
              {needsSameUserElevation
                ? "需同账号提权验证后才可执行 Gate A 试点："
                : "Gate B 诚实降级（绝不破坏 WindowsApps 黑名单）："}
            </strong>
            <div>{probe.fallback_guidance}</div>

            {probe.movable_packages.length > 0 && (
              <div className="plan-msix-list mono">
                {probe.movable_packages.slice(0, 5).map((pkg) => (
                  <div key={pkg.package_full_name} className="plan-msix-row">
                    <span className="truncate">{pkg.display_name}</span>
                    <span>
                      {pkg.current_volume ?? "C:"} ·{" "}
                      {formatBytes(pkg.estimated_bytes)}
                    </span>
                  </div>
                ))}
              </div>
            )}

            {targetVolumes.length > 0 && (
              <div className="plan-context-line mono">
                <HardDrive size={11} aria-hidden="true" />
                <span>
                  可选目标盘：
                  {targetVolumes
                    .map(
                      (v) =>
                        `${v.volume_letter}（剩 ${v.free_bytes != null ? formatBytes(v.free_bytes) : "未知"}）`,
                    )
                    .join(" · ")}
                </span>
              </div>
            )}

            <div className="plan-inline-cta-row">
              {needsSameUserElevation && (
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={probingElevated || executing}
                  onClick={onProbeWithElevation}
                  data-testid="btn-msix-probe-elevated"
                >
                  <ShieldCheck size={12} aria-hidden="true" />
                  <span>
                    {probingElevated ? "正在提权验证…" : "同账号提权验证"}
                  </span>
                </button>
              )}
              <button
                type="button"
                className="btn btn-sm"
                onClick={onOpenWindowsAppsSettings}
                data-testid="btn-msix-open-windows-settings"
              >
                <ExternalLink size={12} aria-hidden="true" />
                <span>打开系统「应用和功能」手动移动</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
