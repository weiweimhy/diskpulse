import {
  AlertTriangle,
  BellOff,
  CalendarClock,
  Check,
  CheckCircle2,
  ClipboardCopy,
  Edit3,
  Loader2,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { getDesktopBridge, normalizeCommandError } from "../services/bridge";
import { formatBytes, formatTimestamp } from "../services/format";
import type {
  AutopilotRunExecutionDto,
  AutopilotScheduleItemDto,
  AutopilotScheduleKind,
  AutopilotScheduleListDto,
  AutopilotScheduleMode,
  UserPlaybookEntryDto,
  UsnAdvisoryCooldownItemDto,
  UsnGovernanceAdvisoryListDto,
  VolumeDriveInfo,
} from "../types/ipc";

const MIB = 1024 * 1024;

const SCHEDULE_KIND_OPTIONS: ReadonlyArray<{
  value: AutopilotScheduleKind;
  label: string;
  desc: string;
  allowsAutoExecute: boolean;
}> = [
  {
    value: "safe_cache",
    label: "安全缓存（跨盘隔离）",
    desc: "已验证 🟢 可重建缓存，仅跨盘可逆隔离（单盘自动降级仅预检）",
    allowsAutoExecute: true,
  },
  {
    value: "dormant_high_conf",
    label: "高置信休眠构建产物（≥60 天）",
    desc: "仅限高置信且休眠 ≥60 天的构建产物，仅跨盘可逆隔离",
    allowsAutoExecute: true,
  },
  {
    value: "onedrive_dehydrate",
    label: "OneDrive 官方脱水（≥30 天非固定）",
    desc: "仅限 ≥30 天未固定且 IN_SYNC 的云同步文件官方脱水",
    allowsAutoExecute: true,
  },
  {
    value: "playbook_preflight",
    label: "自定义剧本只读预检",
    desc: "按指定 YAML 剧本生成定时预检报告，硬锁定仅预检零变更",
    allowsAutoExecute: false,
  },
];

function validateInt(
  raw: string,
  min: number,
  max: number,
  label: string,
  unit: string,
): { value: number | null; error: string | null } {
  const trimmed = raw.trim();
  if (!trimmed || !/^\d+$/.test(trimmed)) {
    return {
      value: null,
      error: `${label}须为 ${min}–${max} 之间的整数（${unit}）`,
    };
  }
  const n = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(n) || n < min || n > max) {
    return { value: null, error: `${label}须在 ${min}–${max} ${unit}范围内` };
  }
  return { value: n, error: null };
}

export interface AutopilotSettingsSectionProps {
  selectedVolume: string;
  volumes: VolumeDriveInfo[];
  playbooks?: UserPlaybookEntryDto[];
  onNotice?: (tone: "info" | "danger", message: string) => void;
  onUsnAdvisoriesChanged?: () => void;
  onAutopilotMutated?: () => void;
  onDraftDirtyChange?: (dirty: boolean) => void;
}

export function AutopilotSettingsSection({
  selectedVolume,
  volumes,
  playbooks = [],
  onNotice,
  onUsnAdvisoriesChanged,
  onAutopilotMutated,
  onDraftDirtyChange,
}: AutopilotSettingsSectionProps) {
  const [scheduleList, setScheduleList] =
    useState<AutopilotScheduleListDto | null>(null);
  const [loadingSchedules, setLoadingSchedules] = useState(false);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [sectionNotice, setSectionNotice] = useState<{
    tone: "ok" | "warn" | "danger";
    text: string;
  } | null>(null);
  const [lastExecution, setLastExecution] =
    useState<AutopilotRunExecutionDto | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  // USN muted / cooldown list
  const [advisoryInfo, setAdvisoryInfo] =
    useState<UsnGovernanceAdvisoryListDto | null>(null);
  const [loadingMuted, setLoadingMuted] = useState(false);

  // Create / Edit schedule form state
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [draftName, setDraftName] = useState("每日安全缓存预检");
  const [draftVolume, setDraftVolume] = useState(selectedVolume || "C:");
  const [draftKind, setDraftKind] =
    useState<AutopilotScheduleKind>("safe_cache");
  const [draftPlaybookId, setDraftPlaybookId] = useState("");
  const [draftMode, setDraftMode] =
    useState<AutopilotScheduleMode>("preflight_only");
  const [draftConfirmAutoExecute, setDraftConfirmAutoExecute] = useState(false);
  const [draftEnabled, setDraftEnabled] = useState(true);
  const [draftIntervalHoursText, setDraftIntervalHoursText] = useState("24");
  const [draftMaxReclaimMbText, setDraftMaxReclaimMbText] = useState("5120");
  const [draftMaxItemsText, setDraftMaxItemsText] = useState("50");
  const [draftMinDormantDaysText, setDraftMinDormantDaysText] = useState("60");
  const [draftMinAgeDaysText, setDraftMinAgeDaysText] = useState("30");

  // Pending inline confirmation for manual auto_execute run
  const [pendingApplyScheduleId, setPendingApplyScheduleId] = useState<
    string | null
  >(null);

  useEffect(() => {
    onDraftDirtyChange?.(editorOpen);
  }, [editorOpen, onDraftDirtyChange]);

  useEffect(() => {
    return () => {
      onDraftDirtyChange?.(false);
    };
  }, [onDraftDirtyChange]);

  const loadSchedules = useCallback(async () => {
    const bridge = getDesktopBridge();
    if (typeof bridge.listAutopilotSchedules !== "function") return;
    setLoadingSchedules(true);
    setPendingApplyScheduleId(null);
    try {
      const res = await bridge.listAutopilotSchedules({});
      setScheduleList(res);
    } catch (err: unknown) {
      setSectionNotice({
        tone: "danger",
        text: `加载自治定时策略失败：${normalizeCommandError(err).message}`,
      });
    } finally {
      setLoadingSchedules(false);
    }
  }, []);

  const loadMutedPaths = useCallback(async () => {
    const bridge = getDesktopBridge();
    if (typeof bridge.listUsnGovernanceAdvisories !== "function") return;
    setLoadingMuted(true);
    try {
      const res = await bridge.listUsnGovernanceAdvisories({
        volume: null,
        include_cooldowns: true,
      });
      setAdvisoryInfo(res);
    } catch {
      // Non-fatal muted path load miss
    } finally {
      setLoadingMuted(false);
    }
  }, []);

  useEffect(() => {
    void loadSchedules();
    void loadMutedPaths();
  }, [loadMutedPaths, loadSchedules]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const fixedVolumes = useMemo(() => {
    const fixed = volumes.filter(
      (v) => v.drive_type.toLowerCase() === "fixed",
    );
    return fixed.length > 0 ? fixed : volumes;
  }, [volumes]);

  const handleCopyText = useCallback(
    (key: string, text: string, label: string) => {
      const write = navigator.clipboard?.writeText?.(text);
      if (!write) {
        setSectionNotice({
          tone: "warn",
          text: `当前环境无法写入剪贴板，请手动复制${label}。`,
        });
        return;
      }
      void write
        .then(() => {
          setCopiedKey(key);
          onNotice?.("info", `已复制${label}`);
          if (copyTimerRef.current !== null) {
            window.clearTimeout(copyTimerRef.current);
          }
          copyTimerRef.current = window.setTimeout(() => {
            setCopiedKey(null);
          }, 2200);
        })
        .catch(() => {
          setSectionNotice({
            tone: "warn",
            text: `写入剪贴板失败，请手动复制${label}。`,
          });
        });
    },
    [onNotice],
  );

  const openCreateEditor = () => {
    setPendingApplyScheduleId(null);
    setEditingId(null);
    setDraftName("每日安全缓存预检");
    setDraftVolume(selectedVolume || "C:");
    setDraftKind("safe_cache");
    setDraftPlaybookId(playbooks[0]?.id ?? "");
    setDraftMode("preflight_only");
    setDraftConfirmAutoExecute(false);
    setDraftEnabled(true);
    setDraftIntervalHoursText("24");
    setDraftMaxReclaimMbText("5120");
    setDraftMaxItemsText("50");
    setDraftMinDormantDaysText("60");
    setDraftMinAgeDaysText("30");
    setSectionNotice(null);
    setEditorOpen(true);
  };

  const openEditEditor = (item: AutopilotScheduleItemDto) => {
    setPendingApplyScheduleId(null);
    setEditingId(item.schedule_id);
    setDraftName(item.name);
    setDraftVolume(item.volume);
    setDraftKind(item.schedule_kind);
    setDraftPlaybookId(item.playbook_id ?? playbooks[0]?.id ?? "");
    setDraftMode(item.mode);
    // P1-4: Always require fresh explicit confirmation when editing an auto_execute schedule
    // so widening volume/kind/limits can never silently reuse stale confirmation or auto-re-register OS task.
    setDraftConfirmAutoExecute(false);
    setDraftEnabled(item.enabled);
    setDraftIntervalHoursText(String(item.interval_hours));
    setDraftMaxReclaimMbText(
      String(Math.max(256, Math.round(item.max_reclaim_bytes / MIB))),
    );
    setDraftMaxItemsText(String(item.max_items));
    setDraftMinDormantDaysText(String(item.config?.min_dormant_days ?? 60));
    setDraftMinAgeDaysText(String(item.config?.min_age_days ?? 30));
    setSectionNotice(null);
    setEditorOpen(true);
  };

  // Inline validation (no silent clamping)
  const intervalCheck = useMemo(
    () => validateInt(draftIntervalHoursText, 6, 720, "运行间隔", "小时"),
    [draftIntervalHoursText],
  );
  const maxReclaimCheck = useMemo(
    () =>
      validateInt(draftMaxReclaimMbText, 256, 51200, "单次熔断体积上限", "MB"),
    [draftMaxReclaimMbText],
  );
  const maxItemsCheck = useMemo(
    () => validateInt(draftMaxItemsText, 1, 500, "单次熔断条目上限", "项"),
    [draftMaxItemsText],
  );
  const dormantDaysCheck = useMemo(() => {
    if (draftKind !== "dormant_high_conf") {
      return { value: 60, error: null };
    }
    return validateInt(draftMinDormantDaysText, 60, 3650, "最小休眠天数", "天");
  }, [draftKind, draftMinDormantDaysText]);
  const ageDaysCheck = useMemo(() => {
    if (draftKind !== "onedrive_dehydrate") {
      return { value: 30, error: null };
    }
    return validateInt(draftMinAgeDaysText, 30, 3650, "冷文件天数门槛", "天");
  }, [draftKind, draftMinAgeDaysText]);

  const nameError = !draftName.trim() ? "策略名称不能为空" : null;
  const playbookError =
    draftKind === "playbook_preflight" && !draftPlaybookId.trim()
      ? "请先在下方「自定义治理剧本」创建剧本，再绑定定时预检"
      : null;
  const autoExecuteConfirmError =
    draftMode === "auto_execute" && !draftConfirmAutoExecute
      ? "开启受控自动执行前必须勾选确认白名单与熔断边界"
      : null;

  const hasEditorValidationError = Boolean(
    nameError ||
      playbookError ||
      autoExecuteConfirmError ||
      intervalCheck.error ||
      maxReclaimCheck.error ||
      maxItemsCheck.error ||
      dormantDaysCheck.error ||
      ageDaysCheck.error,
  );

  const handleSaveSchedule = async () => {
    if (
      hasEditorValidationError ||
      intervalCheck.value === null ||
      maxReclaimCheck.value === null ||
      maxItemsCheck.value === null
    ) {
      return;
    }
    const bridge = getDesktopBridge();
    if (typeof bridge.saveAutopilotSchedule !== "function") return;
    setBusyKey("save");
    setSectionNotice(null);
    setPendingApplyScheduleId(null);
    try {
      const config =
        draftKind === "dormant_high_conf"
          ? { min_dormant_days: dormantDaysCheck.value ?? 60 }
          : draftKind === "onedrive_dehydrate"
            ? {
                min_age_days: ageDaysCheck.value ?? 30,
                include_pinned: false,
              }
            : {};
      const effectiveMode: AutopilotScheduleMode =
        draftKind === "playbook_preflight" ? "preflight_only" : draftMode;
      const saved = await bridge.saveAutopilotSchedule({
        schedule_id: editingId,
        name: draftName.trim(),
        volume: draftVolume,
        schedule_kind: draftKind,
        playbook_id:
          draftKind === "playbook_preflight" ? draftPlaybookId.trim() : null,
        mode: effectiveMode,
        confirm_autopilot_auto_execute:
          effectiveMode === "auto_execute" ? draftConfirmAutoExecute : false,
        enabled: draftEnabled,
        interval_hours: intervalCheck.value,
        max_reclaim_bytes: maxReclaimCheck.value * MIB,
        max_items: maxItemsCheck.value,
        config,
      });
      setEditorOpen(false);
      setEditingId(null);
      await loadSchedules();
      onAutopilotMutated?.();
      setSectionNotice({
        tone: "ok",
        text: `定时策略「${saved.name}」已保存（指纹 ${saved.policy_fingerprint.slice(0, 12)}…，模式：${saved.mode === "auto_execute" ? "受控自动执行" : "仅预检"}）。`,
      });
      onNotice?.("info", `自治策略「${saved.name}」已保存`);
    } catch (err: unknown) {
      setSectionNotice({
        tone: "danger",
        text: `保存定时策略失败：${normalizeCommandError(err).message}`,
      });
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteSchedule = async (item: AutopilotScheduleItemDto) => {
    const bridge = getDesktopBridge();
    if (typeof bridge.deleteAutopilotSchedule !== "function") return;
    setBusyKey(`del:${item.schedule_id}`);
    setSectionNotice(null);
    setPendingApplyScheduleId(null);
    try {
      const res = await bridge.deleteAutopilotSchedule(item.schedule_id);
      await loadSchedules();
      onAutopilotMutated?.();
      setSectionNotice({
        tone: "ok",
        text: res.os_task_removed
          ? `已删除策略「${item.name}」并同步注销 Windows 计划任务 ${item.os_task_path}（零残留）。`
          : `已删除定时策略「${item.name}」。`,
      });
    } catch (err: unknown) {
      setSectionNotice({
        tone: "danger",
        text: `删除策略失败：${normalizeCommandError(err).message}`,
      });
    } finally {
      setBusyKey(null);
    }
  };

  const handleRunNow = async (
    item: AutopilotScheduleItemDto,
    mode: "dry_run" | "auto_execute",
  ) => {
    const bridge = getDesktopBridge();
    if (typeof bridge.runAutopilotScheduleNow !== "function") return;
    setBusyKey(`run:${item.schedule_id}:${mode}`);
    setSectionNotice(null);
    setPendingApplyScheduleId(null);
    try {
      const res = await bridge.runAutopilotScheduleNow({
        schedule_id: item.schedule_id,
        requested_mode: mode,
        confirm_policy_hash:
          mode === "auto_execute" ? item.policy_fingerprint : null,
      });
      setLastExecution(res);
      await loadSchedules();
      onAutopilotMutated?.();
      setSectionNotice({
        tone:
          res.run.status === "succeeded"
            ? "ok"
            : res.run.status === "blocked" || res.run.status === "partial"
              ? "warn"
              : "danger",
        text: res.run.summary,
      });
    } catch (err: unknown) {
      setSectionNotice({
        tone: "danger",
        text: `触发策略执行失败：${normalizeCommandError(err).message}`,
      });
    } finally {
      setBusyKey(null);
    }
  };

  const handleToggleOsTask = async (item: AutopilotScheduleItemDto) => {
    const bridge = getDesktopBridge();
    if (typeof bridge.syncAutopilotOsTask !== "function") return;
    const nextRegister = !item.os_task_registered;
    setBusyKey(`task:${item.schedule_id}`);
    setSectionNotice(null);
    try {
      const res = await bridge.syncAutopilotOsTask({
        schedule_id: item.schedule_id,
        register: nextRegister,
      });
      await loadSchedules();
      setSectionNotice({
        tone: "ok",
        text: res.registered
          ? `已注册当前用户态计划任务 ${res.os_task_path}（${res.run_level} 普通权限，绝不提权 SYSTEM）。`
          : `已注销计划任务 ${res.os_task_path}，系统任务计划程序中零残留。`,
      });
    } catch (err: unknown) {
      setSectionNotice({
        tone: "danger",
        text: `${nextRegister ? "注册" : "注销"}用户级计划任务失败：${normalizeCommandError(err).message}`,
      });
    } finally {
      setBusyKey(null);
    }
  };

  const handleUnmuteCooldown = async (row: UsnAdvisoryCooldownItemDto) => {
    const bridge = getDesktopBridge();
    if (typeof bridge.unmuteUsnAdvisoryPath !== "function") return;
    setBusyKey(`unmute:${row.cooldown_key}`);
    try {
      await bridge.unmuteUsnAdvisoryPath({ cooldown_key: row.cooldown_key });
      await loadMutedPaths();
      onUsnAdvisoriesChanged?.();
      onNotice?.("info", `已恢复 ${row.path_prefix} 的暴涨治理建议提示`);
    } catch (err: unknown) {
      setSectionNotice({
        tone: "danger",
        text: `恢复静音路径失败：${normalizeCommandError(err).message}`,
      });
    } finally {
      setBusyKey(null);
    }
  };

  const schedules = scheduleList?.schedules ?? [];
  const mutedRows = advisoryInfo?.muted_paths ?? [];
  const cooldownRows = advisoryInfo?.active_cooldowns ?? [];
  const allSuppressedRows = useMemo(
    () => [...mutedRows, ...cooldownRows],
    [cooldownRows, mutedRows],
  );

  return (
    <div className="settings-form-stack" data-testid="autopilot-settings-body">
      {/* Header action bar & CLI readiness */}
      <div className="autopilot-toolbar">
        <div className="autopilot-toolbar-left">
          <span
            className={`meta-chip mono ${scheduleList?.cli_available ? "is-ok" : ""}`}
            data-testid="autopilot-cli-status-chip"
          >
            <Terminal size={11} aria-hidden="true" />
            <span>
              {scheduleList?.cli_available
                ? "diskpulse-cli.exe 已就绪（asInvoker · 服务只读子集）"
                : "未检测到同级 diskpulse-cli.exe"}
            </span>
          </span>
          {scheduleList && (
            <span className="detail-muted mono">
              策略 {scheduleList.summary.enabled_schedules} /{" "}
              {scheduleList.summary.total_schedules} 启用 · 历史运行{" "}
              {scheduleList.summary.total_runs} 次
            </span>
          )}
        </div>

        <div className="row-actions">
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              void loadSchedules();
              void loadMutedPaths();
            }}
            disabled={loadingSchedules || Boolean(busyKey)}
            data-testid="btn-autopilot-refresh"
          >
            <RefreshCw
              size={12}
              className={loadingSchedules ? "spin" : undefined}
              aria-hidden="true"
            />
            <span>刷新</span>
          </button>
          <button
            type="button"
            className="btn btn-sm btn-primary"
            onClick={openCreateEditor}
            disabled={Boolean(busyKey)}
            data-testid="btn-autopilot-new-schedule"
          >
            <Plus size={12} aria-hidden="true" />
            <span>新建定时策略</span>
          </button>
        </div>
      </div>

      {/* Create / Edit Schedule Form */}
      {editorOpen && (
        <div
          className="autopilot-editor-card"
          data-testid="autopilot-schedule-editor"
        >
          <div className="autopilot-editor-head">
            <strong>
              {editingId ? `编辑定时策略 (${editingId})` : "新建受控定时治理策略"}
            </strong>
            <button
              type="button"
              className="icon-btn"
              aria-label="关闭策略编辑表单"
              onClick={() => setEditorOpen(false)}
              disabled={busyKey === "save"}
            >
              <X size={13} aria-hidden="true" />
            </button>
          </div>

          <div className="settings-grid-3">
            <label className="ai-field">
              <span>策略名称</span>
              <input
                type="text"
                className={`text-input ${nameError ? "is-invalid" : ""}`}
                value={draftName}
                onChange={(e) => setDraftName(e.target.value)}
                placeholder="例如：每日安全缓存预检"
                data-testid="input-autopilot-name"
              />
              {nameError && (
                <span className="field-error" role="alert">
                  {nameError}
                </span>
              )}
            </label>

            <label className="ai-field">
              <span>目标磁盘卷</span>
              <select
                className="select-input mono"
                value={draftVolume}
                onChange={(e) => {
                  setDraftVolume(e.target.value);
                  setDraftConfirmAutoExecute(false);
                }}
                data-testid="select-autopilot-volume"
              >
                {fixedVolumes.map((v) => (
                  <option key={v.volume} value={v.volume}>
                    {v.volume} {v.label ? `(${v.label})` : ""} · 剩{" "}
                    {formatBytes(v.free_bytes)}
                  </option>
                ))}
              </select>
            </label>

            <label className="ai-field">
              <span>策略动作白名单类型</span>
              <select
                className="select-input"
                value={draftKind}
                onChange={(e) => {
                  const next = e.target.value as AutopilotScheduleKind;
                  setDraftKind(next);
                  setDraftConfirmAutoExecute(false);
                  if (next === "playbook_preflight") {
                    setDraftMode("preflight_only");
                  }
                }}
                data-testid="select-autopilot-kind"
              >
                {SCHEDULE_KIND_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>
          </div>

          <div className="detail-muted">
            {
              SCHEDULE_KIND_OPTIONS.find((o) => o.value === draftKind)?.desc
            }
          </div>

          {draftKind === "playbook_preflight" && (
            <label className="ai-field">
              <span>绑定自定义剧本（仅只读预检）</span>
              <select
                className={`select-input mono ${playbookError ? "is-invalid" : ""}`}
                value={draftPlaybookId}
                onChange={(e) => {
                  setDraftPlaybookId(e.target.value);
                  setDraftConfirmAutoExecute(false);
                }}
                data-testid="select-autopilot-playbook"
              >
                {playbooks.length === 0 ? (
                  <option value="">— 暂无可用剧本 —</option>
                ) : (
                  playbooks.map((pb) => (
                    <option key={pb.id} value={pb.id}>
                      {pb.name} ({pb.id})
                    </option>
                  ))
                )}
              </select>
              {playbookError && (
                <span className="field-error" role="alert">
                  {playbookError}
                </span>
              )}
            </label>
          )}

          <div className="settings-grid-3">
            <label className="ai-field">
              <span>运行周期（小时 · 6–720）</span>
              <input
                type="number"
                min={6}
                max={720}
                className={`text-input mono ${intervalCheck.error ? "is-invalid" : ""}`}
                value={draftIntervalHoursText}
                onChange={(e) => {
                  setDraftIntervalHoursText(e.target.value);
                  setDraftConfirmAutoExecute(false);
                }}
                data-testid="input-autopilot-interval-hours"
              />
              {intervalCheck.error && (
                <span
                  className="field-error"
                  role="alert"
                  data-testid="error-autopilot-interval"
                >
                  {intervalCheck.error}
                </span>
              )}
            </label>

            <label className="ai-field">
              <span>单次熔断体积上限（MB · 256–51200）</span>
              <input
                type="number"
                min={256}
                max={51200}
                className={`text-input mono ${maxReclaimCheck.error ? "is-invalid" : ""}`}
                value={draftMaxReclaimMbText}
                onChange={(e) => {
                  setDraftMaxReclaimMbText(e.target.value);
                  setDraftConfirmAutoExecute(false);
                }}
                data-testid="input-autopilot-max-reclaim-mb"
              />
              {maxReclaimCheck.error && (
                <span
                  className="field-error"
                  role="alert"
                  data-testid="error-autopilot-max-reclaim"
                >
                  {maxReclaimCheck.error}
                </span>
              )}
            </label>

            <label className="ai-field">
              <span>单次熔断条目上限（1–500）</span>
              <input
                type="number"
                min={1}
                max={500}
                className={`text-input mono ${maxItemsCheck.error ? "is-invalid" : ""}`}
                value={draftMaxItemsText}
                onChange={(e) => {
                  setDraftMaxItemsText(e.target.value);
                  setDraftConfirmAutoExecute(false);
                }}
                data-testid="input-autopilot-max-items"
              />
              {maxItemsCheck.error && (
                <span
                  className="field-error"
                  role="alert"
                  data-testid="error-autopilot-max-items"
                >
                  {maxItemsCheck.error}
                </span>
              )}
            </label>
          </div>

          {draftKind === "dormant_high_conf" && (
            <label className="ai-field">
              <span>休眠天数门槛（至少 60 天）</span>
              <input
                type="number"
                min={60}
                max={3650}
                className={`text-input mono ${dormantDaysCheck.error ? "is-invalid" : ""}`}
                value={draftMinDormantDaysText}
                onChange={(e) => {
                  setDraftMinDormantDaysText(e.target.value);
                  setDraftConfirmAutoExecute(false);
                }}
                data-testid="input-autopilot-min-dormant-days"
              />
              {dormantDaysCheck.error && (
                <span className="field-error" role="alert">
                  {dormantDaysCheck.error}
                </span>
              )}
            </label>
          )}

          {draftKind === "onedrive_dehydrate" && (
            <label className="ai-field">
              <span>OneDrive 冷文件天数门槛（至少 30 天，自动跳过固定文件）</span>
              <input
                type="number"
                min={30}
                max={3650}
                className={`text-input mono ${ageDaysCheck.error ? "is-invalid" : ""}`}
                value={draftMinAgeDaysText}
                onChange={(e) => {
                  setDraftMinAgeDaysText(e.target.value);
                  setDraftConfirmAutoExecute(false);
                }}
                data-testid="input-autopilot-min-age-days"
              />
              {ageDaysCheck.error && (
                <span className="field-error" role="alert">
                  {ageDaysCheck.error}
                </span>
              )}
            </label>
          )}

          <div className="settings-field-row">
            <span className="param-label">执行模式</span>
            <div className="seg-ctrl" role="radiogroup" aria-label="策略执行模式">
              <button
                type="button"
                role="radio"
                aria-checked={draftMode === "preflight_only"}
                className={`seg-btn ${draftMode === "preflight_only" ? "active" : ""}`}
                onClick={() => {
                  setDraftMode("preflight_only");
                  setDraftConfirmAutoExecute(false);
                }}
                data-testid="btn-autopilot-mode-preflight"
              >
                <ShieldCheck size={12} aria-hidden="true" />
                <span>仅预检（默认 · 零变更）</span>
              </button>
              <button
                type="button"
                role="radio"
                aria-checked={draftMode === "auto_execute"}
                className={`seg-btn ${draftMode === "auto_execute" ? "active" : ""}`}
                disabled={draftKind === "playbook_preflight"}
                onClick={() => setDraftMode("auto_execute")}
                data-testid="btn-autopilot-mode-auto"
              >
                <ShieldAlert size={12} aria-hidden="true" />
                <span>受控自动执行（窄白名单）</span>
              </button>
            </div>
          </div>

          {draftMode === "auto_execute" && (
            <div className="callout warn callout-compact">
              <AlertTriangle size={14} aria-hidden="true" />
              <div className="callout-body">
                <label className="settings-checkbox-row">
                  <input
                    type="checkbox"
                    checked={draftConfirmAutoExecute}
                    onChange={(e) =>
                      setDraftConfirmAutoExecute(e.target.checked)
                    }
                    data-testid="checkbox-confirm-autopilot-auto-execute"
                  />
                  <span>
                    我已确认仅对上述低风险可逆白名单启用受控自动执行（绝不永久直删、受策略 SHA-256 指纹与单次熔断上限保护，被占用目录自动跳过不关进程）。
                  </span>
                </label>
                {autoExecuteConfirmError && (
                  <span
                    className="field-error"
                    role="alert"
                    data-testid="error-autopilot-auto-confirm"
                  >
                    {autoExecuteConfirmError}
                  </span>
                )}
              </div>
            </div>
          )}

          <label className="settings-checkbox-row">
            <input
              type="checkbox"
              checked={draftEnabled}
              onChange={(e) => setDraftEnabled(e.target.checked)}
              data-testid="checkbox-autopilot-enabled"
            />
            <span>
              启用本策略的桌面端定时检查（默认在应用/托盘内调度，零系统注册）
            </span>
          </label>

          <div className="settings-action-bar">
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={() => void handleSaveSchedule()}
              disabled={busyKey === "save" || hasEditorValidationError}
              data-testid="btn-save-autopilot-schedule"
            >
              {busyKey === "save" ? (
                <Loader2 size={12} className="spin" aria-hidden="true" />
              ) : (
                <Save size={12} aria-hidden="true" />
              )}
              <span>保存策略并生成防篡改指纹</span>
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setEditorOpen(false)}
              disabled={busyKey === "save"}
            >
              取消
            </button>
          </div>
        </div>
      )}

      {/* Feedback & Last Execution Result */}
      {sectionNotice && (
        <div
          className={`callout ${sectionNotice.tone} callout-compact`}
          role="status"
          data-testid="autopilot-section-notice"
        >
          <span>{sectionNotice.text}</span>
        </div>
      )}

      {lastExecution && (
        <div
          className="callout info callout-compact"
          data-testid="autopilot-last-run-card"
        >
          <CheckCircle2 size={14} aria-hidden="true" />
          <div className="callout-body">
            <div>
              <strong>最近一次手动执行回执：</strong>
              <span>{lastExecution.run.summary}</span>
            </div>
            <div className="detail-muted mono">
              模式：
              {lastExecution.evaluation.effective_mode === "auto_execute"
                ? "受控自动执行"
                : "只读预检"}
              {" · "}评估 {lastExecution.evaluation.candidates_evaluated} 项 ·
              通过 {lastExecution.evaluation.approved_candidates.length} 项 ·
              跳过 {lastExecution.evaluation.skipped_candidates.length} 项
              {lastExecution.evaluation.circuit_breaker_hit
                ? " · 触发单次熔断上限"
                : ""}
            </div>
          </div>
        </div>
      )}

      {/* Schedules List */}
      {schedules.length === 0 ? (
        <div className="empty-inline" data-testid="autopilot-schedules-empty">
          <CalendarClock size={14} aria-hidden="true" />
          <span>
            尚未配置定时治理策略；点击「新建定时策略」可添加默认零变更的每日预检任务。
          </span>
        </div>
      ) : (
        <div
          className="autopilot-schedule-list"
          data-testid="autopilot-schedule-list"
        >
          {schedules.map((sched) => {
            const kindLabel =
              SCHEDULE_KIND_OPTIONS.find((o) => o.value === sched.schedule_kind)
                ?.label ?? sched.schedule_kind;
            const isAuto = sched.mode === "auto_execute";
            return (
              <div
                key={sched.schedule_id}
                className="autopilot-schedule-card"
                data-testid={`autopilot-schedule-card-${sched.schedule_id}`}
              >
                <div className="autopilot-schedule-top">
                  <div className="autopilot-schedule-title-row">
                    <strong>{sched.name}</strong>
                    <span className="meta-chip mono">{sched.volume}\</span>
                    <span className="meta-chip">{kindLabel}</span>
                    <span
                      className={`status-pill ${isAuto ? "status-warn" : "status-ok"}`}
                    >
                      {isAuto ? "受控自动执行" : "仅预检"}
                    </span>
                    <span
                      className={`status-pill ${sched.enabled ? "status-ok" : "status-muted"}`}
                    >
                      {sched.enabled ? "已启用" : "已暂停"}
                    </span>
                  </div>
                  <div className="row-actions">
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={Boolean(busyKey)}
                      onClick={() => void handleRunNow(sched, "dry_run")}
                      data-testid={`btn-autopilot-dryrun-${sched.schedule_id}`}
                    >
                      {busyKey === `run:${sched.schedule_id}:dry_run` ? (
                        <Loader2
                          size={12}
                          className="spin"
                          aria-hidden="true"
                        />
                      ) : (
                        <Play size={12} aria-hidden="true" />
                      )}
                      <span>立即预检</span>
                    </button>
                    {isAuto && (
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        disabled={Boolean(busyKey)}
                        onClick={() =>
                          setPendingApplyScheduleId((prev) =>
                            prev === sched.schedule_id
                              ? null
                              : sched.schedule_id,
                          )
                        }
                        data-testid={`btn-autopilot-apply-trigger-${sched.schedule_id}`}
                      >
                        <ShieldCheck size={12} aria-hidden="true" />
                        <span>立即受控执行</span>
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={Boolean(busyKey)}
                      onClick={() => openEditEditor(sched)}
                      data-testid={`btn-autopilot-edit-${sched.schedule_id}`}
                    >
                      <Edit3 size={12} aria-hidden="true" />
                      <span>编辑</span>
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      disabled={Boolean(busyKey)}
                      onClick={() => void handleDeleteSchedule(sched)}
                      data-testid={`btn-autopilot-delete-${sched.schedule_id}`}
                    >
                      <Trash2 size={12} aria-hidden="true" />
                      <span>删除</span>
                    </button>
                  </div>
                </div>

                {pendingApplyScheduleId === sched.schedule_id && (
                  <div
                    className="callout warn callout-compact"
                    data-testid={`autopilot-apply-confirm-${sched.schedule_id}`}
                  >
                    <AlertTriangle size={14} aria-hidden="true" />
                    <div className="callout-body">
                      <span>
                        将携带策略指纹{" "}
                        <code className="mono">
                          {sched.policy_fingerprint.slice(0, 16)}…
                        </code>{" "}
                        执行单次受控自动治理（熔断上限{" "}
                        {formatBytes(sched.max_reclaim_bytes)} /{" "}
                        {sched.max_items} 项）。
                      </span>
                      <div className="action-row">
                        <button
                          type="button"
                          className="btn btn-sm btn-primary"
                          disabled={Boolean(busyKey)}
                          onClick={() =>
                            void handleRunNow(sched, "auto_execute")
                          }
                          data-testid={`btn-autopilot-apply-confirm-${sched.schedule_id}`}
                        >
                          确认执行
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => setPendingApplyScheduleId(null)}
                        >
                          取消
                        </button>
                      </div>
                    </div>
                  </div>
                )}

                <div className="autopilot-schedule-meta mono">
                  <span>每 {sched.interval_hours} 小时</span>
                  <span>
                    熔断上限 {formatBytes(sched.max_reclaim_bytes)} /{" "}
                    {sched.max_items} 项
                  </span>
                  <span title={sched.policy_fingerprint}>
                    指纹 {sched.policy_fingerprint.slice(0, 12)}…
                  </span>
                  {sched.last_run_at_ms && (
                    <span>上次 {formatTimestamp(sched.last_run_at_ms)}</span>
                  )}
                  {sched.next_run_at_ms && sched.enabled && (
                    <span>下次 {formatTimestamp(sched.next_run_at_ms)}</span>
                  )}
                </div>

                {/* Opt-in User-Level Windows Task Scheduler Toggle */}
                <div className="autopilot-os-task-row">
                  <div className="autopilot-os-task-info">
                    <span className="detail-muted">
                      可选用户级计划任务（<code className="mono">{sched.os_task_path}</code>{" "}
                      · 普通权限 <code>TASK_RUNLEVEL_LUA</code>，默认未注册）：
                    </span>
                  </div>
                  <button
                    type="button"
                    className={`btn btn-sm ${sched.os_task_registered ? "btn-active" : ""}`}
                    disabled={
                      Boolean(busyKey) ||
                      scheduleList?.task_scheduler_supported === false
                    }
                    onClick={() => void handleToggleOsTask(sched)}
                    data-testid={`btn-autopilot-ostask-${sched.schedule_id}`}
                  >
                    {busyKey === `task:${sched.schedule_id}` ? (
                      <Loader2 size={12} className="spin" aria-hidden="true" />
                    ) : (
                      <CalendarClock size={12} aria-hidden="true" />
                    )}
                    <span>
                      {sched.os_task_registered
                        ? "已注册计划任务（点击注销零残留）"
                        : "注册用户级计划任务（Opt-in）"}
                    </span>
                  </button>
                </div>

                {/* Per-schedule CLI Command Copy */}
                <div className="autopilot-cli-cmd-row">
                  <code className="mono truncate" title={sched.cli_dry_run_command}>
                    {sched.cli_dry_run_command}
                  </code>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() =>
                      handleCopyText(
                        `dry:${sched.schedule_id}`,
                        sched.cli_dry_run_command,
                        "CLI 预检命令",
                      )
                    }
                    data-testid={`btn-copy-cli-dry-${sched.schedule_id}`}
                  >
                    {copiedKey === `dry:${sched.schedule_id}` ? (
                      <Check size={12} color="var(--green)" aria-hidden="true" />
                    ) : (
                      <ClipboardCopy size={12} aria-hidden="true" />
                    )}
                    <span>复制预检命令</span>
                  </button>
                  {sched.cli_apply_command && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() =>
                        handleCopyText(
                          `apply:${sched.schedule_id}`,
                          sched.cli_apply_command!,
                          "CLI 授权执行命令",
                        )
                      }
                      data-testid={`btn-copy-cli-apply-${sched.schedule_id}`}
                    >
                      {copiedKey === `apply:${sched.schedule_id}` ? (
                        <Check
                          size={12}
                          color="var(--green)"
                          aria-hidden="true"
                        />
                      ) : (
                        <ClipboardCopy size={12} aria-hidden="true" />
                      )}
                      <span>复制授权执行命令</span>
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Global Headless CLI Example Card */}
      <div
        className="autopilot-cli-example-card"
        data-testid="autopilot-cli-example-card"
      >
        <div className="autopilot-cli-example-head">
          <div className="autopilot-cli-example-title">
            <Terminal size={13} aria-hidden="true" />
            <strong>无头 CLI 快捷命令示例（只读预检 · 免 UAC 走哨兵只读通道）</strong>
          </div>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() =>
              handleCopyText(
                "preflight-example",
                scheduleList?.preflight_cli_example ??
                  `diskpulse-cli.exe preflight --volume ${selectedVolume} --profile all --format markdown --redact-paths`,
                "无头预检 CLI 示例",
              )
            }
            data-testid="btn-copy-cli-preflight-example"
          >
            {copiedKey === "preflight-example" ? (
              <Check size={12} color="var(--green)" aria-hidden="true" />
            ) : (
              <ClipboardCopy size={12} aria-hidden="true" />
            )}
            <span>{copiedKey === "preflight-example" ? "已复制" : "复制示例"}</span>
          </button>
        </div>
        <pre className="code-preview autopilot-cli-code">
          {scheduleList?.preflight_cli_example ??
            `diskpulse-cli.exe preflight --volume ${selectedVolume} --profile all --format markdown --redact-paths`}
        </pre>
        <div className="detail-muted">
          支持退出码 <code>0</code> 成功 / <code>3</code> 安全拦截 /{" "}
          <code>4</code> 并发锁占用 / <code>5</code> 部分完成；
          <code>DiskPulseService</code> 对 CLI 硬锁定仅放行 5 项只读命令，绝不授权写操作。
        </div>
      </div>

      {/* USN Advisory Muted & Cooldown Restoration Sub-panel */}
      <div
        className="autopilot-muted-panel"
        data-testid="settings-usn-muted-panel"
      >
        <div className="autopilot-muted-head">
          <div className="autopilot-cli-example-title">
            <BellOff size={13} aria-hidden="true" />
            <strong>
              USN 暴涨治理建议静音与冷却列表（{mutedRows.length} 静音 /{" "}
              {cooldownRows.length} 冷却中）
            </strong>
          </div>
          {loadingMuted && (
            <Loader2 size={12} className="spin" aria-hidden="true" />
          )}
        </div>

        {allSuppressedRows.length === 0 ? (
          <div className="detail-muted" data-testid="usn-muted-empty">
            当前无永久静音或冷却中的 USN 暴涨路径；在首页治理建议卡点击「静音路径」或「稍后 24h」后会记录于此，可随时恢复提醒。
          </div>
        ) : (
          <div className="autopilot-muted-list" data-testid="usn-muted-list">
            {allSuppressedRows.map((row) => (
              <div
                key={row.cooldown_key}
                className="autopilot-muted-row"
                data-testid={`usn-muted-row-${row.cooldown_key}`}
              >
                <div className="autopilot-muted-main">
                  <div className="autopilot-muted-top">
                    <span
                      className={`status-pill ${row.is_muted ? "status-warn" : "status-muted"}`}
                    >
                      {row.is_muted ? "永久静音" : "冷却中"}
                    </span>
                    <code className="meta-chip mono">{row.volume}\</code>
                    <code className="meta-chip mono">
                      {row.suggested_recipe_kind}
                    </code>
                    {!row.is_muted && (
                      <span className="detail-muted mono">
                        截止 {formatTimestamp(row.cooldown_until_ms)}
                      </span>
                    )}
                  </div>
                  <div
                    className="mono truncate detail-muted"
                    title={row.path_prefix}
                  >
                    {row.path_prefix}
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={busyKey === `unmute:${row.cooldown_key}`}
                  onClick={() => void handleUnmuteCooldown(row)}
                  data-testid={`btn-unmute-usn-${row.cooldown_key}`}
                >
                  <RotateCcw size={11} aria-hidden="true" />
                  <span>恢复提示</span>
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
