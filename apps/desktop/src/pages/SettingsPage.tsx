import {
  Activity,
  AlertTriangle,
  BookOpen,
  CalendarClock,
  Code2,
  EyeOff,
  FolderPlus,
  Keyboard,
  Loader2,
  Monitor,
  Moon,
  RotateCcw,
  Save,
  Settings,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Trash2,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AppUpdateSettingsSection } from "../components/AppUpdateSettingsSection";
import { AutopilotSettingsSection } from "../components/AutopilotSettingsSection";
import { IgnoredPathsPanel } from "../components/IgnoredPathsPanel";
import { PlaybooksSettingsSection } from "../components/PlaybooksSettingsSection";
import { UserRulesPanel } from "../components/UserRulesPanel";
import { getDesktopBridge, normalizeCommandError } from "../services/bridge";
import { formatBytes } from "../services/format";
import type {
  AppUpdateCheckResultDto,
  AppUpdateDownloadStateDto,
  AppUpdateInstallResultDto,
  BatchCleanMode,
  DefaultScanMode,
  IgnoredPathEntryDto,
  InspectorPlanLaunchRef,
  QuarantineModePolicy,
  SentinelServiceStatusDto,
  SettingsSectionId,
  ThemeMode,
  UserPlaybookEntryDto,
  UserPreferencesDto,
  UserRuleMutationResultDto,
  UsnTelemetrySnapshot,
  VolumeDriveInfo,
} from "../types/ipc";

interface KeyboardShortcutItem {
  keys: string;
  scope: string;
  description: string;
}

export const KEYBOARD_SHORTCUTS: readonly KeyboardShortcutItem[] = [
  {
    keys: "Ctrl + F",
    scope: "空间探索",
    description: "聚焦路径 / 文件名搜索框（弹窗打开时自动防穿透）",
  },
  {
    keys: "Esc",
    scope: "全局",
    description: "关闭当前弹窗、右键菜单、状态栏浮层或右侧处置抽屉",
  },
  {
    keys: "Enter / Space",
    scope: "列表与树",
    description: "展开目录树节点、切换分段标签或打开选中项处置抽屉",
  },
  {
    keys: "↑ / ↓",
    scope: "右键菜单",
    description: "在右键快捷操作菜单项之间上下移动焦点",
  },
];

function validateIntegerInRange(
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
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) {
    return {
      value: null,
      error: `${label}须在 ${min}–${max} ${unit}范围内`,
    };
  }
  return { value: parsed, error: null };
}

export interface SettingsPageProps {
  selectedVolume: string;
  volumes: VolumeDriveInfo[];
  theme?: ThemeMode;
  onChangeTheme?: (nextTheme: ThemeMode) => Promise<void> | void;
  themeBusy?: boolean;
  userPreferences: UserPreferencesDto | null;
  onPreferencesUpdated: (prefs: UserPreferencesDto) => void;
  ignoredEntries: IgnoredPathEntryDto[];
  onAddIgnoredPath: (
    fullPath: string,
    note?: string | null,
  ) => Promise<boolean> | void;
  onRestoreIgnoredPath: (fullPath: string) => Promise<boolean> | void;
  onOpenInExplorer: (fullPath: string) => void;
  rulesRefreshSignal: number;
  onRuleDeleted: (result: UserRuleMutationResultDto) => void;
  onNotice?: (tone: "info" | "danger", message: string) => void;
  initialAnchor?: SettingsSectionId | null;
  anchorNonce?: number;
  onDirtyStateChange?: (dirty: boolean) => void;
  sentinelStatus?: SentinelServiceStatusDto | null;
  usnTelemetry?: UsnTelemetrySnapshot | null;
  onSentinelStatusChanged?: (status: SentinelServiceStatusDto) => void;
  onUsnTelemetryChanged?: (telemetry: UsnTelemetrySnapshot | null) => void;
  onOpenPlanLaunch?: (launch: InspectorPlanLaunchRef) => void;
  onUsnAdvisoriesChanged?: () => void;
  onAutopilotMutated?: () => void;
  appVersion?: string;
  appUpdate?: AppUpdateCheckResultDto | null;
  checkingAppUpdate?: boolean;
  appUpdateDownload?: AppUpdateDownloadStateDto | null;
  hasActiveTasks?: boolean;
  onCheckAppUpdates?: (force: boolean) => Promise<void>;
  onDownloadAppUpdate?: () => Promise<AppUpdateDownloadStateDto | null>;
  onCancelAppUpdateDownload?: () => Promise<AppUpdateDownloadStateDto | null>;
  onInstallAppUpdate?: (
    confirmedActiveTasks: boolean,
  ) => Promise<AppUpdateInstallResultDto | null>;
  onUpdateAutoUpdatePrefs?: (patch: {
    update_auto_check_enabled?: boolean;
    update_include_prerelease?: boolean;
    update_skipped_version?: string | null;
  }) => Promise<void>;
  onOpenExternalUrl?: (url: string) => void;
}

type SettingsGroupTab = "basic" | "advanced";

const BASIC_SECTIONS: readonly SettingsSectionId[] = [
  "general",
  "preferences",
  "ignored",
];

const ADVANCED_SECTIONS: readonly SettingsSectionId[] = [
  "sentinel",
  "autopilot",
  "rules",
  "playbooks",
];

function getSettingsGroupForSection(id: SettingsSectionId): SettingsGroupTab {
  return ADVANCED_SECTIONS.includes(id) ? "advanced" : "basic";
}

export function SettingsPage({
  selectedVolume,
  volumes,
  theme = "dark",
  onChangeTheme,
  themeBusy = false,
  userPreferences,
  onPreferencesUpdated,
  ignoredEntries,
  onAddIgnoredPath,
  onRestoreIgnoredPath,
  onOpenInExplorer,
  rulesRefreshSignal,
  onRuleDeleted,
  onNotice,
  initialAnchor = null,
  anchorNonce = 0,
  onDirtyStateChange,
  sentinelStatus = null,
  usnTelemetry = null,
  onSentinelStatusChanged,
  onUsnTelemetryChanged,
  onOpenPlanLaunch,
  onUsnAdvisoriesChanged,
  onAutopilotMutated,
  appVersion = "2.0.0",
  appUpdate = null,
  checkingAppUpdate = false,
  appUpdateDownload = null,
  hasActiveTasks = false,
  onCheckAppUpdates,
  onDownloadAppUpdate,
  onCancelAppUpdateDownload,
  onInstallAppUpdate,
  onUpdateAutoUpdatePrefs,
  onOpenExternalUrl,
}: SettingsPageProps) {
  const [loadedPlaybooks, setLoadedPlaybooks] = useState<
    UserPlaybookEntryDto[]
  >([]);
  // -------------------------------------------------------------------------
  // Shared Preferences Baseline (Split cleanly into Section 1 General & Section 3 Cleanup/Snapshot)
  // -------------------------------------------------------------------------
  const [prefsLoaded, setPrefsLoaded] = useState<UserPreferencesDto | null>(
    userPreferences,
  );
  const prefsSeqRef = useRef(0);

  // Section 1: Desktop General Preferences
  const [draftDefaultScanMode, setDraftDefaultScanMode] =
    useState<DefaultScanMode>(
      userPreferences?.default_scan_mode ?? "mft_preferred",
    );
  const [draftAutoScanOnStartup, setDraftAutoScanOnStartup] = useState<boolean>(
    userPreferences?.auto_scan_on_startup ?? false,
  );
  const [draftRememberWindowBounds, setDraftRememberWindowBounds] =
    useState<boolean>(userPreferences?.remember_window_bounds ?? true);
  const [draftDesktopNotifications, setDraftDesktopNotifications] =
    useState<boolean>(userPreferences?.desktop_notifications_enabled ?? true);
  const [draftNotifyOnlyBackground, setDraftNotifyOnlyBackground] =
    useState<boolean>(userPreferences?.notify_only_when_background ?? true);
  const [savingGeneral, setSavingGeneral] = useState(false);
  const [generalNotice, setGeneralNotice] = useState<{
    tone: "ok" | "danger";
    text: string;
  } | null>(null);
  const generalDirtyRef = useRef(false);

  const syncGeneralDraft = useCallback((prefs: UserPreferencesDto) => {
    setDraftDefaultScanMode(prefs.default_scan_mode ?? "mft_preferred");
    setDraftAutoScanOnStartup(prefs.auto_scan_on_startup ?? false);
    setDraftRememberWindowBounds(prefs.remember_window_bounds ?? true);
    setDraftDesktopNotifications(prefs.desktop_notifications_enabled ?? true);
    setDraftNotifyOnlyBackground(prefs.notify_only_when_background ?? true);
  }, []);

  // Section 2: V1.5 Windows Sentinel Service & USN Real-Time Monitor
  const [localSentinelStatus, setLocalSentinelStatus] =
    useState<SentinelServiceStatusDto | null>(sentinelStatus);
  const [sentinelBusy, setSentinelBusy] = useState(false);
  const [savingSentinelPrefs, setSavingSentinelPrefs] = useState(false);
  const [uninstallPurgeConfig, setUninstallPurgeConfig] = useState(true);
  const [sentinelNotice, setSentinelNotice] = useState<{
    tone: "ok" | "warn" | "danger";
    text: string;
  } | null>(null);
  const [draftWatchedVolumes, setDraftWatchedVolumes] = useState<string[]>(() =>
    sentinelStatus?.watched_volumes && sentinelStatus.watched_volumes.length > 0
      ? sentinelStatus.watched_volumes
      : ["C:"],
  );
  const [draftSentinelPollText, setDraftSentinelPollText] = useState<string>(
    String(userPreferences?.sentinel_poll_interval_secs ?? 15),
  );
  const [draftMinimizeToTray, setDraftMinimizeToTray] = useState<boolean>(
    userPreferences?.minimize_to_tray_on_close ?? false,
  );
  const [draftSurgeToastEnabled, setDraftSurgeToastEnabled] = useState<boolean>(
    userPreferences?.surge_alert_toast_enabled ?? true,
  );
  const [draftSurge10mMbText, setDraftSurge10mMbText] = useState<string>(
    String(userPreferences?.surge_10m_threshold_mb ?? 2048),
  );
  const [draftSurge1hMbText, setDraftSurge1hMbText] = useState<string>(
    String(userPreferences?.surge_1h_threshold_mb ?? 5120),
  );
  const sentinelDirtyRef = useRef(false);

  const syncSentinelDraft = useCallback(
    (
      prefs: UserPreferencesDto,
      watchedVols?: readonly string[] | null,
    ) => {
      setDraftSentinelPollText(
        String(prefs.sentinel_poll_interval_secs ?? 15),
      );
      setDraftMinimizeToTray(prefs.minimize_to_tray_on_close ?? false);
      setDraftSurgeToastEnabled(prefs.surge_alert_toast_enabled ?? true);
      setDraftSurge10mMbText(String(prefs.surge_10m_threshold_mb ?? 2048));
      setDraftSurge1hMbText(String(prefs.surge_1h_threshold_mb ?? 5120));
      if (watchedVols && watchedVols.length > 0) {
        setDraftWatchedVolumes([...watchedVols]);
      }
    },
    [],
  );

  useEffect(() => {
    setLocalSentinelStatus(sentinelStatus);
    if (
      sentinelStatus?.watched_volumes &&
      sentinelStatus.watched_volumes.length > 0 &&
      !sentinelDirtyRef.current
    ) {
      setDraftWatchedVolumes([...sentinelStatus.watched_volumes]);
    }
  }, [sentinelStatus]);

  useEffect(() => {
    let cancelled = false;
    const bridge = getDesktopBridge();
    if (typeof bridge.getSentinelStatus !== "function") return;
    void bridge
      .getSentinelStatus()
      .then((status) => {
        if (cancelled) return;
        setLocalSentinelStatus(status);
        onSentinelStatusChanged?.(status);
        if (status.watched_volumes.length > 0 && !sentinelDirtyRef.current) {
          setDraftWatchedVolumes([...status.watched_volumes]);
        }
      })
      .catch(() => {
        // Non-fatal sentinel status probe miss
      });
    return () => {
      cancelled = true;
    };
  }, [onSentinelStatusChanged]);

  // Section 4: Cleanup / Quarantine / Migrate / Auto-Snapshot Preferences
  const [draftCleanMode, setDraftCleanMode] = useState<
    "smart" | BatchCleanMode
  >(userPreferences?.default_clean_mode ?? "smart");
  const [draftQuarantinePolicy, setDraftQuarantinePolicy] =
    useState<QuarantineModePolicy>(
      userPreferences?.default_quarantine_policy ?? "auto",
    );
  const [draftMigrateDrive, setDraftMigrateDrive] = useState<string>(
    userPreferences?.default_migrate_drive ?? "",
  );
  const [draftAutoSnapEnabled, setDraftAutoSnapEnabled] = useState<boolean>(
    userPreferences?.auto_snapshot_enabled ?? true,
  );
  const [draftAutoSnapHoursText, setDraftAutoSnapHoursText] = useState<string>(
    String(userPreferences?.auto_snapshot_interval_hours ?? 24),
  );
  const [draftAutoSnapMaxText, setDraftAutoSnapMaxText] = useState<string>(
    String(userPreferences?.auto_snapshot_max_unpinned_per_volume ?? 15),
  );
  const [savingPrefs, setSavingPrefs] = useState(false);
  const [prefsNotice, setPrefsNotice] = useState<{
    tone: "ok" | "danger";
    text: string;
  } | null>(null);
  const prefsDirtyRef = useRef(false);

  const syncPrefsDraft = useCallback((prefs: UserPreferencesDto) => {
    setDraftCleanMode(prefs.default_clean_mode ?? "smart");
    setDraftQuarantinePolicy(prefs.default_quarantine_policy);
    setDraftMigrateDrive(prefs.default_migrate_drive ?? "");
    setDraftAutoSnapEnabled(prefs.auto_snapshot_enabled);
    setDraftAutoSnapHoursText(String(prefs.auto_snapshot_interval_hours));
    setDraftAutoSnapMaxText(String(prefs.auto_snapshot_max_unpinned_per_volume));
  }, []);

  useEffect(() => {
    if (!userPreferences) return;
    setPrefsLoaded(userPreferences);
    if (!generalDirtyRef.current) {
      syncGeneralDraft(userPreferences);
    }
    if (!sentinelDirtyRef.current) {
      syncSentinelDraft(userPreferences);
    }
    if (!prefsDirtyRef.current) {
      syncPrefsDraft(userPreferences);
    }
  }, [syncGeneralDraft, syncPrefsDraft, syncSentinelDraft, userPreferences]);

  useEffect(() => {
    let cancelled = false;
    const bridge = getDesktopBridge();
    if (typeof bridge.getUserPreferences !== "function") return;
    const seq = ++prefsSeqRef.current;
    void bridge
      .getUserPreferences(selectedVolume)
      .then((prefs) => {
        if (cancelled || prefsSeqRef.current !== seq) return;
        setPrefsLoaded(prefs);
        if (!generalDirtyRef.current) {
          syncGeneralDraft(prefs);
        }
        if (!sentinelDirtyRef.current) {
          syncSentinelDraft(prefs);
        }
        if (!prefsDirtyRef.current) {
          syncPrefsDraft(prefs);
        }
      })
      .catch(() => {
        // Non-fatal fallback to bootstrap preferences
      });
    return () => {
      cancelled = true;
    };
  }, [selectedVolume, syncGeneralDraft, syncPrefsDraft, syncSentinelDraft]);

  // -------------------------------------------------------------------------
  // Exact Dirty State Derivation (Spec 06 §5.3)
  // -------------------------------------------------------------------------
  const generalDirty = useMemo(() => {
    if (!prefsLoaded) return false;
    return (
      draftDefaultScanMode !==
        (prefsLoaded.default_scan_mode ?? "mft_preferred") ||
      draftAutoScanOnStartup !== (prefsLoaded.auto_scan_on_startup ?? false) ||
      draftRememberWindowBounds !==
        (prefsLoaded.remember_window_bounds ?? true) ||
      draftDesktopNotifications !==
        (prefsLoaded.desktop_notifications_enabled ?? true) ||
      draftNotifyOnlyBackground !==
        (prefsLoaded.notify_only_when_background ?? true)
    );
  }, [
    draftAutoScanOnStartup,
    draftDefaultScanMode,
    draftDesktopNotifications,
    draftNotifyOnlyBackground,
    draftRememberWindowBounds,
    prefsLoaded,
  ]);

  const prefsDirty = useMemo(() => {
    if (!prefsLoaded) return false;
    return (
      draftCleanMode !== (prefsLoaded.default_clean_mode ?? "smart") ||
      draftQuarantinePolicy !== prefsLoaded.default_quarantine_policy ||
      draftMigrateDrive !== (prefsLoaded.default_migrate_drive ?? "") ||
      draftAutoSnapEnabled !== prefsLoaded.auto_snapshot_enabled ||
      draftAutoSnapHoursText.trim() !==
        String(prefsLoaded.auto_snapshot_interval_hours) ||
      draftAutoSnapMaxText.trim() !==
        String(prefsLoaded.auto_snapshot_max_unpinned_per_volume)
    );
  }, [
    draftAutoSnapEnabled,
    draftAutoSnapHoursText,
    draftAutoSnapMaxText,
    draftCleanMode,
    draftMigrateDrive,
    draftQuarantinePolicy,
    prefsLoaded,
  ]);

  const savedWatchedVolumesKey = useMemo(() => {
    const base =
      localSentinelStatus?.watched_volumes &&
      localSentinelStatus.watched_volumes.length > 0
        ? localSentinelStatus.watched_volumes
        : ["C:"];
    return [...base].map((v) => v.toUpperCase()).sort().join(",");
  }, [localSentinelStatus?.watched_volumes]);

  const draftWatchedVolumesKey = useMemo(
    () =>
      [...draftWatchedVolumes].map((v) => v.toUpperCase()).sort().join(","),
    [draftWatchedVolumes],
  );

  const sentinelDirty = useMemo(() => {
    if (!prefsLoaded) return false;
    return (
      draftSentinelPollText.trim() !==
        String(prefsLoaded.sentinel_poll_interval_secs ?? 15) ||
      draftMinimizeToTray !==
        (prefsLoaded.minimize_to_tray_on_close ?? false) ||
      draftSurgeToastEnabled !==
        (prefsLoaded.surge_alert_toast_enabled ?? true) ||
      draftSurge10mMbText.trim() !==
        String(prefsLoaded.surge_10m_threshold_mb ?? 2048) ||
      draftSurge1hMbText.trim() !==
        String(prefsLoaded.surge_1h_threshold_mb ?? 5120) ||
      (Boolean(localSentinelStatus?.running) &&
        draftWatchedVolumesKey !== savedWatchedVolumesKey)
    );
  }, [
    draftMinimizeToTray,
    draftSentinelPollText,
    draftSurge10mMbText,
    draftSurge1hMbText,
    draftSurgeToastEnabled,
    draftWatchedVolumesKey,
    localSentinelStatus?.running,
    prefsLoaded,
    savedWatchedVolumesKey,
  ]);

  generalDirtyRef.current = generalDirty;
  sentinelDirtyRef.current = sentinelDirty;
  prefsDirtyRef.current = prefsDirty;

  const [autopilotEditorDirty, setAutopilotEditorDirty] = useState(false);
  const [playbooksEditorDirty, setPlaybooksEditorDirty] = useState(false);
  const [pendingSwitchGroup, setPendingSwitchGroup] =
    useState<SettingsGroupTab | null>(null);
  const hasAdvancedEditorDraft = autopilotEditorDirty || playbooksEditorDirty;

  const hasUnsavedChanges =
    generalDirty || sentinelDirty || prefsDirty || hasAdvancedEditorDraft;

  useEffect(() => {
    onDirtyStateChange?.(hasUnsavedChanges);
  }, [hasUnsavedChanges, onDirtyStateChange]);

  useEffect(() => {
    return () => {
      onDirtyStateChange?.(false);
    };
  }, [onDirtyStateChange]);

  // -------------------------------------------------------------------------
  // Real-Time Inline Validation (Spec 06 §5.3 — No Silent Clamping)
  // -------------------------------------------------------------------------
  const autoSnapHoursCheck = useMemo(() => {
    if (!draftAutoSnapEnabled) {
      return {
        value: prefsLoaded?.auto_snapshot_interval_hours ?? 24,
        error: null,
      };
    }
    return validateIntegerInRange(
      draftAutoSnapHoursText,
      1,
      720,
      "自动基线快照间隔",
      "小时",
    );
  }, [
    draftAutoSnapEnabled,
    draftAutoSnapHoursText,
    prefsLoaded?.auto_snapshot_interval_hours,
  ]);

  const autoSnapMaxCheck = useMemo(() => {
    if (!draftAutoSnapEnabled) {
      return {
        value: prefsLoaded?.auto_snapshot_max_unpinned_per_volume ?? 15,
        error: null,
      };
    }
    return validateIntegerInRange(
      draftAutoSnapMaxText,
      3,
      100,
      "单卷未钉选快照保留上限",
      "份",
    );
  }, [
    draftAutoSnapEnabled,
    draftAutoSnapMaxText,
    prefsLoaded?.auto_snapshot_max_unpinned_per_volume,
  ]);

  const hasPrefsValidationError = Boolean(
    autoSnapHoursCheck.error || autoSnapMaxCheck.error,
  );

  const sentinelPollCheck = useMemo(
    () =>
      validateIntegerInRange(
        draftSentinelPollText,
        5,
        300,
        "哨兵遥测轮询间隔",
        "秒",
      ),
    [draftSentinelPollText],
  );

  const surge10mCheck = useMemo(
    () =>
      validateIntegerInRange(
        draftSurge10mMbText,
        256,
        102400,
        "10 分钟暴涨阈值",
        "MB",
      ),
    [draftSurge10mMbText],
  );

  const surge1hCheck = useMemo(
    () =>
      validateIntegerInRange(
        draftSurge1hMbText,
        512,
        512000,
        "1 小时暴涨阈值",
        "MB",
      ),
    [draftSurge1hMbText],
  );

  const hasSentinelValidationError = Boolean(
    sentinelPollCheck.error ||
      surge10mCheck.error ||
      surge1hCheck.error ||
      draftWatchedVolumes.length === 0,
  );

  // -------------------------------------------------------------------------
  // Section 4: Add Ignored Folder via Native Win32 Folder Picker
  // -------------------------------------------------------------------------
  const [pickingIgnoreDir, setPickingIgnoreDir] = useState(false);
  const [ignoreNoteInput, setIgnoreNoteInput] = useState("");
  const [ignoreAddError, setIgnoreAddError] = useState<string | null>(null);

  const fixedDrives = useMemo(
    () =>
      volumes.filter(
        (v) =>
          v.drive_type.toLowerCase() === "fixed" ||
          v.drive_type.toLowerCase() === "removable",
      ),
    [volumes],
  );

  // -------------------------------------------------------------------------
  // Anchor Refs, Smooth Jump & Scroll-Spy (Spec 06 §5.3)
  // -------------------------------------------------------------------------
  const scrollContainerRef = useRef<HTMLDivElement | null>(null);
  const generalSectionRef = useRef<HTMLElement | null>(null);
  const sentinelSectionRef = useRef<HTMLElement | null>(null);
  const autopilotSectionRef = useRef<HTMLElement | null>(null);
  const prefsSectionRef = useRef<HTMLElement | null>(null);
  const ignoredSectionRef = useRef<HTMLElement | null>(null);
  const rulesSectionRef = useRef<HTMLElement | null>(null);
  const playbooksSectionRef = useRef<HTMLElement | null>(null);
  const [settingsGroup, setSettingsGroup] = useState<SettingsGroupTab>(() =>
    initialAnchor ? getSettingsGroupForSection(initialAnchor) : "basic",
  );
  const [activeAnchor, setActiveAnchor] = useState<SettingsSectionId>(
    initialAnchor ?? "general",
  );
  const ignoreScrollSpyUntilRef = useRef<number>(0);

  const getSectionElement = useCallback(
    (id: SettingsSectionId): HTMLElement | null => {
      switch (id) {
        case "general":
          return generalSectionRef.current;
        case "sentinel":
          return sentinelSectionRef.current;
        case "autopilot":
          return autopilotSectionRef.current;
        case "preferences":
          return prefsSectionRef.current;
        case "ignored":
          return ignoredSectionRef.current;
        case "rules":
          return rulesSectionRef.current;
        case "playbooks":
          return playbooksSectionRef.current;
      }
    },
    [],
  );

  const jumpToSection = useCallback(
    (id: SettingsSectionId) => {
      const targetGroup = getSettingsGroupForSection(id);
      setSettingsGroup(targetGroup);
      setActiveAnchor(id);
      ignoreScrollSpyUntilRef.current = Date.now() + 800;
      const scrollToTarget = () => {
        const el = getSectionElement(id);
        if (el && typeof el.scrollIntoView === "function") {
          el.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      };
      const immediateEl = getSectionElement(id);
      if (immediateEl) {
        scrollToTarget();
      } else if (typeof window !== "undefined") {
        window.requestAnimationFrame(scrollToTarget);
      }
    },
    [getSectionElement],
  );

  const applySwitchSettingsGroup = useCallback((nextGroup: SettingsGroupTab) => {
    setPendingSwitchGroup(null);
    setSettingsGroup(nextGroup);
    const nextDefaultAnchor: SettingsSectionId =
      nextGroup === "basic" ? "general" : "sentinel";
    setActiveAnchor(nextDefaultAnchor);
    ignoreScrollSpyUntilRef.current = Date.now() + 500;
    if (scrollContainerRef.current) {
      scrollContainerRef.current.scrollTop = 0;
    }
  }, []);

  const handleSwitchSettingsGroup = useCallback(
    (nextGroup: SettingsGroupTab) => {
      if (nextGroup === settingsGroup) return;
      if (
        settingsGroup === "advanced" &&
        nextGroup === "basic" &&
        hasAdvancedEditorDraft
      ) {
        setPendingSwitchGroup(nextGroup);
        return;
      }
      applySwitchSettingsGroup(nextGroup);
    },
    [applySwitchSettingsGroup, hasAdvancedEditorDraft, settingsGroup],
  );

  useEffect(() => {
    if (!initialAnchor) return;
    jumpToSection(initialAnchor);
  }, [initialAnchor, anchorNonce, jumpToSection]);

  const handleScrollSync = useCallback(() => {
    if (Date.now() < ignoreScrollSpyUntilRef.current) return;
    const container = scrollContainerRef.current;
    if (!container) return;

    const visibleSections =
      settingsGroup === "basic" ? BASIC_SECTIONS : ADVANCED_SECTIONS;

    const nearBottom =
      container.scrollHeight > container.clientHeight &&
      container.scrollTop + container.clientHeight >=
        container.scrollHeight - 16;
    if (nearBottom) {
      const lastSection =
        visibleSections[visibleSections.length - 1] ?? "general";
      setActiveAnchor(lastSection);
      return;
    }

    const containerTop = container.getBoundingClientRect().top;
    let matched: SettingsSectionId = visibleSections[0] ?? "general";
    for (const id of visibleSections) {
      const el = getSectionElement(id);
      if (!el) continue;
      const relTop = el.getBoundingClientRect().top - containerTop;
      if (relTop <= 48) {
        matched = id;
      } else {
        break;
      }
    }
    setActiveAnchor(matched);
  }, [getSectionElement, settingsGroup]);

  // -------------------------------------------------------------------------
  // Handlers: Section 1 — Desktop General Preferences
  // -------------------------------------------------------------------------
  const handleSaveGeneralPreferences = async () => {
    const bridge = getDesktopBridge();
    if (typeof bridge.updateUserPreferences !== "function") return;
    const seq = ++prefsSeqRef.current;
    setSavingGeneral(true);
    setGeneralNotice(null);
    try {
      const saved = await bridge.updateUserPreferences({
        volume: selectedVolume,
        default_scan_mode: draftDefaultScanMode,
        auto_scan_on_startup: draftAutoScanOnStartup,
        remember_window_bounds: draftRememberWindowBounds,
        desktop_notifications_enabled: draftDesktopNotifications,
        notify_only_when_background: draftNotifyOnlyBackground,
      });
      if (prefsSeqRef.current !== seq) return;
      generalDirtyRef.current = false;
      setPrefsLoaded(saved);
      syncGeneralDraft(saved);
      onPreferencesUpdated(saved);
      setGeneralNotice({
        tone: "ok",
        text: "桌面通用偏好已保存并立即生效。",
      });
      onNotice?.("info", "桌面通用偏好已保存");
    } catch (err: unknown) {
      if (prefsSeqRef.current !== seq) return;
      setGeneralNotice({
        tone: "danger",
        text: `保存通用偏好失败：${normalizeCommandError(err).message}`,
      });
    } finally {
      if (prefsSeqRef.current === seq) {
        setSavingGeneral(false);
      }
    }
  };

  const handleDiscardGeneral = () => {
    if (!prefsLoaded) return;
    generalDirtyRef.current = false;
    syncGeneralDraft(prefsLoaded);
    setGeneralNotice(null);
  };

  // -------------------------------------------------------------------------
  // Handlers: Section 2 — V1.5 Windows Sentinel Service & USN Real-Time Monitor
  // -------------------------------------------------------------------------
  const handleToggleWatchedVolume = (vol: string) => {
    const norm = vol.trim().toUpperCase();
    setDraftWatchedVolumes((prev) => {
      const exists = prev.some((v) => v.toUpperCase() === norm);
      if (exists) {
        if (prev.length <= 1) return prev;
        return prev.filter((v) => v.toUpperCase() !== norm);
      }
      return [...prev, norm];
    });
    setSentinelNotice(null);
  };

  const handleInstallSentinel = async () => {
    const bridge = getDesktopBridge();
    if (typeof bridge.installSentinelService !== "function") return;
    setSentinelBusy(true);
    setSentinelNotice(null);
    try {
      const targetVols =
        draftWatchedVolumes.length > 0 ? draftWatchedVolumes : ["C:"];
      const next = await bridge.installSentinelService(targetVols);
      setLocalSentinelStatus(next);
      onSentinelStatusChanged?.(next);
      if (next.running && typeof bridge.getUsnTelemetry === "function") {
        void bridge
          .getUsnTelemetry(null)
          .then((snap) => onUsnTelemetryChanged?.(snap))
          .catch(() => {});
      }
      setSentinelNotice({
        tone: "ok",
        text: next.running
          ? `后台哨兵服务已安装并启动（PID ${next.pid ?? "—"}），后续扫盘与 USN 追踪全程免 UAC。`
          : "后台哨兵服务已注册，等待 Windows SCM 启动完成。",
      });
      onNotice?.("info", "后台哨兵服务已启用");
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      setSentinelNotice({
        tone: norm.code === "elevation_cancelled" ? "warn" : "danger",
        text:
          norm.code === "elevation_cancelled"
            ? "已取消管理员授权（UAC），未安装后台哨兵服务；仍可继续使用 V1 按需提权模式。"
            : `安装后台哨兵服务失败：${norm.message}`,
      });
    } finally {
      setSentinelBusy(false);
    }
  };

  const handleUninstallSentinel = async () => {
    const bridge = getDesktopBridge();
    if (typeof bridge.uninstallSentinelService !== "function") return;
    setSentinelBusy(true);
    setSentinelNotice(null);
    try {
      const next = await bridge.uninstallSentinelService(uninstallPurgeConfig);
      setLocalSentinelStatus(next);
      onSentinelStatusChanged?.(next);
      onUsnTelemetryChanged?.(null);
      setSentinelNotice({
        tone: "ok",
        text: uninstallPurgeConfig
          ? "后台哨兵服务已停止并彻底注销，%ProgramData%\\DiskPulse\\ 配置与缓存已清空。"
          : "后台哨兵服务已停止并注销（保留服务配置目录）。",
      });
      onNotice?.("info", "后台哨兵服务已卸载");
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      setSentinelNotice({
        tone: norm.code === "elevation_cancelled" ? "warn" : "danger",
        text:
          norm.code === "elevation_cancelled"
            ? "已取消管理员授权（UAC），后台哨兵服务保持原状。"
            : `卸载后台哨兵服务失败：${norm.message}`,
      });
    } finally {
      setSentinelBusy(false);
    }
  };

  const handleSaveSentinelConfig = async () => {
    if (
      hasSentinelValidationError ||
      sentinelPollCheck.value === null ||
      surge10mCheck.value === null ||
      surge1hCheck.value === null
    ) {
      return;
    }
    const bridge = getDesktopBridge();
    if (typeof bridge.updateUserPreferences !== "function") return;
    const seq = ++prefsSeqRef.current;
    setSavingSentinelPrefs(true);
    setSentinelNotice(null);
    try {
      const saved = await bridge.updateUserPreferences({
        volume: selectedVolume,
        sentinel_poll_interval_secs: sentinelPollCheck.value,
        minimize_to_tray_on_close: draftMinimizeToTray,
        surge_alert_toast_enabled: draftSurgeToastEnabled,
        surge_10m_threshold_mb: surge10mCheck.value,
        surge_1h_threshold_mb: surge1hCheck.value,
      });
      if (prefsSeqRef.current !== seq) return;

      if (
        localSentinelStatus?.running &&
        typeof bridge.updateSentinelWatchConfig === "function"
      ) {
        await bridge.updateSentinelWatchConfig(
          draftWatchedVolumes,
          surge10mCheck.value,
          surge1hCheck.value,
        );
        if (typeof bridge.getSentinelStatus === "function") {
          const refreshed = await bridge.getSentinelStatus();
          setLocalSentinelStatus(refreshed);
          onSentinelStatusChanged?.(refreshed);
        }
        if (typeof bridge.getUsnTelemetry === "function") {
          void bridge
            .getUsnTelemetry(null)
            .then((snap) => onUsnTelemetryChanged?.(snap))
            .catch(() => {});
        }
      }

      sentinelDirtyRef.current = false;
      setPrefsLoaded(saved);
      syncSentinelDraft(saved, draftWatchedVolumes);
      onPreferencesUpdated(saved);
      setSentinelNotice({
        tone: "ok",
        text: localSentinelStatus?.running
          ? "哨兵监控盘符、暴涨阈值与托盘偏好已保存并热同步至后台服务。"
          : "暴涨预警与托盘偏好已保存（安装并启动后台哨兵后自动生效）。",
      });
      onNotice?.("info", "哨兵与预警配置已保存");
    } catch (err: unknown) {
      if (prefsSeqRef.current !== seq) return;
      setSentinelNotice({
        tone: "danger",
        text: `保存哨兵配置失败：${normalizeCommandError(err).message}`,
      });
    } finally {
      if (prefsSeqRef.current === seq) {
        setSavingSentinelPrefs(false);
      }
    }
  };

  const handleDiscardSentinel = () => {
    if (!prefsLoaded) return;
    sentinelDirtyRef.current = false;
    syncSentinelDraft(
      prefsLoaded,
      localSentinelStatus?.watched_volumes &&
        localSentinelStatus.watched_volumes.length > 0
        ? localSentinelStatus.watched_volumes
        : ["C:"],
    );
    setSentinelNotice(null);
  };

  // -------------------------------------------------------------------------
  // Handlers: Section 2 — AI Engine (Memory-only Test + Explicit Save / Discard)
  // -------------------------------------------------------------------------
  // -------------------------------------------------------------------------
  // Handlers: Section 4 — Cleanup & Snapshot Preferences
  // -------------------------------------------------------------------------
  const handleSavePreferences = async () => {
    if (
      hasPrefsValidationError ||
      autoSnapHoursCheck.value === null ||
      autoSnapMaxCheck.value === null
    ) {
      return;
    }
    const bridge = getDesktopBridge();
    if (typeof bridge.updateUserPreferences !== "function") return;
    const seq = ++prefsSeqRef.current;
    setSavingPrefs(true);
    setPrefsNotice(null);
    try {
      const saved = await bridge.updateUserPreferences({
        volume: selectedVolume,
        default_clean_mode: draftCleanMode === "smart" ? null : draftCleanMode,
        default_quarantine_policy: draftQuarantinePolicy,
        default_migrate_drive: draftMigrateDrive.trim() || null,
        auto_snapshot_enabled: draftAutoSnapEnabled,
        auto_snapshot_interval_hours: autoSnapHoursCheck.value,
        auto_snapshot_max_unpinned_per_volume: autoSnapMaxCheck.value,
      });
      if (prefsSeqRef.current !== seq) return;
      prefsDirtyRef.current = false;
      setPrefsLoaded(saved);
      syncPrefsDraft(saved);
      onPreferencesUpdated(saved);
      setPrefsNotice({
        tone: "ok",
        text: "清理、搬家与自动快照偏好已保存并立即生效。",
      });
      onNotice?.("info", "偏好设置已保存");
    } catch (err: unknown) {
      if (prefsSeqRef.current !== seq) return;
      setPrefsNotice({
        tone: "danger",
        text: `保存偏好失败：${normalizeCommandError(err).message}`,
      });
    } finally {
      if (prefsSeqRef.current === seq) {
        setSavingPrefs(false);
      }
    }
  };

  const handleDiscardPreferences = () => {
    if (!prefsLoaded) return;
    prefsDirtyRef.current = false;
    syncPrefsDraft(prefsLoaded);
    setPrefsNotice(null);
  };

  // -------------------------------------------------------------------------
  // Handlers: Section 4 — Add Ignored Folder via Native Folder Picker
  // -------------------------------------------------------------------------
  const handlePickAndAddIgnoredFolder = async () => {
    const bridge = getDesktopBridge();
    if (typeof bridge.pickFolder !== "function") {
      setIgnoreAddError("当前运行桥接不支持系统文件夹选择弹窗。");
      return;
    }
    setPickingIgnoreDir(true);
    setIgnoreAddError(null);
    try {
      const picked = await bridge.pickFolder(
        "选择要加入忽略白名单的本地文件夹",
        `${selectedVolume}\\`,
      );
      if (!picked) {
        return;
      }
      const note = ignoreNoteInput.trim() || null;
      const ok = await onAddIgnoredPath(picked, note);
      if (ok !== false) {
        setIgnoreNoteInput("");
      }
    } catch (err: unknown) {
      setIgnoreAddError(normalizeCommandError(err).message);
    } finally {
      setPickingIgnoreDir(false);
    }
  };

  const hasBasicDirty = generalDirty || prefsDirty;
  const hasAdvancedDirty = sentinelDirty || hasAdvancedEditorDraft;

  return (
    <main
      className="main-pane settings-pane"
      aria-label="设置"
      data-testid="settings-page"
    >
      <header className="settings-header">
        <div className="settings-header-title">
          <div className="settings-title-row">
            <Settings size={16} aria-hidden="true" />
            <h1 className="page-heading">设置</h1>
            <div
              className="seg-ctrl settings-group-switch"
              role="tablist"
              aria-label="设置分类"
            >
              <button
                type="button"
                role="tab"
                aria-selected={settingsGroup === "basic"}
                className={`seg-btn ${settingsGroup === "basic" ? "active" : ""}`}
                onClick={() => handleSwitchSettingsGroup("basic")}
                data-testid="settings-tab-basic"
              >
                <span>基础设置</span>
                {hasBasicDirty && (
                  <span className="settings-tab-dirty-dot" aria-hidden="true" />
                )}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={settingsGroup === "advanced"}
                className={`seg-btn ${settingsGroup === "advanced" ? "active" : ""}`}
                onClick={() => handleSwitchSettingsGroup("advanced")}
                data-testid="settings-tab-advanced"
              >
                <span>高级与自动化</span>
                {hasAdvancedDirty && (
                  <span className="settings-tab-dirty-dot" aria-hidden="true" />
                )}
              </button>
            </div>
            {hasUnsavedChanges && (
              <span
                className="meta-chip is-dirty"
                data-testid="settings-global-dirty-badge"
              >
                有未保存修改
              </span>
            )}
          </div>
        </div>

        <nav className="seg-ctrl settings-anchor-nav" aria-label="设置分区跳转">
          {settingsGroup === "basic" ? (
            <>
              <button
                type="button"
                className={`seg-btn ${activeAnchor === "general" ? "active" : ""}`}
                onClick={() => jumpToSection("general")}
                data-testid="settings-nav-general"
              >
                外观与常规
              </button>
              <button
                type="button"
                className={`seg-btn ${activeAnchor === "preferences" ? "active" : ""}`}
                onClick={() => jumpToSection("preferences")}
                data-testid="settings-nav-preferences"
              >
                清理与隔离
              </button>
              <button
                type="button"
                className={`seg-btn ${activeAnchor === "ignored" ? "active" : ""}`}
                onClick={() => jumpToSection("ignored")}
                data-testid="settings-nav-ignored"
              >
                忽略列表 ({ignoredEntries.length})
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                className={`seg-btn ${activeAnchor === "sentinel" ? "active" : ""}`}
                onClick={() => jumpToSection("sentinel")}
                data-testid="settings-nav-sentinel"
              >
                后台监控
              </button>
              <button
                type="button"
                className={`seg-btn ${activeAnchor === "autopilot" ? "active" : ""}`}
                onClick={() => jumpToSection("autopilot")}
                data-testid="settings-nav-autopilot"
              >
                定时与 CLI
              </button>
              <button
                type="button"
                className={`seg-btn ${activeAnchor === "rules" ? "active" : ""}`}
                onClick={() => jumpToSection("rules")}
                data-testid="settings-nav-rules"
              >
                个人规则
              </button>
              <button
                type="button"
                className={`seg-btn ${activeAnchor === "playbooks" ? "active" : ""}`}
                onClick={() => jumpToSection("playbooks")}
                data-testid="settings-nav-playbooks"
              >
                自定义剧本 ({loadedPlaybooks.length})
              </button>
            </>
          )}
        </nav>
      </header>

      <div
        ref={scrollContainerRef}
        className="settings-scroll"
        onScroll={handleScrollSync}
        data-testid="settings-scroll-container"
      >
        {settingsGroup === "basic" && (
        <section
          ref={generalSectionRef}
          id="general"
          className={`card settings-section ${generalDirty ? "is-dirty-section" : ""}`}
          aria-labelledby="settings-sec-general"
          data-testid="settings-section-general"
        >
          <div className="settings-sec-head">
            <div>
              <h2 id="settings-sec-general" className="settings-sec-title">
                <Monitor size={15} aria-hidden="true" />
                <span>外观与常规</span>
                {generalDirty && (
                  <span
                    className="meta-chip is-dirty"
                    data-testid="settings-dirty-badge-general"
                  >
                    未保存修改
                  </span>
                )}
              </h2>
              <p className="detail-muted">
                控制外观主题、默认扫描方式、启动自动扫描、窗口位置记忆与桌面通知。
              </p>
            </div>
          </div>

          <div className="settings-form-stack">
            <div className="settings-grid-2">
              <div className="ai-field">
                <span>界面主题（与顶栏实时双向同步）</span>
                <div
                  className="seg-ctrl"
                  role="radiogroup"
                  aria-label="选择界面主题"
                >
                  <button
                    type="button"
                    role="radio"
                    aria-checked={theme === "dark"}
                    className={`seg-btn ${theme === "dark" ? "active" : ""}`}
                    onClick={() => void onChangeTheme?.("dark")}
                    disabled={themeBusy || !onChangeTheme}
                    data-testid="settings-theme-dark"
                  >
                    <Moon size={12} aria-hidden="true" />
                    <span>暗色（默认）</span>
                  </button>
                  <button
                    type="button"
                    role="radio"
                    aria-checked={theme === "light"}
                    className={`seg-btn ${theme === "light" ? "active" : ""}`}
                    onClick={() => void onChangeTheme?.("light")}
                    disabled={themeBusy || !onChangeTheme}
                    data-testid="settings-theme-light"
                  >
                    <Sun size={12} aria-hidden="true" />
                    <span>亮色</span>
                  </button>
                </div>
              </div>

              <label className="ai-field">
                <span>默认扫描方式</span>
                <select
                  className="select-input"
                  value={draftDefaultScanMode}
                  onChange={(e) => {
                    setDraftDefaultScanMode(e.target.value as DefaultScanMode);
                    setGeneralNotice(null);
                  }}
                  disabled={savingGeneral}
                  data-testid="select-default-scan-mode"
                >
                  <option value="mft_preferred">
                    极速扫描（优先 NTFS $MFT，按需提权）
                  </option>
                  <option value="walk_fallback">
                    普通模式扫描（免管理员权限并行遍历）
                  </option>
                </select>
                <span className="detail-muted">
                  决定顶栏主扫描按钮及「启动自动扫描」默认使用的扫盘方式。
                </span>
              </label>
            </div>

            <div className="settings-checkbox-group">
              <label className="settings-checkbox-row">
                <input
                  type="checkbox"
                  checked={draftAutoScanOnStartup}
                  onChange={(e) => {
                    setDraftAutoScanOnStartup(e.target.checked);
                    setGeneralNotice(null);
                  }}
                  disabled={savingGeneral}
                  data-testid="checkbox-auto-scan-on-startup"
                />
                <span>
                  启动时自动扫描默认卷（默认关闭以避免冷启动意外弹出 UAC；开启后将按上方「默认扫描方式」自动扫描）
                </span>
              </label>

              <label className="settings-checkbox-row">
                <input
                  type="checkbox"
                  checked={draftRememberWindowBounds}
                  onChange={(e) => {
                    setDraftRememberWindowBounds(e.target.checked);
                    setGeneralNotice(null);
                  }}
                  disabled={savingGeneral}
                  data-testid="checkbox-remember-window-bounds"
                />
                <span>
                  记住窗口尺寸与屏幕位置（重启时自动校验在线显示器工作区，拔除外接屏后自动居中防跑飞）
                </span>
              </label>

              <label className="settings-checkbox-row">
                <input
                  type="checkbox"
                  checked={draftDesktopNotifications}
                  onChange={(e) => {
                    setDraftDesktopNotifications(e.target.checked);
                    setGeneralNotice(null);
                  }}
                  disabled={savingGeneral}
                  data-testid="checkbox-desktop-notifications"
                />
                <span>
                  长耗时任务完成或失败时发送 Windows 原生桌面通知（零注册表残留、自动遵守系统勿扰模式）
                </span>
              </label>

              <label className="settings-checkbox-row settings-checkbox-indented">
                <input
                  type="checkbox"
                  checked={draftNotifyOnlyBackground}
                  onChange={(e) => {
                    setDraftNotifyOnlyBackground(e.target.checked);
                    setGeneralNotice(null);
                  }}
                  disabled={savingGeneral || !draftDesktopNotifications}
                  data-testid="checkbox-notify-only-background"
                />
                <span>仅当窗口处于后台非聚焦状态时弹出系统通知（避免前台双弹窗打扰）</span>
              </label>
            </div>

            <div className="settings-action-bar">
              <button
                type="button"
                className={`btn btn-sm btn-primary ${generalDirty ? "is-dirty-cta" : ""}`}
                onClick={() => void handleSaveGeneralPreferences()}
                disabled={savingGeneral}
                data-testid="btn-save-general-preferences"
              >
                {savingGeneral ? (
                  <Loader2 size={12} className="spin" aria-hidden="true" />
                ) : (
                  <Save size={12} aria-hidden="true" />
                )}
                <span>{generalDirty ? "保存更改" : "保存通用设置"}</span>
              </button>
              {generalDirty && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={handleDiscardGeneral}
                  disabled={savingGeneral}
                  data-testid="btn-discard-general"
                >
                  <RotateCcw size={12} aria-hidden="true" />
                  <span>放弃修改</span>
                </button>
              )}
            </div>

            {generalNotice && (
              <div
                className={`callout ${generalNotice.tone} callout-compact`}
                role="status"
                data-testid="settings-general-notice"
              >
                <span>{generalNotice.text}</span>
              </div>
            )}

            <div
              className="settings-shortcuts-panel"
              data-testid="settings-shortcuts-panel"
            >
              <div className="settings-shortcuts-head">
                <Keyboard size={13} aria-hidden="true" />
                <span>键盘快捷键速查</span>
              </div>
              <div className="settings-shortcuts-grid">
                {KEYBOARD_SHORTCUTS.map((item) => (
                  <div key={item.keys} className="settings-shortcut-row">
                    <kbd className="shortcut-kbd mono">{item.keys}</kbd>
                    <span className="shortcut-scope">{item.scope}</span>
                    <span className="shortcut-desc">{item.description}</span>
                  </div>
                ))}
              </div>
            </div>

            {onCheckAppUpdates &&
              onDownloadAppUpdate &&
              onCancelAppUpdateDownload &&
              onInstallAppUpdate &&
              onUpdateAutoUpdatePrefs &&
              onOpenExternalUrl && (
                <AppUpdateSettingsSection
                  currentVersion={appVersion}
                  appUpdate={appUpdate}
                  checking={checkingAppUpdate}
                  downloadState={appUpdateDownload}
                  autoCheckEnabled={
                    (prefsLoaded ?? userPreferences)?.update_auto_check_enabled !==
                    false
                  }
                  includePrerelease={
                    (prefsLoaded ?? userPreferences)?.update_include_prerelease ===
                    true
                  }
                  skippedVersion={
                    (prefsLoaded ?? userPreferences)?.update_skipped_version ??
                    null
                  }
                  hasActiveTasks={hasActiveTasks}
                  onChangeAutoCheck={(enabled) =>
                    void onUpdateAutoUpdatePrefs({
                      update_auto_check_enabled: enabled,
                    })
                  }
                  onChangeIncludePrerelease={(include) =>
                    void onUpdateAutoUpdatePrefs({
                      update_include_prerelease: include,
                    })
                  }
                  onCheckNow={() => onCheckAppUpdates(true)}
                  onDownload={onDownloadAppUpdate}
                  onCancelDownload={onCancelAppUpdateDownload}
                  onInstall={onInstallAppUpdate}
                  onClearSkippedVersion={() =>
                    onUpdateAutoUpdatePrefs({ update_skipped_version: null })
                  }
                  onOpenReleaseUrl={onOpenExternalUrl}
                />
              )}
          </div>
        </section>
        )}

        {settingsGroup === "advanced" && (
          <>
        {/* ================================================================
            Advanced 1: Windows Sentinel Service & USN Real-Time Monitor
        ================================================================ */}
        <section
          ref={sentinelSectionRef}
          id="sentinel"
          className={`card settings-section ${sentinelDirty ? "is-dirty-section" : ""}`}
          aria-labelledby="settings-sec-sentinel"
          data-testid="settings-section-sentinel"
        >
          <div className="settings-sec-head">
            <div>
              <h2 id="settings-sec-sentinel" className="settings-sec-title">
                <Activity size={15} aria-hidden="true" />
                <span>后台实时监控（哨兵服务 · 可选）</span>
                {sentinelDirty && (
                  <span
                    className="meta-chip is-dirty"
                    data-testid="settings-dirty-badge-sentinel"
                  >
                    未保存修改
                  </span>
                )}
              </h2>
              <p className="detail-muted">
                绿色便携包默认不注册任何后台服务；仅在您主动点击安装并确认单次 UAC 后启用{" "}
                <code>DiskPulseService</code>，实现免 UAC 秒开、每日静默快照与异常暴涨 Toast 预警，支持随时一键彻底卸载（零残留）。
              </p>
            </div>
            <div className="settings-sec-badges">
              <span
                className={`meta-chip mono ${localSentinelStatus?.running ? "is-ok" : ""}`}
                data-testid="sentinel-status-badge"
              >
                <ShieldCheck size={11} aria-hidden="true" />
                <span>
                  {localSentinelStatus?.running
                    ? `运行中 · PID ${localSentinelStatus.pid ?? "—"}`
                    : localSentinelStatus?.installed
                      ? `已安装（${localSentinelStatus.state_label}）`
                      : "未安装（默认按需 UAC）"}
                </span>
              </span>
              {localSentinelStatus?.running &&
                (usnTelemetry?.service_memory_working_set_bytes ??
                  localSentinelStatus.service_memory_working_set_bytes) !=
                  null && (
                  <span className="meta-chip mono" data-testid="sentinel-memory-badge">
                    常驻内存{" "}
                    {formatBytes(
                      usnTelemetry?.service_memory_working_set_bytes ??
                        localSentinelStatus.service_memory_working_set_bytes ??
                        0,
                    )}{" "}
                    / &lt; 30 MB
                  </span>
                )}
            </div>
          </div>

          <div className="settings-form-stack">
            <div className="sentinel-lifecycle-bar">
              <div className="sentinel-watch-volumes">
                <span className="sentinel-field-label">监控 NTFS 固定卷：</span>
                <div className="sentinel-volume-pills">
                  {volumes
                    .filter(
                      (v) =>
                        v.drive_type.toLowerCase() === "fixed" && v.is_ntfs,
                    )
                    .map((v) => {
                      const checked = draftWatchedVolumes.some(
                        (item) =>
                          item.toUpperCase() === v.volume.toUpperCase(),
                      );
                      return (
                        <label
                          key={v.volume}
                          className={`sentinel-vol-chip ${checked ? "active" : ""}`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() =>
                              handleToggleWatchedVolume(v.volume)
                            }
                            disabled={sentinelBusy || savingSentinelPrefs}
                            data-testid={`checkbox-sentinel-vol-${v.volume}`}
                          />
                          <span className="mono">{v.volume}</span>
                          {v.label && (
                            <span className="detail-muted">{v.label}</span>
                          )}
                        </label>
                      );
                    })}
                </div>
              </div>

              <div className="settings-action-bar">
                {!localSentinelStatus?.installed ? (
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    onClick={() => void handleInstallSentinel()}
                    disabled={
                      sentinelBusy ||
                      localSentinelStatus?.service_exe_available === false
                    }
                    data-testid="btn-install-sentinel"
                    title={
                      localSentinelStatus?.service_exe_available === false
                        ? "未在程序目录检测到 DiskPulseSvc.exe"
                        : "弹出单次 UAC 注册并启动 DiskPulseService"
                    }
                  >
                    {sentinelBusy ? (
                      <Loader2 size={12} className="spin" aria-hidden="true" />
                    ) : (
                      <ShieldCheck size={12} aria-hidden="true" />
                    )}
                    <span>
                      {sentinelBusy
                        ? "正在安装服务…"
                        : "安装并启用后台哨兵（单次 UAC）"}
                    </span>
                  </button>
                ) : (
                  <>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      onClick={() => void handleUninstallSentinel()}
                      disabled={sentinelBusy}
                      data-testid="btn-uninstall-sentinel"
                    >
                      {sentinelBusy ? (
                        <Loader2
                          size={12}
                          className="spin"
                          aria-hidden="true"
                        />
                      ) : (
                        <Trash2 size={12} aria-hidden="true" />
                      )}
                      <span>
                        {sentinelBusy ? "正在卸载…" : "卸载后台哨兵"}
                      </span>
                    </button>
                    <label className="settings-checkbox-row">
                      <input
                        type="checkbox"
                        checked={uninstallPurgeConfig}
                        onChange={(e) =>
                          setUninstallPurgeConfig(e.target.checked)
                        }
                        disabled={sentinelBusy}
                        data-testid="checkbox-sentinel-purge-config"
                      />
                      <span>
                        彻底清除 <code>%ProgramData%\DiskPulse\</code>（零残留）
                      </span>
                    </label>
                  </>
                )}
              </div>
            </div>

            {localSentinelStatus?.service_exe_available === false && (
              <div className="callout warn callout-compact">
                <AlertTriangle size={14} aria-hidden="true" />
                <span>
                  当前同级目录未检测到 <code>DiskPulseSvc.exe</code>，请使用完整便携包或先执行 Release 构建后再安装后台哨兵。
                </span>
              </div>
            )}

            <div className="settings-grid-3">
              <label className="ai-field">
                <span>10 分钟暴涨阈值（MB · 256–102400）</span>
                <input
                  type="number"
                  min={256}
                  max={102400}
                  className={`text-input mono ${surge10mCheck.error ? "is-invalid" : ""}`}
                  value={draftSurge10mMbText}
                  onChange={(e) => {
                    setDraftSurge10mMbText(e.target.value);
                    setSentinelNotice(null);
                  }}
                  aria-invalid={Boolean(surge10mCheck.error)}
                  disabled={savingSentinelPrefs}
                  data-testid="input-surge-10m-mb"
                />
                {surge10mCheck.error && (
                  <span
                    className="field-error"
                    role="alert"
                    data-testid="error-surge-10m-mb"
                  >
                    {surge10mCheck.error}
                  </span>
                )}
              </label>

              <label className="ai-field">
                <span>1 小时暴涨阈值（MB · 512–512000）</span>
                <input
                  type="number"
                  min={512}
                  max={512000}
                  className={`text-input mono ${surge1hCheck.error ? "is-invalid" : ""}`}
                  value={draftSurge1hMbText}
                  onChange={(e) => {
                    setDraftSurge1hMbText(e.target.value);
                    setSentinelNotice(null);
                  }}
                  aria-invalid={Boolean(surge1hCheck.error)}
                  disabled={savingSentinelPrefs}
                  data-testid="input-surge-1h-mb"
                />
                {surge1hCheck.error && (
                  <span
                    className="field-error"
                    role="alert"
                    data-testid="error-surge-1h-mb"
                  >
                    {surge1hCheck.error}
                  </span>
                )}
              </label>

              <label className="ai-field">
                <span>遥测轮询间隔（秒 · 5–300）</span>
                <input
                  type="number"
                  min={5}
                  max={300}
                  className={`text-input mono ${sentinelPollCheck.error ? "is-invalid" : ""}`}
                  value={draftSentinelPollText}
                  onChange={(e) => {
                    setDraftSentinelPollText(e.target.value);
                    setSentinelNotice(null);
                  }}
                  aria-invalid={Boolean(sentinelPollCheck.error)}
                  disabled={savingSentinelPrefs}
                  data-testid="input-sentinel-poll-secs"
                />
                {sentinelPollCheck.error && (
                  <span
                    className="field-error"
                    role="alert"
                    data-testid="error-sentinel-poll-secs"
                  >
                    {sentinelPollCheck.error}
                  </span>
                )}
              </label>
            </div>

            <div className="settings-checkbox-group">
              <label className="settings-checkbox-row">
                <input
                  type="checkbox"
                  checked={draftSurgeToastEnabled}
                  onChange={(e) => {
                    setDraftSurgeToastEnabled(e.target.checked);
                    setSentinelNotice(null);
                  }}
                  disabled={savingSentinelPrefs}
                  data-testid="checkbox-surge-toast-enabled"
                />
                <span>
                  检测到 10 分钟 / 1 小时异常暴涨时弹出 Windows 原生 Toast 预警（复用桌面通知偏好与系统勿扰）
                </span>
              </label>

              <label className="settings-checkbox-row">
                <input
                  type="checkbox"
                  checked={draftMinimizeToTray}
                  onChange={(e) => {
                    setDraftMinimizeToTray(e.target.checked);
                    setSentinelNotice(null);
                  }}
                  disabled={savingSentinelPrefs}
                  data-testid="checkbox-minimize-to-tray"
                />
                <span>
                  当哨兵服务运行时，关闭主窗口最小化到系统托盘持续守护（左键托盘图标 0 秒唤醒，右键可「立即检查暴涨」或「彻底退出」）
                </span>
              </label>
            </div>

            <div className="settings-action-bar">
              <button
                type="button"
                className={`btn btn-sm btn-primary ${sentinelDirty ? "is-dirty-cta" : ""}`}
                onClick={() => void handleSaveSentinelConfig()}
                disabled={savingSentinelPrefs || hasSentinelValidationError}
                data-testid="btn-save-sentinel-config"
              >
                {savingSentinelPrefs ? (
                  <Loader2 size={12} className="spin" aria-hidden="true" />
                ) : (
                  <Save size={12} aria-hidden="true" />
                )}
                <span>
                  {sentinelDirty ? "保存更改" : "保存哨兵与预警配置"}
                </span>
              </button>
              {sentinelDirty && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={handleDiscardSentinel}
                  disabled={savingSentinelPrefs}
                  data-testid="btn-discard-sentinel"
                >
                  <RotateCcw size={12} aria-hidden="true" />
                  <span>放弃修改</span>
                </button>
              )}
            </div>

            {sentinelNotice && (
              <div
                className={`callout ${sentinelNotice.tone} callout-compact`}
                role="status"
                data-testid="settings-sentinel-notice"
              >
                <span>{sentinelNotice.text}</span>
              </div>
            )}
          </div>
        </section>

        {/* ================================================================
            Section 3: V1.8 Controlled Autopilot Schedules, Headless CLI & USN Muted Restore
        ================================================================ */}
        <section
          ref={autopilotSectionRef}
          id="autopilot"
          className="card settings-section"
          aria-labelledby="settings-sec-autopilot"
          data-testid="settings-section-autopilot"
        >
          <div className="settings-sec-head">
            <div>
              <h2 id="settings-sec-autopilot" className="settings-sec-title">
                <CalendarClock size={15} aria-hidden="true" />
                <span>定时任务与命令行（CLI）</span>
              </h2>
              <p className="detail-muted">
                默认仅只读预检（零变更），受控自动执行仅限窄白名单低危可逆动作并受策略指纹与单次熔断保护；
                <code>DiskPulseService</code> 永不执行定时删除，可选用户级计划任务以普通权限调用 <code>diskpulse-cli.exe</code>。
              </p>
            </div>
          </div>

          <AutopilotSettingsSection
            selectedVolume={selectedVolume}
            volumes={volumes}
            playbooks={loadedPlaybooks}
            onNotice={onNotice}
            onUsnAdvisoriesChanged={onUsnAdvisoriesChanged}
            onAutopilotMutated={onAutopilotMutated}
            onDraftDirtyChange={setAutopilotEditorDirty}
          />
        </section>
          </>
        )}

        {settingsGroup === "basic" && (
          <>
        {/* ================================================================
            Basic 2: Cleanup, Quarantine, Migrate Drive & Auto-Snapshot
        ================================================================ */}
        <section
          ref={prefsSectionRef}
          id="preferences"
          className={`card settings-section ${prefsDirty ? "is-dirty-section" : ""}`}
          aria-labelledby="settings-sec-prefs"
          data-testid="settings-section-preferences"
        >
          <div className="settings-sec-head">
            <div>
              <h2 id="settings-sec-prefs" className="settings-sec-title">
                <SlidersHorizontal size={15} aria-hidden="true" />
                <span>清理、搬家与隔离习惯</span>
                {prefsDirty && (
                  <span
                    className="meta-chip is-dirty"
                    data-testid="settings-dirty-badge-preferences"
                  >
                    未保存修改
                  </span>
                )}
              </h2>
              <p className="detail-muted">
                设置默认清理方式、隔离区位置、搬家目标盘与自动历史对比记录。
              </p>
            </div>
          </div>

          <div className="settings-form-stack">
            <div className="settings-grid-2">
              <label className="ai-field">
                <span>🟢 安全缓存默认清理方式</span>
                <select
                  className="select-input"
                  value={draftCleanMode}
                  onChange={(e) => {
                    setDraftCleanMode(
                      e.target.value as "smart" | BatchCleanMode,
                    );
                    setPrefsNotice(null);
                  }}
                  disabled={savingPrefs}
                  data-testid="select-default-clean-mode"
                >
                  <option value="smart">
                    智能默认（
                    {prefsLoaded?.has_cross_drive_quarantine_target
                      ? "当前多盘 -> 跨盘隔离 7 天可恢复"
                      : "当前单盘 -> 直接彻底清理"}
                    ）
                  </option>
                  <option value="quarantine">
                    固定默认：移入隔离区（7 天观察期可原位恢复）
                  </option>
                  <option value="direct_delete">
                    固定默认：直接彻底清理（不经隔离区，立即释放）
                  </option>
                </select>
                <span className="detail-muted">
                  智能默认在存在非源卷本地固定盘时优先跨盘隔离（既立刻实释 C 盘又可原位恢复），单盘机器默认直清避免同盘暂存误导。
                </span>
              </label>

              <label className="ai-field">
                <span>隔离区位置策略</span>
                <select
                  className="select-input"
                  value={draftQuarantinePolicy}
                  onChange={(e) => {
                    setDraftQuarantinePolicy(
                      e.target.value as QuarantineModePolicy,
                    );
                    setPrefsNotice(null);
                  }}
                  disabled={savingPrefs}
                  data-testid="select-quarantine-policy"
                >
                  <option value="auto">
                    自动优选（优先跨盘立即实释，无可用跨盘时同盘暂存）
                  </option>
                  <option value="force_cross_drive">
                    强制跨盘隔离（无足够跨盘空间时拦截提示）
                  </option>
                  <option value="force_same_drive">
                    始终同盘原子暂存（清空间需手动清空隔离区）
                  </option>
                </select>
                <span className="detail-muted">
                  到期满 7 天永不静默后台删除，仅在治理页高亮提醒由您手动确认清空。
                </span>
              </label>
            </div>

            <div className="settings-grid-3">
              <label className="ai-field">
                <span>默认搬家目标盘</span>
                <select
                  className="select-input mono"
                  value={draftMigrateDrive}
                  onChange={(e) => {
                    setDraftMigrateDrive(e.target.value);
                    setPrefsNotice(null);
                  }}
                  disabled={savingPrefs}
                  data-testid="select-default-migrate-drive"
                >
                  <option value="">自动选择可用空间最大的非源 NTFS 盘</option>
                  {fixedDrives.map((d) => (
                    <option key={d.volume} value={d.volume}>
                      {d.volume}
                      {d.label ? ` ${d.label}` : ""} · 剩{" "}
                      {formatBytes(d.free_bytes)} ({d.filesystem})
                    </option>
                  ))}
                </select>
              </label>

              <label className="ai-field">
                <span>自动基线快照间隔（小时 · 1–720）</span>
                <input
                  type="number"
                  min={1}
                  max={720}
                  className={`text-input mono ${autoSnapHoursCheck.error ? "is-invalid" : ""}`}
                  value={draftAutoSnapHoursText}
                  onChange={(e) => {
                    setDraftAutoSnapHoursText(e.target.value);
                    setPrefsNotice(null);
                  }}
                  aria-invalid={Boolean(autoSnapHoursCheck.error)}
                  disabled={savingPrefs || !draftAutoSnapEnabled}
                  data-testid="input-auto-snapshot-hours"
                />
                {autoSnapHoursCheck.error && (
                  <span
                    className="field-error"
                    role="alert"
                    data-testid="error-auto-snapshot-hours"
                  >
                    {autoSnapHoursCheck.error}
                  </span>
                )}
              </label>

              <label className="ai-field">
                <span>单卷未钉选快照保留上限（3–100）</span>
                <input
                  type="number"
                  min={3}
                  max={100}
                  className={`text-input mono ${autoSnapMaxCheck.error ? "is-invalid" : ""}`}
                  value={draftAutoSnapMaxText}
                  onChange={(e) => {
                    setDraftAutoSnapMaxText(e.target.value);
                    setPrefsNotice(null);
                  }}
                  aria-invalid={Boolean(autoSnapMaxCheck.error)}
                  disabled={savingPrefs || !draftAutoSnapEnabled}
                  data-testid="input-auto-snapshot-max"
                />
                {autoSnapMaxCheck.error && (
                  <span
                    className="field-error"
                    role="alert"
                    data-testid="error-auto-snapshot-max"
                  >
                    {autoSnapMaxCheck.error}
                  </span>
                )}
              </label>
            </div>

            <label className="settings-checkbox-row">
              <input
                type="checkbox"
                checked={draftAutoSnapEnabled}
                onChange={(e) => {
                  setDraftAutoSnapEnabled(e.target.checked);
                  setPrefsNotice(null);
                }}
                disabled={savingPrefs}
                data-testid="checkbox-auto-snapshot-enabled"
              />
              <span>
                启用自动基线快照（首次扫卷或距上次快照超过设定小时数自动保存，超出上限仅淘汰最旧未钉选快照，<strong>钉选快照永不淘汰</strong>）
              </span>
            </label>

            <div className="settings-action-bar">
              <button
                type="button"
                className={`btn btn-sm btn-primary ${prefsDirty ? "is-dirty-cta" : ""}`}
                onClick={() => void handleSavePreferences()}
                disabled={savingPrefs || hasPrefsValidationError}
                data-testid="btn-save-user-preferences"
              >
                {savingPrefs ? (
                  <Loader2 size={12} className="spin" aria-hidden="true" />
                ) : (
                  <Save size={12} aria-hidden="true" />
                )}
                <span>{prefsDirty ? "保存更改" : "保存偏好设置"}</span>
              </button>
              {prefsDirty && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={handleDiscardPreferences}
                  disabled={savingPrefs}
                  data-testid="btn-discard-preferences"
                >
                  <RotateCcw size={12} aria-hidden="true" />
                  <span>放弃修改</span>
                </button>
              )}
            </div>

            {prefsNotice && (
              <div
                className={`callout ${prefsNotice.tone} callout-compact`}
                role="status"
                data-testid="settings-prefs-notice"
              >
                <span>{prefsNotice.text}</span>
              </div>
            )}
          </div>
        </section>

        {/* ================================================================
            Section 4: Ignored Paths Whitelist (reuses IgnoredPathsPanel)
        ================================================================ */}
        <section
          ref={ignoredSectionRef}
          id="ignored"
          className="card settings-section"
          aria-labelledby="settings-sec-ignored"
          data-testid="settings-section-ignored"
        >
          <div className="settings-sec-head">
            <div>
              <h2 id="settings-sec-ignored" className="settings-sec-title">
                <EyeOff size={15} aria-hidden="true" />
                <span>已忽略的文件夹</span>
              </h2>
              <p className="detail-muted">
                可在此恢复已忽略路径，或通过系统原生文件夹选择器新增需要长期忽略的目录（禁止忽略整个盘符根目录）。
              </p>
            </div>
            <div className="settings-ignore-add-row">
              <input
                type="text"
                className="text-input settings-ignore-note-input"
                value={ignoreNoteInput}
                onChange={(e) => setIgnoreNoteInput(e.target.value)}
                placeholder="可选备注（如：项目构建保留）"
                disabled={pickingIgnoreDir}
                data-testid="input-settings-ignore-note"
              />
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() => void handlePickAndAddIgnoredFolder()}
                disabled={pickingIgnoreDir}
                data-testid="btn-settings-add-ignored-folder"
              >
                {pickingIgnoreDir ? (
                  <Loader2 size={12} className="spin" aria-hidden="true" />
                ) : (
                  <FolderPlus size={12} aria-hidden="true" />
                )}
                <span>添加忽略文件夹…</span>
              </button>
            </div>
          </div>

          {ignoreAddError && (
            <div className="callout danger callout-compact" role="alert">
              <AlertTriangle size={14} aria-hidden="true" />
              <span>{ignoreAddError}</span>
            </div>
          )}

          <IgnoredPathsPanel
            entries={ignoredEntries}
            selectedVolume={selectedVolume}
            onRestorePath={onRestoreIgnoredPath}
            onOpenInExplorer={onOpenInExplorer}
          />
        </section>
          </>
        )}

        {settingsGroup === "advanced" && (
          <>
        {/* ================================================================
            Advanced 3: Personal YAML Rules & Data Directory (reuses UserRulesPanel)
        ================================================================ */}
        <section
          ref={rulesSectionRef}
          id="rules"
          className="card settings-section"
          aria-labelledby="settings-sec-rules"
          data-testid="settings-section-rules"
        >
          <div className="settings-sec-head">
            <div>
              <h2 id="settings-sec-rules" className="settings-sec-title">
                <Code2 size={15} aria-hidden="true" />
                <span>个人识别规则</span>
              </h2>
              <p className="detail-muted">
                管理 <code>&lt;data_dir&gt;/rules/</code> 中的个人 YAML 规则（删除后立即热重载分类，内置开源规则受保护不可删除）。
              </p>
            </div>
          </div>

          <UserRulesPanel
            refreshSignal={rulesRefreshSignal}
            onRuleDeleted={onRuleDeleted}
            onNotice={onNotice}
          />
        </section>

        {/* ================================================================
            Advanced 4: User Custom YAML Playbooks (Closed Recipe Enum, Zero Shell)
        ================================================================ */}
        <section
          ref={playbooksSectionRef}
          id="playbooks"
          className="card settings-section"
          aria-labelledby="settings-sec-playbooks"
          data-testid="settings-section-playbooks"
        >
          <div className="settings-sec-head">
            <div>
              <h2 id="settings-sec-playbooks" className="settings-sec-title">
                <BookOpen size={15} aria-hidden="true" />
                <span>自定义治理剧本</span>
              </h2>
              <p className="detail-muted">
                托管于 <code>&lt;data_dir&gt;/playbooks/*.yaml</code>，仅允许引用 8 类封闭 Recipe 枚举（严禁自定义 Shell 或外部命令），点击「一键预检」统一编译为带 TTL 与指纹的标准 ActionPlan。
              </p>
            </div>
          </div>

          <PlaybooksSettingsSection
            selectedVolume={selectedVolume}
            volumes={volumes}
            onOpenPlanLaunch={onOpenPlanLaunch}
            onPlaybooksChanged={setLoadedPlaybooks}
            onNotice={onNotice}
            onDraftDirtyChange={setPlaybooksEditorDirty}
          />
        </section>
          </>
        )}
      </div>

      {pendingSwitchGroup && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="settings-group-switch-title"
          data-testid="settings-group-switch-confirm"
        >
          <div className="modal-card modal-sm">
            <div className="modal-head">
              <h2 id="settings-group-switch-title" className="modal-title">
                切换页签将清空未保存的编辑器草稿
              </h2>
            </div>
            <div className="modal-body">
              <p className="detail-muted">
                「高级与自动化」中仍有正在编辑的定时任务或自定义剧本草稿。切换至「基础设置」后，尚未保存的编辑器内容将被放弃。
              </p>
            </div>
            <div className="modal-foot">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setPendingSwitchGroup(null)}
                data-testid="btn-settings-group-stay"
              >
                留在当前页签
              </button>
              <button
                type="button"
                className="btn btn-sm btn-danger"
                onClick={() => applySwitchSettingsGroup(pendingSwitchGroup)}
                data-testid="btn-settings-group-discard"
              >
                放弃草稿并切换
              </button>
            </div>
          </div>
        </div>
      )}
    </main>
  );
}
