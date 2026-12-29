import { AlertTriangle, Loader2, Square, X } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ActionFeedbackToast } from "./components/ActionFeedbackToast";
import { AppUpdateModal } from "./components/AppUpdateModal";
import { BatchCleanModal } from "./components/BatchCleanModal";
import { ContextActionMenu } from "./components/ContextActionMenu";
import {
  didActionRemoveOrReplaceSource,
  InspectorDrawer,
} from "./components/InspectorDrawer";
import { SideRail } from "./components/SideRail";
import { StatusBar } from "./components/StatusBar";
import { TopBar } from "./components/TopBar";
import { useRowActionController } from "./hooks/useRowActionController";
import { ExplorerPage } from "./pages/ExplorerPage";
import type { SoftwarePlanLaunchParams } from "./components/SoftwareUsageView";
import {
  GovernancePage,
  type GovernanceReclaimSummary,
} from "./pages/GovernancePage";
import { HomePage, type ScanErrorBanner } from "./pages/HomePage";
import { SettingsPage } from "./pages/SettingsPage";
import { getDesktopBridge, normalizeCommandError } from "./services/bridge";
import { formatBytes, formatCount } from "./services/format";
import {
  notifyLongTaskIfEligible,
  truncatePathForNotification,
} from "./services/notifications";
import { normalizeIgnorePathKey } from "./services/rowActions";
import type {
  ActionExecutionResultDto,
  AppBootstrapDto,
  AppUpdateCheckResultDto,
  AppUpdateDownloadStateDto,
  AppUpdateInstallResultDto,
  BatchCleanMode,
  BatchCleanTargetInput,
  BatchSafeCleanResultDto,
  DataDirOpenTarget,
  ExplorerLaunchIntent,
  ExplorerRiskFilter,
  ExplorerViewMode,
  GovernanceAuditSubView,
  GovernanceTabId,
  HelperStatus,
  HomeOverviewDto,
  InspectorPlanLaunchRef,
  InspectorTargetRef,
  LargeFileExtensionGroup,
  NativeRelocationSubView,
  NavTabId,
  OperationProgressEventDto,
  PathHashHex,
  PlanReceipt,
  QuarantineModePolicy,
  RemediationActionRequest,
  SentinelServiceStatusDto,
  SessionReclaimStats,
  SettingsSectionId,
  ThemeMode,
  UserPreferencesDto,
  UserRuleMutationResultDto,
  UsnAdvisorySnoozePreset,
  UsnGovernanceAdvisoryDto,
  UsnGovernanceAdvisoryListDto,
  UsnSurgeAlert,
  UsnTelemetrySnapshot,
  VolumeDriveInfo,
  VolumeRailMeta,
} from "./types/ipc";

function hasCrossDriveQuarantineTargetForVolume(
  volume: string,
  volumes: VolumeDriveInfo[],
): boolean {
  const canonical = volume.trim().toUpperCase().replace(/\\+$/, "");
  return volumes.some(
    (v) =>
      v.drive_type.toLowerCase() === "fixed" &&
      v.volume.toUpperCase() !== canonical &&
      v.free_bytes > 0,
  );
}

function applyThemeToDocument(theme: ThemeMode): void {
  if (typeof document !== "undefined") {
    document.documentElement.dataset.theme = theme;
  }
}

export function App() {
  const [bootstrap, setBootstrap] = useState<AppBootstrapDto | null>(null);
  const [volumes, setVolumes] = useState<VolumeDriveInfo[]>([]);
  const [helperStatus, setHelperStatus] = useState<HelperStatus | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<NavTabId>("home");
  const [selectedVolume, setSelectedVolume] = useState<string>("C:");
  const [theme, setTheme] = useState<ThemeMode>("dark");
  const [themeBusy, setThemeBusy] = useState(false);

  const [overview, setOverview] = useState<HomeOverviewDto | null>(null);
  const [loadingOverview, setLoadingOverview] = useState(false);
  const [baseSnapshotByVolume, setBaseSnapshotByVolume] = useState<
    Record<string, string | undefined>
  >({});

  const [scanning, setScanning] = useState(false);
  const [activeScanTaskId, setActiveScanTaskId] = useState<string | null>(null);
  const [scanProgress, setScanProgress] =
    useState<OperationProgressEventDto | null>(null);
  const [cancellingScan, setCancellingScan] = useState(false);
  const [scanError, setScanError] = useState<ScanErrorBanner | null>(null);
  const [releasingHelper, setReleasingHelper] = useState(false);

  // V1.5 Resident Windows Sentinel Service & USN Telemetry State
  const [sentinelStatus, setSentinelStatus] =
    useState<SentinelServiceStatusDto | null>(null);
  const [usnTelemetry, setUsnTelemetry] =
    useState<UsnTelemetrySnapshot | null>(null);
  const [usnAdvisories, setUsnAdvisories] =
    useState<UsnGovernanceAdvisoryListDto | null>(null);
  const [usnAdvisoryBusyKey, setUsnAdvisoryBusyKey] = useState<string | null>(
    null,
  );

  // V2.0 GitHub Releases Self-Update State
  const [appUpdate, setAppUpdate] = useState<AppUpdateCheckResultDto | null>(
    null,
  );
  const [checkingAppUpdate, setCheckingAppUpdate] = useState(false);
  const [appUpdateDownload, setAppUpdateDownload] =
    useState<AppUpdateDownloadStateDto | null>(null);
  const [updateModalOpen, setUpdateModalOpen] = useState(false);
  const autoCheckTriggeredRef = useRef(false);
  const usnAdvisoriesReqSeqRef = useRef(0);

  const [snapshotCreateOpen, setSnapshotCreateOpen] = useState(false);
  const [snapshotBusy, setSnapshotBusy] = useState(false);
  const [snapshotError, setSnapshotError] = useState<string | null>(null);
  const [scanRevision, setScanRevision] = useState(0);
  const [explorerIntent, setExplorerIntent] =
    useState<ExplorerLaunchIntent | null>(null);

  // P3.5 Unified Inspector Drawer & Batch 🟢 Safe Clean State (E2.1 persisted preferences)
  const [inspectedTarget, setInspectedTarget] =
    useState<InspectorTargetRef | null>(null);
  const [userPreferences, setUserPreferences] =
    useState<UserPreferencesDto | null>(null);
  const [quarantinePolicy, setQuarantinePolicy] =
    useState<QuarantineModePolicy>("auto");
  const [batchCleanMode, setBatchCleanMode] =
    useState<BatchCleanMode>("direct_delete");
  const [batchSelectedMap, setBatchSelectedMap] = useState<
    Record<PathHashHex, BatchCleanTargetInput>
  >({});
  const [batchModalOpen, setBatchModalOpen] = useState(false);
  const [remediatedPaths, setRemediatedPaths] = useState<Set<string>>(
    () => new Set(),
  );
  // E3.5 Honest per-volume session reclaim statistics & SideRail drive status metadata
  const [sessionStatsByVolume, setSessionStatsByVolume] = useState<
    Record<string, SessionReclaimStats>
  >({});
  const [volumeMetaByDrive, setVolumeMetaByDrive] = useState<
    Record<string, VolumeRailMeta>
  >({});
  // P3.6 Governance & Safety Net live badge + refresh sync
  const [governanceTab, setGovernanceTab] =
    useState<GovernanceTabId>("quarantine");
  const [governanceEnvSubView, setGovernanceEnvSubView] =
    useState<NativeRelocationSubView>("config");
  const [governanceAuditSubView, setGovernanceAuditSubView] =
    useState<GovernanceAuditSubView>("logs");
  const [governanceBadgeCount, setGovernanceBadgeCount] = useState(0);
  const [governanceHasAlert, setGovernanceHasAlert] = useState(false);
  const [governanceRevision, setGovernanceRevision] = useState(0);

  const [rulesRevision, setRulesRevision] = useState(0);
  const [settingsAnchor, setSettingsAnchor] = useState<{
    section: SettingsSectionId;
    nonce: number;
  } | null>(null);
  const [pendingSettingsLeave, setPendingSettingsLeave] = useState<
    | { kind: "tab"; tab: NavTabId; governanceTab?: GovernanceTabId }
    | { kind: "volume"; volume: string }
    | { kind: "quick_snapshot" }
    | null
  >(null);

  const overviewReqIdRef = useRef(0);
  const govBadgeReqIdRef = useRef(0);
  const activeTabRef = useRef(activeTab);
  const activeVolumeRef = useRef(selectedVolume);
  const baseSnapshotByVolumeRef = useRef(baseSnapshotByVolume);
  const settingsDirtyRef = useRef(false);
  const settingsAnchorNonceRef = useRef(0);
  const startupAutoScanTriggeredRef = useRef(false);
  const sentinelSyncTriggeredRef = useRef(false);
  const sentinelStatusRef = useRef<SentinelServiceStatusDto | null>(null);
  const notifiedAlertIdsRef = useRef<Set<string>>(new Set());
  const userPreferencesRef = useRef<UserPreferencesDto | null>(null);
  const scanningRef = useRef(false);
  const scanSeqRef = useRef(0);
  const intentNonceRef = useRef(0);

  useEffect(() => {
    userPreferencesRef.current = userPreferences;
  }, [userPreferences]);

  const handleSettingsDirtyChange = useCallback((dirty: boolean) => {
    settingsDirtyRef.current = dirty;
  }, []);

  useEffect(() => {
    activeTabRef.current = activeTab;
  }, [activeTab]);

  useEffect(() => {
    baseSnapshotByVolumeRef.current = baseSnapshotByVolume;
  }, [baseSnapshotByVolume]);

  const volumesRef = useRef(volumes);
  useEffect(() => {
    volumesRef.current = volumes;
  }, [volumes]);

  const seedBaselineFreeForVolume = useCallback(
    (vol: string, freeBytes: number) => {
      const volKey = vol.trim().toUpperCase().replace(/\\+$/, "");
      if (!volKey) return;
      setSessionStatsByVolume((prev) => {
        if (prev[volKey]) return prev;
        return {
          ...prev,
          [volKey]: {
            baselineFreeBytes: Math.max(0, freeBytes),
            reclaimedBytes: 0,
            stagedPendingBytes: 0,
            actionsCount: 0,
          },
        };
      });
    },
    [],
  );

  const recordSessionGovernanceDelta = useCallback(
    (
      vol: string,
      opts: {
        reclaimedBytes?: number;
        stagedPendingBytes?: number;
        purgedStagedBytes?: number;
        actionsDelta?: number;
      },
    ) => {
      const volKey = vol.trim().toUpperCase().replace(/\\+$/, "");
      if (!volKey) return;
      const reclaimedDelta = Math.max(0, opts.reclaimedBytes ?? 0);
      const stagedDelta = Math.max(0, opts.stagedPendingBytes ?? 0);
      const purgedStaged = Math.max(0, opts.purgedStagedBytes ?? 0);
      const actionsDelta = Math.max(0, opts.actionsDelta ?? 0);
      if (
        reclaimedDelta === 0 &&
        stagedDelta === 0 &&
        purgedStaged === 0 &&
        actionsDelta === 0
      ) {
        return;
      }
      setSessionStatsByVolume((prev) => {
        const existing = prev[volKey];
        const fallbackFree =
          volumesRef.current.find(
            (v) => v.volume.trim().toUpperCase() === volKey,
          )?.free_bytes ?? 0;
        const base = existing ?? {
          baselineFreeBytes: Math.max(0, fallbackFree),
          reclaimedBytes: 0,
          stagedPendingBytes: 0,
          actionsCount: 0,
        };
        return {
          ...prev,
          [volKey]: {
            baselineFreeBytes: base.baselineFreeBytes,
            reclaimedBytes: base.reclaimedBytes + reclaimedDelta,
            stagedPendingBytes: Math.max(
              0,
              base.stagedPendingBytes + stagedDelta - purgedStaged,
            ),
            actionsCount: base.actionsCount + actionsDelta,
          },
        };
      });
    },
    [],
  );

  const loadHomeOverview = useCallback(
    async (volume: string, baseSnapshotId?: string | null) => {
      const reqId = ++overviewReqIdRef.current;
      setLoadingOverview(true);
      try {
        const data = await getDesktopBridge().getHomeOverview(
          volume,
          baseSnapshotId ?? null,
        );
        if (overviewReqIdRef.current !== reqId) return;
        setOverview(data);
        setSnapshotError(null);
        const volKey = data.volume.trim().toUpperCase().replace(/\\+$/, "");
        if (volKey) {
          setVolumeMetaByDrive((prev) => {
            const existing = prev[volKey];
            return {
              ...prev,
              [volKey]: {
                scannedAtMs: data.summary?.scanned_at ?? existing?.scannedAtMs ?? null,
                hasSnapshot: data.snapshots.length > 0,
                reclaimableBytes: data.summary
                  ? data.reclaimable_estimate_bytes
                  : (existing?.reclaimableBytes ?? null),
              },
            };
          });
          if (data.summary) {
            seedBaselineFreeForVolume(volKey, data.summary.free_bytes);
          }
        }
      } catch (err: unknown) {
        if (overviewReqIdRef.current !== reqId) return;
        const normalized = normalizeCommandError(err);
        setScanError({
          code: normalized.code,
          message: normalized.message,
          detail: normalized.detail,
        });
      } finally {
        if (overviewReqIdRef.current === reqId) {
          setLoadingOverview(false);
        }
      }
    },
    [seedBaselineFreeForVolume],
  );

  const rowActions = useRowActionController({
    autoLoadPersisted: true,
    onPathIgnored: (ignoredKey) => {
      // Automatically drop newly ignored paths (or descendants) from pending batch selection.
      setBatchSelectedMap((prev) => {
        let changed = false;
        const next: Record<PathHashHex, BatchCleanTargetInput> = {};
        for (const [hash, item] of Object.entries(prev)) {
          const itemKey = normalizeIgnorePathKey(item.full_path);
          if (
            itemKey === ignoredKey ||
            (itemKey.length > ignoredKey.length &&
              itemKey.startsWith(ignoredKey) &&
              itemKey[ignoredKey.length] === "\\")
          ) {
            changed = true;
          } else {
            next[hash] = item;
          }
        }
        return changed ? next : prev;
      });
    },
    onIgnoredListChanged: (entries) => {
      setBootstrap((prev) =>
        prev ? { ...prev, ignored_path_count: entries.length } : prev,
      );
      const currentVol = activeVolumeRef.current;
      const preferredBase = baseSnapshotByVolumeRef.current[currentVol] ?? null;
      void loadHomeOverview(currentVol, preferredBase);
      setScanRevision((n) => n + 1);
    },
  });

  const batchSelectedItems = useMemo(
    () => Object.values(batchSelectedMap),
    [batchSelectedMap],
  );
  const batchSelectedHashes = useMemo(
    () => new Set(Object.keys(batchSelectedMap)),
    [batchSelectedMap],
  );

  useEffect(() => {
    activeVolumeRef.current = selectedVolume;
  }, [selectedVolume]);

  useEffect(() => {
    scanningRef.current = scanning;
  }, [scanning]);

  const refreshLocalVolumes = useCallback(() => {
    getDesktopBridge()
      .listVolumes()
      .then((nextVols) => {
        if (nextVols.length > 0) setVolumes(nextVols);
      })
      .catch(() => {
        // Non-fatal capacity refresh miss
      });
  }, []);

  const loadGovernanceBadge = useCallback(async (volume: string) => {
    const reqId = ++govBadgeReqIdRef.current;
    try {
      const gov = await getDesktopBridge().getGovernanceOverview(volume);
      if (govBadgeReqIdRef.current !== reqId) return;
      const activeCount =
        gov.quarantine_summary.active_count +
        gov.junction_summary.active_count +
        gov.interrupted_junction_count;
      setGovernanceBadgeCount(activeCount);
      setGovernanceHasAlert(
        gov.interrupted_junction_count > 0 ||
          gov.quarantine_summary.expired_reminder_count > 0,
      );
    } catch {
      // Non-fatal badge poll miss
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    const bridge = getDesktopBridge();

    bridge
      .getAppBootstrap()
      .then((data) => {
        if (cancelled) return;
        const initialVolume = data.default_volume || "C:";
        setBootstrap(data);
        setVolumes(data.volumes);
        setHelperStatus(data.helper_status);
        sentinelStatusRef.current = data.sentinel_status ?? null;
        setSentinelStatus(data.sentinel_status ?? null);
        setSelectedVolume(initialVolume);
        setTheme(data.theme);
        applyThemeToDocument(data.theme);
        if (data.preferences) {
          setUserPreferences(data.preferences);
          setQuarantinePolicy(data.preferences.default_quarantine_policy);
          setBatchCleanMode(data.preferences.effective_default_clean_mode);
        }
        void loadHomeOverview(initialVolume, null);
        void loadGovernanceBadge(initialVolume);
        if (typeof bridge.listSnapshots === "function") {
          void bridge
            .listSnapshots(null)
            .then((allSnaps) => {
              if (cancelled || allSnaps.length === 0) return;
              setVolumeMetaByDrive((prev) => {
                const next = { ...prev };
                for (const snap of allSnaps) {
                  const volKey = snap.volume
                    .trim()
                    .toUpperCase()
                    .replace(/\\+$/, "");
                  if (!volKey) continue;
                  next[volKey] = {
                    ...next[volKey],
                    hasSnapshot: true,
                  };
                }
                return next;
              });
            })
            .catch(() => {
              // Non-fatal startup snapshot metadata probe miss
            });
        }
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        const msg =
          err instanceof Error ? err.message : String(err ?? "初始化失败");
        setErrorMessage(msg);
      });

    return () => {
      cancelled = true;
    };
  }, [loadGovernanceBadge, loadHomeOverview]);

  // Periodically refresh Helper idle countdown while connected without ever triggering UAC.
  const helperStatusSeqRef = useRef(0);
  useEffect(() => {
    if (
      helperStatus?.state !== "connected" ||
      helperStatus?.backend_kind === "windows_service"
    ) {
      return;
    }
    let cancelled = false;
    const timer = window.setInterval(() => {
      const seq = ++helperStatusSeqRef.current;
      void getDesktopBridge()
        .getHelperStatus()
        .then((next) => {
          if (!cancelled && helperStatusSeqRef.current === seq) {
            setHelperStatus(next);
          }
        })
        .catch(() => {
          // Non-fatal status poll miss
        });
    }, 5000);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [helperStatus?.state, helperStatus?.backend_kind]);

  const executeSelectVolume = useCallback(
    (nextVolume: string) => {
      const fromGlobalScope =
        activeTabRef.current === "governance" ||
        activeTabRef.current === "settings";
      if (fromGlobalScope) {
        setActiveTab("home");
        if (
          nextVolume.toUpperCase() === activeVolumeRef.current.toUpperCase()
        ) {
          return;
        }
      }
      setSelectedVolume(nextVolume);
      setOverview(null);
      setScanError(null);
      setSnapshotError(null);
      setSnapshotCreateOpen(false);
      setInspectedTarget(null);
      setBatchSelectedMap({});
      setBatchModalOpen(false);
      if (userPreferences && userPreferences.default_clean_mode == null) {
        const hasCross = hasCrossDriveQuarantineTargetForVolume(
          nextVolume,
          volumes.length > 0 ? volumes : (bootstrap?.volumes ?? []),
        );
        const smartMode: BatchCleanMode = hasCross
          ? "quarantine"
          : "direct_delete";
        setBatchCleanMode(smartMode);
        setUserPreferences((prev) =>
          prev
            ? {
                ...prev,
                has_cross_drive_quarantine_target: hasCross,
                effective_default_clean_mode: smartMode,
              }
            : prev,
        );
      }
      const preferredBase = baseSnapshotByVolume[nextVolume] ?? null;
      void loadHomeOverview(nextVolume, preferredBase);
      void loadGovernanceBadge(nextVolume);
    },
    [
      baseSnapshotByVolume,
      bootstrap?.volumes,
      loadGovernanceBadge,
      loadHomeOverview,
      userPreferences,
      volumes,
    ],
  );

  const handleSelectVolume = useCallback(
    (nextVolume: string) => {
      if (activeTabRef.current === "settings" && settingsDirtyRef.current) {
        setPendingSettingsLeave({ kind: "volume", volume: nextVolume });
        return;
      }
      executeSelectVolume(nextVolume);
    },
    [executeSelectVolume],
  );

  const prefPersistSeqRef = useRef(0);

  const handleChangeCleanMode = useCallback((nextMode: BatchCleanMode) => {
    setBatchCleanMode(nextMode);
    setUserPreferences((prev) =>
      prev
        ? {
            ...prev,
            default_clean_mode: nextMode,
            effective_default_clean_mode: nextMode,
          }
        : prev,
    );
    const bridge = getDesktopBridge();
    if (typeof bridge.updateUserPreferences === "function") {
      const seq = ++prefPersistSeqRef.current;
      const reqVolume = activeVolumeRef.current;
      void bridge
        .updateUserPreferences({
          volume: reqVolume,
          default_clean_mode: nextMode,
        })
        .then((saved) => {
          if (
            prefPersistSeqRef.current === seq &&
            activeVolumeRef.current === reqVolume
          ) {
            setUserPreferences(saved);
          }
        })
        .catch(() => {
          // Non-fatal preference persistence miss; local session state stays active
        });
    }
  }, []);

  const handleChangeQuarantinePolicy = useCallback(
    (nextPolicy: QuarantineModePolicy) => {
      setQuarantinePolicy(nextPolicy);
      setUserPreferences((prev) =>
        prev
          ? {
              ...prev,
              default_quarantine_policy: nextPolicy,
            }
          : prev,
      );
      const bridge = getDesktopBridge();
      if (typeof bridge.updateUserPreferences === "function") {
        const seq = ++prefPersistSeqRef.current;
        const reqVolume = activeVolumeRef.current;
        void bridge
          .updateUserPreferences({
            volume: reqVolume,
            default_quarantine_policy: nextPolicy,
          })
          .then((saved) => {
            if (
              prefPersistSeqRef.current === seq &&
              activeVolumeRef.current === reqVolume
            ) {
              setUserPreferences(saved);
            }
          })
          .catch(() => {
            // Non-fatal preference persistence miss
          });
      }
    },
    [],
  );

  const handleSetTheme = useCallback(
    async (nextTheme: ThemeMode) => {
      if (nextTheme === theme) return;
      setThemeBusy(true);
      try {
        await getDesktopBridge().setTheme(nextTheme);
        setTheme(nextTheme);
        applyThemeToDocument(nextTheme);
        setErrorMessage(null);
      } catch (err: unknown) {
        const normalized = normalizeCommandError(err);
        setErrorMessage(normalized.message || "主题切换失败");
      } finally {
        setThemeBusy(false);
      }
    },
    [theme],
  );

  const handleToggleTheme = useCallback(async () => {
    await handleSetTheme(theme === "dark" ? "light" : "dark");
  }, [handleSetTheme, theme]);

  const executeScan = useCallback(
    async (preferMft: boolean, volumeOverride?: string) => {
      const scanVolume = volumeOverride ?? activeVolumeRef.current;
      const scanSeq = ++scanSeqRef.current;
      const startedAt = Date.now();
      const taskId = `scan-${startedAt}-${scanSeq}`;
      scanningRef.current = true;
      setScanning(true);
      setActiveScanTaskId(taskId);
      setScanProgress(null);
      setCancellingScan(false);
      setScanError(null);
      let unlisten: (() => void) | null = null;
      try {
        const bridge = getDesktopBridge();
        if (typeof bridge.subscribeOperationProgress === "function") {
          unlisten = await bridge.subscribeOperationProgress((evt) => {
            if (evt.task_id === taskId && scanSeqRef.current === scanSeq) {
              setScanProgress(evt);
            }
          });
        }
        const session = await bridge.scanVolume({
          volume: scanVolume,
          prefer_mft: preferMft,
          auto_save_snapshot: false,
          snapshot_label: null,
          apply_auto_baseline: true,
          task_id: taskId,
        });
        const scanElapsedMs = Date.now() - startedAt;
        helperStatusSeqRef.current += 1;
        setHelperStatus(session.helper_status);

        const scannedVolKey = session.summary.volume
          .trim()
          .toUpperCase()
          .replace(/\\+$/, "");
        seedBaselineFreeForVolume(scannedVolKey, session.summary.free_bytes);
        setVolumeMetaByDrive((prev) => ({
          ...prev,
          [scannedVolKey]: {
            ...prev[scannedVolKey],
            scannedAtMs: session.summary.scanned_at,
            hasSnapshot:
              Boolean(prev[scannedVolKey]?.hasSnapshot) ||
              Boolean(session.saved_snapshot),
          },
        }));
        notifyLongTaskIfEligible({
          elapsedMs: scanElapsedMs,
          title: `全盘扫描完成 · ${scannedVolKey}\\`,
          body: `已用 ${formatBytes(session.summary.total_used)}，剩余可用 ${formatBytes(session.summary.free_bytes)}`,
          severity: "info",
        });

        // Refresh local drive capacities as well as the Home Radar overview.
        refreshLocalVolumes();

        // Clear stale remediated markers for the newly scanned volume so restored or
        // recreated paths regain normal action & batch-select controls.
        const volPrefix = `${scanVolume.toLowerCase()}\\`;
        setRemediatedPaths((prev) => {
          let changed = false;
          const next = new Set<string>();
          for (const p of prev) {
            if (p.startsWith(volPrefix)) {
              changed = true;
            } else {
              next.add(p);
            }
          }
          return changed ? next : prev;
        });

        // Guard against volume-switch race: only update Home overview if user is still viewing `scanVolume`.
        if (activeVolumeRef.current === scanVolume) {
          const preferredBase = baseSnapshotByVolume[scanVolume] ?? null;
          await loadHomeOverview(scanVolume, preferredBase);
          setScanRevision((n) => n + 1);
        }
      } catch (err: unknown) {
        const normalized = normalizeCommandError(err);
        if (
          normalized.code !== "operation_cancelled" &&
          normalized.code !== "elevation_cancelled"
        ) {
          notifyLongTaskIfEligible({
            elapsedMs: Date.now() - startedAt,
            title: `扫描失败 · ${scanVolume}\\`,
            body: normalized.message,
            severity: "error",
          });
        }
        if (activeVolumeRef.current === scanVolume) {
          setScanError({
            code: normalized.code,
            message:
              normalized.code === "operation_cancelled"
                ? "已安全取消卷扫描，已保留上一次扫描结果。"
                : normalized.message,
            detail:
              normalized.code === "operation_cancelled"
                ? null
                : normalized.detail,
          });
        }
        const statusSeq = ++helperStatusSeqRef.current;
        try {
          const st = await getDesktopBridge().getHelperStatus();
          if (helperStatusSeqRef.current === statusSeq) {
            setHelperStatus(st);
          }
        } catch {
          // Ignore secondary status refresh error
        }
      } finally {
        unlisten?.();
        if (scanSeqRef.current === scanSeq) {
          scanningRef.current = false;
          setScanning(false);
          setActiveScanTaskId(null);
          setScanProgress(null);
          setCancellingScan(false);
        }
      }
    },
    [
      baseSnapshotByVolume,
      loadHomeOverview,
      refreshLocalVolumes,
      seedBaselineFreeForVolume,
    ],
  );

  const handleCancelScan = useCallback(async () => {
    if (!activeScanTaskId || cancellingScan) return;
    setCancellingScan(true);
    try {
      const bridge = getDesktopBridge();
      if (typeof bridge.cancelOperation === "function") {
        await bridge.cancelOperation(activeScanTaskId);
      }
    } catch {
      setCancellingScan(false);
    }
  }, [activeScanTaskId, cancellingScan]);

  const handleReleaseHelper = useCallback(async () => {
    setReleasingHelper(true);
    try {
      const nextStatus = await getDesktopBridge().releaseHelper();
      helperStatusSeqRef.current += 1;
      setHelperStatus(nextStatus);
    } catch (err: unknown) {
      const normalized = normalizeCommandError(err);
      setScanError({
        code: normalized.code,
        message: normalized.message,
        detail: normalized.detail,
      });
    } finally {
      setReleasingHelper(false);
    }
  }, []);

  const handleSelectBaseSnapshot = useCallback(
    (snapshotId: string) => {
      setBaseSnapshotByVolume((prev) => ({
        ...prev,
        [selectedVolume]: snapshotId,
      }));
      void loadHomeOverview(selectedVolume, snapshotId);
    },
    [loadHomeOverview, selectedVolume],
  );

  const handleCreateSnapshot = useCallback(
    async (label: string, isPinned: boolean) => {
      const targetVol = selectedVolume;
      setSnapshotBusy(true);
      setSnapshotError(null);
      try {
        await getDesktopBridge().createSnapshot(
          targetVol,
          label,
          isPinned,
        );
        if (activeVolumeRef.current === targetVol) {
          const preferredBase = baseSnapshotByVolume[targetVol] ?? null;
          await loadHomeOverview(targetVol, preferredBase);
          setScanRevision((n) => n + 1);
        }
      } catch (err: unknown) {
        const normalized = normalizeCommandError(err);
        setSnapshotError(normalized.message);
        throw err;
      } finally {
        setSnapshotBusy(false);
      }
    },
    [baseSnapshotByVolume, loadHomeOverview, selectedVolume],
  );

  const handleRenameSnapshot = useCallback(
    async (id: string, label: string) => {
      const targetVol = selectedVolume;
      setSnapshotBusy(true);
      setSnapshotError(null);
      try {
        await getDesktopBridge().renameSnapshot(id, label);
        if (activeVolumeRef.current === targetVol) {
          const preferredBase = baseSnapshotByVolume[targetVol] ?? null;
          await loadHomeOverview(targetVol, preferredBase);
        }
      } catch (err: unknown) {
        const normalized = normalizeCommandError(err);
        setSnapshotError(normalized.message);
        throw err;
      } finally {
        setSnapshotBusy(false);
      }
    },
    [baseSnapshotByVolume, loadHomeOverview, selectedVolume],
  );

  const handleTogglePinSnapshot = useCallback(
    async (id: string, nextPinned: boolean) => {
      const targetVol = selectedVolume;
      setSnapshotBusy(true);
      setSnapshotError(null);
      try {
        await getDesktopBridge().setSnapshotPinned(id, nextPinned);
        if (activeVolumeRef.current === targetVol) {
          const preferredBase = baseSnapshotByVolume[targetVol] ?? null;
          await loadHomeOverview(targetVol, preferredBase);
        }
      } catch (err: unknown) {
        const normalized = normalizeCommandError(err);
        setSnapshotError(normalized.message);
      } finally {
        setSnapshotBusy(false);
      }
    },
    [baseSnapshotByVolume, loadHomeOverview, selectedVolume],
  );

  const handleDeleteSnapshot = useCallback(
    async (id: string) => {
      const targetVol = selectedVolume;
      setSnapshotBusy(true);
      setSnapshotError(null);
      try {
        await getDesktopBridge().deleteSnapshot(id, false);
        const nextBase =
          baseSnapshotByVolume[targetVol] === id
            ? null
            : (baseSnapshotByVolume[targetVol] ?? null);
        if (baseSnapshotByVolume[targetVol] === id) {
          setBaseSnapshotByVolume((prev) => ({
            ...prev,
            [targetVol]: undefined,
          }));
        }
        if (activeVolumeRef.current === targetVol) {
          await loadHomeOverview(targetVol, nextBase);
        }
      } catch (err: unknown) {
        const normalized = normalizeCommandError(err);
        if (normalized.code === "snapshot_pinned") {
          setSnapshotError("该快照已开启钉选保护，请先点击取消钉选后再删除。");
        } else {
          setSnapshotError(normalized.message);
        }
      } finally {
        setSnapshotBusy(false);
      }
    },
    [baseSnapshotByVolume, loadHomeOverview, selectedVolume],
  );

  // Spec 07 §6.2: Zero-UAC 0-second live tree refresh when DiskPulseService is running;
  // falls back to optional startup auto-scan only when Sentinel is not active.
  const syncFromSentinelLiveTree = useCallback(
    async (targetVolume: string) => {
      const bridge = getDesktopBridge();
      try {
        const session = await bridge.scanVolume({
          volume: targetVolume,
          prefer_mft: true,
          auto_save_snapshot: false,
          snapshot_label: null,
          apply_auto_baseline: true,
          task_id: null,
          use_sentinel_live_snapshot: true,
        });
        helperStatusSeqRef.current += 1;
        setHelperStatus(session.helper_status);
        const volKey = session.summary.volume
          .trim()
          .toUpperCase()
          .replace(/\\+$/, "");
        seedBaselineFreeForVolume(volKey, session.summary.free_bytes);
        setVolumeMetaByDrive((prev) => ({
          ...prev,
          [volKey]: {
            ...prev[volKey],
            scannedAtMs: session.summary.scanned_at,
            hasSnapshot:
              Boolean(prev[volKey]?.hasSnapshot) ||
              Boolean(session.saved_snapshot),
          },
        }));
        refreshLocalVolumes();
        if (activeVolumeRef.current === targetVolume) {
          const preferredBase =
            baseSnapshotByVolumeRef.current[targetVolume] ?? null;
          await loadHomeOverview(targetVolume, preferredBase);
          setScanRevision((n) => n + 1);
        }
      } catch {
        // Non-fatal: keep cold-start snapshot preview intact if service stops mid-flight.
      }
    },
    [loadHomeOverview, refreshLocalVolumes, seedBaselineFreeForVolume],
  );

  useEffect(() => {
    if (!bootstrap) return;
    const isSentinelOnline =
      Boolean(bootstrap.sentinel_status?.running) ||
      bootstrap.helper_status.backend_kind === "windows_service";
    if (isSentinelOnline && !sentinelSyncTriggeredRef.current) {
      sentinelSyncTriggeredRef.current = true;
      startupAutoScanTriggeredRef.current = true;
      void syncFromSentinelLiveTree(bootstrap.default_volume || "C:");
      return;
    }
    if (!startupAutoScanTriggeredRef.current) {
      if (bootstrap.preferences?.auto_scan_on_startup) {
        startupAutoScanTriggeredRef.current = true;
        const preferMft =
          bootstrap.preferences.default_scan_mode !== "walk_fallback";
        void executeScan(preferMft, bootstrap.default_volume || "C:");
      }
    }
  }, [bootstrap, executeScan, syncFromSentinelLiveTree]);

  // Spec 07 §6.2: Poll USN telemetry and dispatch Windows native Toast on new surge alerts.
  const isSentinelActive =
    Boolean(sentinelStatus?.running) ||
    helperStatus?.backend_kind === "windows_service";
  const sentinelPollIntervalSecs =
    userPreferences?.sentinel_poll_interval_secs ?? 15;

  const dispatchSurgeToastIfNeeded = useCallback((alert: UsnSurgeAlert) => {
    if (alert.acknowledged) return;
    if (notifiedAlertIdsRef.current.has(alert.alert_id)) return;
    notifiedAlertIdsRef.current.add(alert.alert_id);
    const prefs = userPreferencesRef.current;
    const toastEnabled = prefs?.surge_alert_toast_enabled ?? true;
    const desktopNotifyEnabled = prefs?.desktop_notifications_enabled ?? true;
    if (!toastEnabled || !desktopNotifyEnabled) return;

    const bridge = getDesktopBridge();
    if (typeof bridge.sendDesktopNotification !== "function") return;
    const windowLabel =
      alert.window_kind === "ten_minutes" ? "10 分钟" : "1 小时";
    const topPath = alert.top_contributors[0]?.path;
    const topSuffix = topPath
      ? `，主要写入：${truncatePathForNotification(topPath)}`
      : "";
    void bridge
      .sendDesktopNotification({
        title: `磁盘空间异常暴涨预警 · ${alert.volume}\\`,
        body: `${windowLabel}内净增 +${formatBytes(Math.max(0, alert.net_delta_bytes))}（剩余可用 ${formatBytes(alert.volume_free_bytes)}）${topSuffix}`,
        severity: "warning",
        duration_ms: 10_000,
        force_when_focused: false,
        dedup_key: alert.alert_id,
      })
      .catch(() => {
        // Non-fatal toast dispatch error
      });
  }, []);

  const telemetryReqSeqRef = useRef(0);
  const telemetryInFlightRef = useRef(false);

  const loadUsnAdvisories = useCallback(async (volume: string) => {
    const bridge = getDesktopBridge();
    if (typeof bridge.listUsnGovernanceAdvisories !== "function") return;
    const reqSeq = ++usnAdvisoriesReqSeqRef.current;
    try {
      const list = await bridge.listUsnGovernanceAdvisories({
        volume,
        include_cooldowns: true,
      });
      if (usnAdvisoriesReqSeqRef.current !== reqSeq) return;
      setUsnAdvisories(list);
    } catch {
      // Non-fatal advisory evaluation miss
    }
  }, []);

  useEffect(() => {
    if (!isSentinelActive) {
      setUsnAdvisories(null);
      return;
    }
    void loadUsnAdvisories(selectedVolume);
  }, [isSentinelActive, loadUsnAdvisories, selectedVolume, usnTelemetry?.collected_at_ms]);

  useEffect(() => {
    if (!isSentinelActive) return;
    const bridge = getDesktopBridge();
    if (typeof bridge.getUsnTelemetry !== "function") return;

    let cancelled = false;
    const pollTelemetry = (force = false) => {
      if (telemetryInFlightRef.current && !force) return;
      telemetryInFlightRef.current = true;
      const reqSeq = ++telemetryReqSeqRef.current;
      void bridge
        .getUsnTelemetry?.(null)
        .then((snap) => {
          if (cancelled || reqSeq !== telemetryReqSeqRef.current) return;
          setUsnTelemetry(snap);
          for (const alert of snap.alerts) {
            dispatchSurgeToastIfNeeded(alert);
          }
          void loadUsnAdvisories(activeVolumeRef.current);
        })
        .catch(() => {
          // Non-fatal telemetry poll miss
        })
        .finally(() => {
          if (reqSeq === telemetryReqSeqRef.current) {
            telemetryInFlightRef.current = false;
          }
        });
    };

    pollTelemetry(true);
    const intervalMs = Math.max(5, sentinelPollIntervalSecs) * 1000;
    const timer = window.setInterval(() => pollTelemetry(false), intervalMs);

    let unlistenSentinel: (() => void) | null = null;
    if (typeof bridge.subscribeSentinelEvents === "function") {
      void bridge
        .subscribeSentinelEvents({
          onSurgeCheck: () => {
            pollTelemetry(true);
            void loadUsnAdvisories(activeVolumeRef.current);
          },
          onScheduledSnapshotCreated: () => {
            const vol = activeVolumeRef.current;
            const preferredBase = baseSnapshotByVolumeRef.current[vol] ?? null;
            void loadHomeOverview(vol, preferredBase);
          },
          onAutopilotScheduleRun: () => {
            setGovernanceRevision((n) => n + 1);
            void loadGovernanceBadge(activeVolumeRef.current);
          },
        })
        .then((fn) => {
          if (cancelled) {
            fn();
          } else {
            unlistenSentinel = fn;
          }
        })
        .catch(() => {});
    }

    return () => {
      cancelled = true;
      telemetryInFlightRef.current = false;
      window.clearInterval(timer);
      unlistenSentinel?.();
    };
  }, [
    dispatchSurgeToastIfNeeded,
    isSentinelActive,
    loadGovernanceBadge,
    loadHomeOverview,
    loadUsnAdvisories,
    sentinelPollIntervalSecs,
  ]);

  const handleAcknowledgeUsnAlert = useCallback(async (alertId: string) => {
    setUsnTelemetry((prev) =>
      prev
        ? {
            ...prev,
            alerts: prev.alerts.map((a) =>
              a.alert_id === alertId ? { ...a, acknowledged: true } : a,
            ),
          }
        : prev,
    );
    const bridge = getDesktopBridge();
    if (typeof bridge.acknowledgeUsnAlerts === "function") {
      try {
        await bridge.acknowledgeUsnAlerts([alertId]);
      } catch {
        // P2-05: Roll back optimistic ack by re-syncing authoritative telemetry from the service.
        if (typeof bridge.getUsnTelemetry === "function") {
          const reqSeq = ++telemetryReqSeqRef.current;
          void bridge
            .getUsnTelemetry(null)
            .then((fresh) => {
              if (reqSeq === telemetryReqSeqRef.current) {
                setUsnTelemetry(fresh);
              }
            })
            .catch(() => {});
        }
      }
    }
  }, []);

  const handleSentinelStatusChanged = useCallback(
    (nextStatus: SentinelServiceStatusDto) => {
      const wasRunning = Boolean(sentinelStatusRef.current?.running);
      sentinelStatusRef.current = nextStatus;
      setSentinelStatus(nextStatus);
      const bridge = getDesktopBridge();
      void bridge
        .getHelperStatus()
        .then((st) => setHelperStatus(st))
        .catch(() => {});
      if (nextStatus.running && !wasRunning) {
        void syncFromSentinelLiveTree(activeVolumeRef.current);
      } else if (!nextStatus.running) {
        setUsnTelemetry(null);
        notifiedAlertIdsRef.current.clear();
      }
    },
    [syncFromSentinelLiveTree],
  );

  useEffect(() => {
    if (!pendingSettingsLeave) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setPendingSettingsLeave(null);
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.removeEventListener("keydown", onKeyDown, true);
    };
  }, [pendingSettingsLeave]);

  const handleQuickSnapshotFromTopBar = useCallback(() => {
    if (activeTabRef.current === "settings" && settingsDirtyRef.current) {
      setPendingSettingsLeave({ kind: "quick_snapshot" });
      return;
    }
    setActiveTab("home");
    setSnapshotCreateOpen(true);
  }, []);

  const handleOpenExplorer = useCallback(
    (mode: ExplorerViewMode, riskFilter: ExplorerRiskFilter = "all") => {
      intentNonceRef.current += 1;
      setExplorerIntent({
        mode,
        riskFilter,
        baseSnapshotId:
          baseSnapshotByVolume[selectedVolume] ??
          overview?.active_base_snapshot_id ??
          null,
        nonce: intentNonceRef.current,
      });
      setActiveTab("explorer");
    },
    [baseSnapshotByVolume, overview?.active_base_snapshot_id, selectedVolume],
  );

  const handleOpenExplorerLargeFiles = useCallback(
    (opts: { extensionGroup: LargeFileExtensionGroup; query?: string }) => {
      intentNonceRef.current += 1;
      setExplorerIntent({
        mode: "large_files",
        riskFilter: "all",
        extensionGroup: opts.extensionGroup,
        query: opts.query,
        baseSnapshotId:
          baseSnapshotByVolume[selectedVolume] ??
          overview?.active_base_snapshot_id ??
          null,
        nonce: intentNonceRef.current,
      });
      setActiveTab("explorer");
    },
    [baseSnapshotByVolume, overview?.active_base_snapshot_id, selectedVolume],
  );

  const handleOpenNativeRelocationPlan = useCallback(
    (launch: InspectorPlanLaunchRef) => {
      const targetVol = launch.volume || overview?.volume || selectedVolume;
      const planTitle =
        launch.title ??
        (launch.recipe_kind === "onedrive_dehydrate"
          ? "OneDrive 官方脱水计划（仅联机保留）"
          : launch.recipe_kind === "known_folder_redirect"
            ? "已知文件夹原生迁移计划"
            : launch.recipe_kind === "config_aware_relocate"
              ? "配置感知迁移改道计划"
              : launch.recipe_kind === "im_cold_media_archive"
                ? "微信 / QQ 冷媒体跨盘归档计划"
                : launch.recipe_kind === "version_family_quarantine"
                  ? "多版本软件旧版本隔离清理计划"
                  : launch.recipe_kind === "msix_native_move"
                    ? "MSIX 应用原生迁移评估"
                    : launch.recipe_kind === "uninstall_residue_reclaim"
                      ? "官方卸载残留隔离回收计划"
                      : launch.recipe_kind === "duplicate_quarantine"
                        ? "重复文件安全隔离计划"
                        : launch.recipe_kind === "custom_playbook"
                          ? "自定义治理剧本计划"
                          : launch.recipe_kind === "autopilot_scheduled_run"
                            ? "受控定时自治治理计划"
                            : "原生迁移与治理计划");
      setInspectedTarget({
        volume: targetVol,
        full_path: launch.target_path ?? "",
        display_name: planTitle,
        allocated_bytes: null,
        is_dir: Boolean(launch.target_path),
        plan_launch: {
          ...launch,
          volume: targetVol,
          title: planTitle,
        },
      });
    },
    [overview?.volume, selectedVolume],
  );

  const handleOpenDockerWslSlim = useCallback(() => {
    const activeVol = overview?.volume ?? selectedVolume;
    const vhdx = overview?.summary?.system_highlights.find(
      (h) => h.kind === "virtual_disk_vhdx",
    );
    setInspectedTarget({
      volume: activeVol,
      full_path: vhdx?.path ?? "",
      display_name: "Docker / WSL 深度瘦身计划",
      allocated_bytes: vhdx?.allocated_bytes ?? null,
      is_dir: false,
      plan_launch: {
        recipe_kind: "docker_wsl_slim",
        volume: activeVol,
        target_path: vhdx?.path ?? null,
        title: "Docker / WSL 深度瘦身计划",
      },
    });
  }, [overview, selectedVolume]);

  const handleOpenSoftwarePlanInDrawer = useCallback(
    (params: SoftwarePlanLaunchParams) => {
      const planTitle =
        params.title ??
        (params.recipe_kind === "docker_wsl_slim"
          ? "Docker / WSL 深度瘦身计划"
          : params.recipe_kind === "onedrive_dehydrate"
            ? `${params.group.display_name} · OneDrive 官方脱水计划`
            : params.recipe_kind === "known_folder_redirect"
              ? `${params.group.display_name} · 已知文件夹原生迁移`
              : params.recipe_kind === "config_aware_relocate"
                ? `${params.group.display_name} · 配置感知迁移`
                : params.recipe_kind === "im_cold_media_archive"
                  ? `${params.group.display_name} · 冷媒体跨盘归档`
                  : params.recipe_kind === "version_family_quarantine"
                    ? `${params.group.display_name} · 旧版本隔离清理`
                    : params.recipe_kind === "msix_native_move"
                      ? `${params.group.display_name} · MSIX 原生迁移评估`
                      : params.recipe_kind === "uninstall_residue_reclaim"
                        ? `${params.group.display_name} · 卸载残留隔离回收`
                        : `${params.group.display_name} 处置计划`);
      setInspectedTarget({
        volume: params.volume,
        full_path: params.target_path ?? "",
        display_name: planTitle,
        allocated_bytes: params.group.total_bytes,
        is_dir: Boolean(params.target_path),
        plan_launch: {
          recipe_kind: params.recipe_kind,
          volume: params.volume,
          software_id: params.software_id,
          target_path: params.target_path ?? null,
          title: planTitle,
          options: params.options,
        },
      });
    },
    [],
  );

  const handleDrillDownContainer = useCallback(
    (target: { volume: string; pathHash: PathHashHex; fullPath: string }) => {
      intentNonceRef.current += 1;
      setExplorerIntent({
        mode: "stock",
        riskFilter: "all",
        rootPathHash: target.pathHash,
        baseSnapshotId:
          baseSnapshotByVolume[selectedVolume] ??
          overview?.active_base_snapshot_id ??
          null,
        nonce: intentNonceRef.current,
      });
      setActiveTab("explorer");
      setInspectedTarget(null);
    },
    [baseSnapshotByVolume, overview?.active_base_snapshot_id, selectedVolume],
  );

  const handleToggleBatchItem = useCallback((item: BatchCleanTargetInput) => {
    if (item.risk_state !== "safe") return;
    setBatchSelectedMap((prev) => {
      const next = { ...prev };
      if (next[item.path_hash]) {
        delete next[item.path_hash];
      } else {
        next[item.path_hash] = item;
      }
      return next;
    });
  }, []);

  const handleBatchSelectItems = useCallback(
    (items: BatchCleanTargetInput[]) => {
      if (items.length === 0) return;
      setBatchSelectedMap((prev) => {
        let changed = false;
        const next = { ...prev };
        for (const item of items) {
          if (item.risk_state !== "safe") continue;
          if (!next[item.path_hash]) {
            next[item.path_hash] = item;
            changed = true;
          }
        }
        return changed ? next : prev;
      });
    },
    [],
  );

  const handleBatchDeselectHashes = useCallback((hashes: PathHashHex[]) => {
    if (hashes.length === 0) return;
    setBatchSelectedMap((prev) => {
      let changed = false;
      const next = { ...prev };
      for (const hash of hashes) {
        if (next[hash]) {
          delete next[hash];
          changed = true;
        }
      }
      return changed ? next : prev;
    });
  }, []);

  const handleRemoveBatchItem = useCallback(
    (pathHash: PathHashHex) => {
      const remaining = Object.keys(batchSelectedMap).filter(
        (k) => k !== pathHash,
      );
      setBatchSelectedMap((prev) => {
        const next = { ...prev };
        delete next[pathHash];
        return next;
      });
      if (remaining.length === 0) {
        setBatchModalOpen(false);
      }
    },
    [batchSelectedMap],
  );

  const handleClearBatchSelection = useCallback(() => {
    setBatchSelectedMap({});
  }, []);

  const handleActionCompleted = useCallback(
    (
      target: InspectorTargetRef,
      result: ActionExecutionResultDto,
      request?: RemediationActionRequest,
    ) => {
      if (!result.success) return;
      // Spec 06 §6.1: Strictly separate immediate real reclaim from same-drive staged pending bytes.
      recordSessionGovernanceDelta(target.volume, {
        reclaimedBytes: result.immediate_reclaim_bytes,
        stagedPendingBytes: result.staged_pending_bytes,
        actionsDelta:
          result.immediate_reclaim_bytes > 0 || result.staged_pending_bytes > 0
            ? 1
            : 0,
      });
      // REV-R1-055: Only mark the path as remediated (and lock sibling action tabs)
      // when the action actually removed or replaced the source directory/file itself.
      if (didActionRemoveOrReplaceSource(result, request)) {
        setRemediatedPaths((prev) => {
          const next = new Set(prev);
          next.add(target.full_path.toLowerCase());
          return next;
        });
        if (target.path_hash) {
          setBatchSelectedMap((prev) => {
            if (!prev[target.path_hash!]) return prev;
            const next = { ...prev };
            delete next[target.path_hash!];
            return next;
          });
        }
      }
      helperStatusSeqRef.current += 1;
      setHelperStatus(result.helper_status);
      refreshLocalVolumes();
      const currentVol = activeVolumeRef.current;
      const preferredBase = baseSnapshotByVolume[currentVol] ?? null;
      void loadGovernanceBadge(currentVol);
      setGovernanceRevision((n) => n + 1);
      // Immediately reflect backend-reconciled `cached_scans` at 0ms before any async MFT rescan.
      void loadHomeOverview(currentVol, preferredBase);
      setScanRevision((n) => n + 1);

      const mutatedDisk = !(
        request?.action_kind === "env_redirect" &&
        request.env_migration_mode === "redirect_only"
      );
      const canSilentMftRescan =
        mutatedDisk &&
        result.helper_status.state === "connected" &&
        target.volume.toUpperCase() === currentVol.toUpperCase() &&
        !scanningRef.current;

      if (canSilentMftRescan) {
        // Helper is already connected (no new UAC prompt): follow up with an authoritative MFT
        // rescan so VSS, system highlights, and same-drive quarantine moves stay 100% synced.
        void executeScan(true, currentVol);
      }
    },
    [
      baseSnapshotByVolume,
      executeScan,
      loadGovernanceBadge,
      loadHomeOverview,
      recordSessionGovernanceDelta,
      refreshLocalVolumes,
    ],
  );

  const handleActionFailed = useCallback(
    (
      target: InspectorTargetRef,
      error: { code: string; message: string; detail?: string | null },
    ) => {
      const targetLabel = target.display_name ?? target.full_path;
      const detailSuffix = error.detail ? `（${error.detail}）` : "";
      setErrorMessage(`后台处置「${targetLabel}」失败：${error.message}${detailSuffix}`);
    },
    [],
  );

  const handleBatchCleanCompleted = useCallback(
    (result: BatchSafeCleanResultDto) => {
      const okItems = result.items.filter((it) => it.status === "ok");
      if (okItems.length > 0) {
        recordSessionGovernanceDelta(result.volume, {
          reclaimedBytes: result.total_immediate_reclaim_bytes,
          stagedPendingBytes: result.total_staged_pending_bytes,
          actionsDelta: okItems.length,
        });
        setRemediatedPaths((prev) => {
          const next = new Set(prev);
          for (const it of okItems) {
            next.add(it.full_path.toLowerCase());
          }
          return next;
        });
        setBatchSelectedMap((prev) => {
          const next = { ...prev };
          for (const it of okItems) {
            delete next[it.path_hash];
          }
          return next;
        });
        refreshLocalVolumes();
        const currentVol = activeVolumeRef.current;
        const preferredBase = baseSnapshotByVolume[currentVol] ?? null;
        void loadHomeOverview(currentVol, preferredBase);
        void loadGovernanceBadge(currentVol);
        setScanRevision((n) => n + 1);
        setGovernanceRevision((n) => n + 1);

        const activeHelper = helperStatus ?? bootstrap?.helper_status ?? null;
        const canSilentMftRescan =
          activeHelper?.state === "connected" &&
          result.volume.toUpperCase() === currentVol.toUpperCase() &&
          !scanningRef.current;
        if (canSilentMftRescan) {
          void executeScan(true, currentVol);
        }
      }
    },
    [
      baseSnapshotByVolume,
      bootstrap?.helper_status,
      executeScan,
      helperStatus,
      loadGovernanceBadge,
      loadHomeOverview,
      recordSessionGovernanceDelta,
      refreshLocalVolumes,
    ],
  );

  const handleGovernanceMutated = useCallback(
    (restoredPaths?: string[], reclaimSummary?: GovernanceReclaimSummary) => {
      if (reclaimSummary?.purgedSameDriveByVolume) {
        for (const [volKey, entry] of Object.entries(
          reclaimSummary.purgedSameDriveByVolume,
        )) {
          recordSessionGovernanceDelta(volKey, {
            reclaimedBytes: entry.reclaimedBytes,
            purgedStagedBytes: entry.reclaimedBytes,
            actionsDelta: entry.actionsCount,
          });
        }
      }
      // Only clear remediated flags for paths actually returned to disk (quarantine restore /
      // Junction migrate-back / rollback). Unrelated env-var redirects or quarantine purges must
      // NOT wipe remediated markers for other still-quarantined items.
      if (restoredPaths && restoredPaths.length > 0) {
        setRemediatedPaths((prev) => {
          const next = new Set(prev);
          for (const p of restoredPaths) {
            next.delete(p.toLowerCase());
          }
          return next;
        });
      }
      refreshLocalVolumes();
      const currentVol = activeVolumeRef.current;
      void loadGovernanceBadge(currentVol);
      const preferredBase = baseSnapshotByVolume[currentVol] ?? null;
      void loadHomeOverview(currentVol, preferredBase);
      setScanRevision((n) => n + 1);

      const activeHelper = helperStatus ?? bootstrap?.helper_status ?? null;
      if (activeHelper?.state === "connected" && !scanningRef.current) {
        void executeScan(true, currentVol);
      }
    },
    [
      baseSnapshotByVolume,
      bootstrap?.helper_status,
      executeScan,
      helperStatus,
      loadGovernanceBadge,
      loadHomeOverview,
      recordSessionGovernanceDelta,
      refreshLocalVolumes,
    ],
  );

  const handlePreviewUsnAdvisory = useCallback(
    (advisory: UsnGovernanceAdvisoryDto) => {
      if (!advisory.suggested_recipe_kind) {
        handleOpenExplorer("diff", "all");
        return;
      }
      const options: Record<string, unknown> = {};
      if (advisory.known_folder_id) {
        options.folder_id = advisory.known_folder_id;
      }
      if (advisory.config_adapter_id) {
        options.adapter_id = advisory.config_adapter_id;
      }
      if (advisory.im_app_kind) {
        options.app_kind = advisory.im_app_kind;
      }
      handleOpenNativeRelocationPlan({
        recipe_kind: advisory.suggested_recipe_kind,
        volume: advisory.volume || activeVolumeRef.current,
        software_id: advisory.software_id ?? null,
        target_path: advisory.contributor_path,
        title: advisory.title,
        options,
      });
    },
    [handleOpenExplorer, handleOpenNativeRelocationPlan],
  );

  const handleInspectUsnAdvisory = useCallback(
    (advisory: UsnGovernanceAdvisoryDto) => {
      intentNonceRef.current += 1;
      setExplorerIntent({
        mode: "diff",
        riskFilter: "all",
        query: advisory.contributor_path,
        baseSnapshotId:
          baseSnapshotByVolumeRef.current[advisory.volume] ??
          overview?.active_base_snapshot_id ??
          null,
        nonce: intentNonceRef.current,
      });
      setActiveTab("explorer");
    },
    [overview?.active_base_snapshot_id],
  );

  const handleSnoozeUsnAdvisory = useCallback(
    async (
      advisory: UsnGovernanceAdvisoryDto,
      preset: UsnAdvisorySnoozePreset,
    ) => {
      const bridge = getDesktopBridge();
      if (typeof bridge.snoozeUsnAdvisory !== "function") return;
      setUsnAdvisoryBusyKey(advisory.advisory_id);
      try {
        await bridge.snoozeUsnAdvisory({
          volume: advisory.volume,
          path_prefix: advisory.matched_prefix || advisory.contributor_path,
          suggested_recipe_kind: advisory.cooldown_recipe_key,
          preset,
          action_taken: "snoozed",
          baseline_delta_bytes: advisory.delta_bytes,
        });
        await loadUsnAdvisories(activeVolumeRef.current);
        const label =
          preset === "6h" ? "6 小时" : preset === "7d" ? "7 天" : "24 小时";
        rowActions.showFeedbackNotice(
          "info",
          `已将「${advisory.title}」设为稍后 ${label} 提醒`,
        );
      } catch (err: unknown) {
        rowActions.showFeedbackNotice(
          "danger",
          `设置建议冷却失败：${normalizeCommandError(err).message}`,
        );
      } finally {
        setUsnAdvisoryBusyKey(null);
      }
    },
    [loadUsnAdvisories, rowActions],
  );

  const handleMuteUsnAdvisoryPath = useCallback(
    async (advisory: UsnGovernanceAdvisoryDto) => {
      const bridge = getDesktopBridge();
      if (typeof bridge.muteUsnAdvisoryPath !== "function") return;
      setUsnAdvisoryBusyKey(advisory.advisory_id);
      try {
        await bridge.muteUsnAdvisoryPath({
          volume: advisory.volume,
          path_prefix: advisory.matched_prefix || advisory.contributor_path,
          suggested_recipe_kind: "*",
          baseline_delta_bytes: advisory.delta_bytes,
        });
        await loadUsnAdvisories(activeVolumeRef.current);
        rowActions.showFeedbackNotice(
          "info",
          `已静音路径 ${advisory.matched_prefix || advisory.contributor_path} 的暴涨建议（可在设置页恢复）`,
        );
      } catch (err: unknown) {
        rowActions.showFeedbackNotice(
          "danger",
          `静音路径失败：${normalizeCommandError(err).message}`,
        );
      } finally {
        setUsnAdvisoryBusyKey(null);
      }
    },
    [loadUsnAdvisories, rowActions],
  );

  const navigateToSettingsSection = useCallback(
    (section: SettingsSectionId) => {
      settingsAnchorNonceRef.current += 1;
      setSettingsAnchor({ section, nonce: settingsAnchorNonceRef.current });
      setActiveTab("settings");
      setInspectedTarget(null);
    },
    [],
  );

  const handleUserRuleDeleted = useCallback(
    (res: UserRuleMutationResultDto) => {
      setBootstrap((prev) =>
        prev
          ? {
              ...prev,
              builtin_rule_count: res.builtin_rule_count,
              user_rule_count: res.user_rule_count,
            }
          : prev,
      );
      setRulesRevision((n) => n + 1);
      setScanRevision((n) => n + 1);
      setGovernanceRevision((n) => n + 1);
      const currentVol = activeVolumeRef.current;
      const preferredBase = baseSnapshotByVolume[currentVol] ?? null;
      void loadHomeOverview(currentVol, preferredBase);
    },
    [baseSnapshotByVolume, loadHomeOverview],
  );

  const handleOpenDataDir = useCallback(
    (target: DataDirOpenTarget) => {
      const bridge = getDesktopBridge();
      if (typeof bridge.openDataDir !== "function") {
        rowActions.showFeedbackNotice("danger", "当前运行桥接不支持直接打开目录");
        return;
      }
      const label =
        target === "user_rules_dir"
          ? "个人 rules/ 目录"
          : target === "builtin_rules_dir"
            ? "内置 rules/ 目录"
            : "数据 data/ 目录";
      void bridge
        .openDataDir(target)
        .then(() => {
          rowActions.showFeedbackNotice("info", `已在资源管理器中打开${label}`);
        })
        .catch((err: unknown) => {
          const norm = normalizeCommandError(err);
          rowActions.showFeedbackNotice(
            "danger",
            `打开${label}失败：${norm.message}`,
          );
        });
    },
    [rowActions],
  );

  const handleSelectTab = useCallback((nextTab: NavTabId) => {
    if (
      activeTabRef.current === "settings" &&
      nextTab !== "settings" &&
      settingsDirtyRef.current
    ) {
      setPendingSettingsLeave({ kind: "tab", tab: nextTab });
      return;
    }
    setActiveTab(nextTab);
    if (nextTab === "governance" || nextTab === "settings") {
      setInspectedTarget(null);
    }
  }, []);

  const handleNavigateToGovernance = useCallback(
    (tab: GovernanceTabId, envSubView?: NativeRelocationSubView) => {
      if (activeTabRef.current === "settings" && settingsDirtyRef.current) {
        setPendingSettingsLeave({
          kind: "tab",
          tab: "governance",
          governanceTab: tab,
        });
        return;
      }
      setGovernanceTab(tab);
      if (envSubView) {
        setGovernanceEnvSubView(envSubView);
      }
      setActiveTab("governance");
      setInspectedTarget(null);
    },
    [],
  );

  const handleOpenGovernanceRelocation = useCallback(
    (subView: NativeRelocationSubView = "config") => {
      handleNavigateToGovernance("env", subView);
    },
    [handleNavigateToGovernance],
  );

  const handleConfirmLeaveSettings = useCallback(() => {
    const pending = pendingSettingsLeave;
    settingsDirtyRef.current = false;
    setPendingSettingsLeave(null);
    if (!pending) return;
    if (pending.kind === "volume") {
      executeSelectVolume(pending.volume);
    } else if (pending.kind === "quick_snapshot") {
      setActiveTab("home");
      setSnapshotCreateOpen(true);
    } else if (pending.kind === "tab") {
      if (pending.governanceTab) {
        setGovernanceTab(pending.governanceTab);
      }
      setActiveTab(pending.tab);
      if (pending.tab === "governance" || pending.tab === "settings") {
        setInspectedTarget(null);
      }
    }
  }, [executeSelectVolume, pendingSettingsLeave]);

  const handleSoftwarePlanCompleted = useCallback(
    (receipt: PlanReceipt) => {
      const currentVol = activeVolumeRef.current;
      const deltaBytes = receipt.space_delta.target_physical_delta.bytes;
      const immediateReclaimed =
        typeof deltaBytes === "number" && deltaBytes < 0 ? -deltaBytes : 0;
      const stagedPending = Math.max(
        0,
        receipt.space_delta.same_volume_staged_bytes,
      );
      if (immediateReclaimed > 0 || stagedPending > 0) {
        recordSessionGovernanceDelta(currentVol, {
          reclaimedBytes: immediateReclaimed,
          stagedPendingBytes: stagedPending,
          actionsDelta: 1,
        });
      }
      refreshLocalVolumes();
      setScanRevision((n) => n + 1);
      setGovernanceRevision((n) => n + 1);
      const preferredBase = baseSnapshotByVolumeRef.current[currentVol] ?? null;
      void loadHomeOverview(currentVol, preferredBase);
      void loadGovernanceBadge(currentVol);
    },
    [
      loadGovernanceBadge,
      loadHomeOverview,
      recordSessionGovernanceDelta,
      refreshLocalVolumes,
    ],
  );

  const handlePreferencesUpdated = useCallback((saved: UserPreferencesDto) => {
    setUserPreferences(saved);
    setQuarantinePolicy(saved.default_quarantine_policy);
    setBatchCleanMode(saved.effective_default_clean_mode);
  }, []);

  const refreshAppUpdateDownloadState = useCallback(async () => {
    const bridge = getDesktopBridge();
    if (typeof bridge.getAppUpdateDownloadState !== "function") return;
    try {
      const state = await bridge.getAppUpdateDownloadState();
      setAppUpdateDownload(state);
    } catch {
      // Non-fatal probe miss
    }
  }, []);

  const handleCheckAppUpdates = useCallback(
    async (force: boolean) => {
      const bridge = getDesktopBridge();
      if (typeof bridge.checkAppUpdates !== "function") return;
      setCheckingAppUpdate(true);
      try {
        const res = await bridge.checkAppUpdates({
          force,
          include_prerelease:
            userPreferences?.update_include_prerelease === true,
        });
        setAppUpdate(res);
      } catch (err) {
        if (force) {
          rowActions.showFeedbackNotice(
            "danger",
            `检查更新失败：${normalizeCommandError(err).message}`,
          );
        }
      } finally {
        setCheckingAppUpdate(false);
      }
    },
    [userPreferences?.update_include_prerelease, rowActions],
  );

  const handleDownloadAppUpdate =
    useCallback(async (): Promise<AppUpdateDownloadStateDto | null> => {
      const bridge = getDesktopBridge();
      if (typeof bridge.downloadAppUpdate !== "function") return null;
      const next = await bridge.downloadAppUpdate();
      setAppUpdateDownload(next);
      return next;
    }, []);

  const handleCancelAppUpdateDownload =
    useCallback(async (): Promise<AppUpdateDownloadStateDto | null> => {
      const bridge = getDesktopBridge();
      if (typeof bridge.cancelAppUpdateDownload !== "function") return null;
      const next = await bridge.cancelAppUpdateDownload();
      setAppUpdateDownload(next);
      return next;
    }, []);

  const handleInstallAppUpdate = useCallback(
    async (
      confirmedActiveTasks: boolean,
    ): Promise<AppUpdateInstallResultDto | null> => {
      const bridge = getDesktopBridge();
      if (typeof bridge.installAppUpdate !== "function") return null;
      const res = await bridge.installAppUpdate({
        confirmed_active_tasks: confirmedActiveTasks,
      });
      if (res.started) {
        rowActions.showFeedbackNotice(
          "info",
          "正在退出并启动便携版更新器，完成后将自动重启 DiskPulse…",
        );
      }
      return res;
    },
    [rowActions],
  );

  const handleUpdateAutoUpdatePrefs = useCallback(
    async (patch: {
      update_auto_check_enabled?: boolean;
      update_include_prerelease?: boolean;
      update_skipped_version?: string | null;
    }) => {
      const bridge = getDesktopBridge();
      if (typeof bridge.updateUserPreferences !== "function") return;
      try {
        const saved = await bridge.updateUserPreferences({
          volume: selectedVolume,
          ...patch,
        });
        handlePreferencesUpdated(saved);
        if (typeof bridge.getAppUpdateStatus === "function") {
          const cached = await bridge.getAppUpdateStatus();
          if (cached) {
            setAppUpdate(cached);
          }
        }
      } catch (err) {
        rowActions.showFeedbackNotice(
          "danger",
          `保存更新偏好失败：${normalizeCommandError(err).message}`,
        );
      }
    },
    [selectedVolume, handlePreferencesUpdated, rowActions],
  );

  const handleOpenExternalUrl = useCallback(
    (url: string) => {
      const bridge = getDesktopBridge();
      if (typeof bridge.openExternalUrl === "function") {
        void bridge.openExternalUrl(url).catch((err) => {
          rowActions.showFeedbackNotice(
            "danger",
            `打开外链失败：${normalizeCommandError(err).message}`,
          );
        });
      } else if (typeof window !== "undefined") {
        window.open(url, "_blank", "noopener,noreferrer");
      }
    },
    [rowActions],
  );

  useEffect(() => {
    const bridge = getDesktopBridge();
    if (typeof bridge.subscribeUpdateDownloadProgress !== "function") return;
    let active = true;
    let unlisten: (() => void) | null = null;
    void bridge
      .subscribeUpdateDownloadProgress((next) => {
        if (active) {
          setAppUpdateDownload(next);
        }
      })
      .then((fn) => {
        if (active) {
          unlisten = fn;
        } else {
          fn();
        }
      })
      .catch(() => {});
    return () => {
      active = false;
      unlisten?.();
    };
  }, []);

  useEffect(() => {
    if (!bootstrap || autoCheckTriggeredRef.current) return;
    autoCheckTriggeredRef.current = true;
    void refreshAppUpdateDownloadState();
    const autoEnabled =
      bootstrap.preferences?.update_auto_check_enabled !== false;
    if (!autoEnabled) return;
    const timer = window.setTimeout(() => {
      void handleCheckAppUpdates(false);
    }, 3500);
    return () => window.clearTimeout(timer);
  }, [bootstrap, refreshAppUpdateDownloadState, handleCheckAppUpdates]);

  if (errorMessage && !bootstrap) {
    return (
      <main className="main-pane" role="alert">
        <div className="callout danger">
          <div>
            <strong>DiskPulse 初始化失败：</strong>
            <span className="mono">{errorMessage}</span>
          </div>
        </div>
      </main>
    );
  }

  if (!bootstrap) {
    return (
      <main className="main-pane" aria-busy="true">
        <div className="card">
          <div className="card-title">正在初始化 DiskPulse 工作台…</div>
          <p className="card-subtitle">
            正在探测便携数据目录、加载内置离线规则库与枚举本地磁盘卷。
          </p>
        </div>
      </main>
    );
  }

  const activeVolumes = volumes.length > 0 ? volumes : bootstrap.volumes;
  const activeDrive =
    activeVolumes.find((v) => v.volume === selectedVolume) ?? null;
  const hasCrossDriveQuarantineTarget = hasCrossDriveQuarantineTargetForVolume(
    selectedVolume,
    activeVolumes,
  );

  return (
    <div className="app-shell">
      <TopBar
        appVersion={bootstrap.app_version}
        selectedVolume={selectedVolume}
        activeDrive={activeDrive}
        defaultScanMode={userPreferences?.default_scan_mode ?? "mft_preferred"}
        onScanMft={() => void executeScan(true)}
        onScanFallback={() => void executeScan(false)}
        scanning={scanning}
        emphasizeScanAction={Boolean(overview?.summary) || activeTab === "governance"}
        canCreateSnapshot={Boolean(overview?.summary)}
        onQuickSnapshot={handleQuickSnapshotFromTopBar}
        snapshotBusy={snapshotBusy}
        theme={theme}
        onToggleTheme={() => void handleToggleTheme()}
        themeBusy={themeBusy}
      />

      {scanning && (
        <div
          className="scan-progress-banner"
          role="status"
          aria-live="polite"
          data-testid="scan-progress-banner"
        >
          <div className="scan-progress-main">
            <Loader2 size={13} className="spin" aria-hidden="true" />
            <span
              className="scan-progress-label"
              data-testid="scan-progress-label"
            >
              {scanProgress?.phase_label || `正在扫描 ${selectedVolume}…`}
            </span>
            {scanProgress && (
              <span className="scan-progress-stats mono">
                {scanProgress.files_done > 0 && (
                  <span>
                    {formatCount(scanProgress.files_done)} 文件
                    {typeof scanProgress.files_total === "number"
                      ? ` / ${formatCount(scanProgress.files_total)}`
                      : ""}
                  </span>
                )}
                {scanProgress.bytes_done > 0 && (
                  <span> · {formatBytes(scanProgress.bytes_done)}</span>
                )}
                {typeof scanProgress.percent === "number" && (
                  <span> · {Math.min(100, Math.max(0, scanProgress.percent))}%</span>
                )}
              </span>
            )}
          </div>
          <div className="scan-progress-track">
            {typeof scanProgress?.percent === "number" ? (
              <div
                className="operation-progress-fill"
                style={{
                  width: `${Math.min(100, Math.max(0, scanProgress.percent))}%`,
                }}
              />
            ) : (
              <div className="operation-progress-fill is-indeterminate" />
            )}
          </div>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => void handleCancelScan()}
            disabled={
              cancellingScan ||
              !activeScanTaskId ||
              (scanProgress !== null && !scanProgress.cancellable)
            }
            data-testid="btn-cancel-scan"
          >
            <Square size={11} aria-hidden="true" />
            <span>{cancellingScan ? "正在取消…" : "取消扫描"}</span>
          </button>
        </div>
      )}

      {errorMessage && (
        <div
          className="app-runtime-error-bar"
          role="alert"
          data-testid="app-runtime-error"
        >
          <div className="callout danger app-runtime-error-callout">
            <AlertTriangle size={15} aria-hidden="true" />
            <div className="callout-body">
              <span>{errorMessage}</span>
            </div>
            <button
              type="button"
              className="icon-btn"
              aria-label="关闭操作错误提示"
              onClick={() => setErrorMessage(null)}
              data-testid="btn-dismiss-runtime-error"
            >
              <X size={13} aria-hidden="true" />
            </button>
          </div>
        </div>
      )}

      <div className={`app-body ${inspectedTarget ? "drawer-open" : ""}`}>
        <SideRail
          activeTab={activeTab}
          onSelectTab={handleSelectTab}
          volumes={volumes}
          selectedVolume={selectedVolume}
          onSelectVolume={handleSelectVolume}
          scanning={scanning}
          governanceBadgeCount={governanceBadgeCount}
          governanceHasAlert={governanceHasAlert}
          volumeMetaByDrive={volumeMetaByDrive}
        />

        {activeTab === "home" && (
          <HomePage
            bootstrap={bootstrap}
            selectedVolume={selectedVolume}
            activeDrive={activeDrive}
            overview={overview}
            loadingOverview={loadingOverview}
            scanning={scanning}
            scanError={scanError}
            onDismissScanError={() => setScanError(null)}
            onScanMft={() => void executeScan(true)}
            onScanFallback={() => void executeScan(false)}
            onOpenExplorerDiff={() => handleOpenExplorer("diff", "all")}
            onOpenExplorerStock={() => handleOpenExplorer("stock", "all")}
            onOpenExplorerUnknown={() => handleOpenExplorer("stock", "unknown")}
            onOpenExplorerSoftware={() => handleOpenExplorer("software", "all")}
            onOpenExplorerDormant={() => handleOpenExplorer("dormant", "all")}
            onOpenDockerWslSlim={handleOpenDockerWslSlim}
            onOpenGovernanceRelocation={handleOpenGovernanceRelocation}
            onOpenNativeRelocationPlan={handleOpenNativeRelocationPlan}
            onOpenExplorerLargeFiles={handleOpenExplorerLargeFiles}
            sessionStats={
              sessionStatsByVolume[
                selectedVolume.trim().toUpperCase().replace(/\\+$/, "")
              ] ?? null
            }
            snapshotCreateOpen={snapshotCreateOpen}
            onToggleSnapshotCreateOpen={setSnapshotCreateOpen}
            snapshotBusy={snapshotBusy}
            snapshotError={snapshotError}
            onSelectBaseSnapshot={handleSelectBaseSnapshot}
            onCreateSnapshot={handleCreateSnapshot}
            onRenameSnapshot={handleRenameSnapshot}
            onTogglePinSnapshot={handleTogglePinSnapshot}
            onDeleteSnapshot={handleDeleteSnapshot}
            selectedPathHash={inspectedTarget?.path_hash ?? null}
            remediatedPaths={remediatedPaths}
            batchSelectedItems={batchSelectedItems}
            batchSelectedHashes={batchSelectedHashes}
            batchCleanMode={batchCleanMode}
            quarantinePolicy={quarantinePolicy}
            onInspectTarget={setInspectedTarget}
            onToggleBatchItem={handleToggleBatchItem}
            onBatchSelectItems={handleBatchSelectItems}
            onBatchDeselectHashes={handleBatchDeselectHashes}
            onClearBatchSelection={handleClearBatchSelection}
            onOpenBatchDryRun={() => setBatchModalOpen(true)}
            ignoredPathKeys={rowActions.ignoredPathKeys}
            ignoredPathsTotalCount={rowActions.ignoredEntries.length}
            onOpenIgnoredManager={() => navigateToSettingsSection("ignored")}
            onOpenInExplorer={rowActions.handleOpenInExplorer}
            onCopyPath={rowActions.handleCopyPath}
            onOpenContextMenu={rowActions.openContextMenu}
            sentinelStatus={sentinelStatus}
            usnTelemetry={usnTelemetry}
            onAcknowledgeUsnAlert={(id) => void handleAcknowledgeUsnAlert(id)}
            onOpenSentinelSettings={() => navigateToSettingsSection("sentinel")}
            usnAdvisories={usnAdvisories}
            usnAdvisoryBusyKey={usnAdvisoryBusyKey}
            onPreviewUsnAdvisory={handlePreviewUsnAdvisory}
            onInspectUsnAdvisory={handleInspectUsnAdvisory}
            onSnoozeUsnAdvisory={(adv, preset) =>
              void handleSnoozeUsnAdvisory(adv, preset)
            }
            onMuteUsnAdvisoryPath={(adv) => void handleMuteUsnAdvisoryPath(adv)}
            onOpenAutopilotSettings={() =>
              navigateToSettingsSection("autopilot")
            }
            onOpenPlaybooksSettings={() =>
              navigateToSettingsSection("playbooks")
            }
          />
        )}
        {activeTab === "explorer" && (
          <ExplorerPage
            selectedVolume={selectedVolume}
            overview={overview}
            theme={theme}
            scanning={scanning}
            scanRevision={scanRevision}
            launchIntent={explorerIntent}
            onScanMft={() => void executeScan(true)}
            onScanFallback={() => void executeScan(false)}
            onQuickSnapshot={handleQuickSnapshotFromTopBar}
            activeInspectedPathHash={inspectedTarget?.path_hash ?? null}
            remediatedPaths={remediatedPaths}
            batchSelectedItems={batchSelectedItems}
            batchSelectedHashes={batchSelectedHashes}
            batchCleanMode={batchCleanMode}
            quarantinePolicy={quarantinePolicy}
            onInspectTarget={setInspectedTarget}
            onOpenSoftwarePlan={handleOpenSoftwarePlanInDrawer}
            onOpenPlanLaunch={handleOpenNativeRelocationPlan}
            uninstallSessionsRefreshNonce={scanRevision}
            onSoftwarePlanCompleted={handleSoftwarePlanCompleted}
            onToggleBatchItem={handleToggleBatchItem}
            onBatchSelectItems={handleBatchSelectItems}
            onBatchDeselectHashes={handleBatchDeselectHashes}
            onClearBatchSelection={handleClearBatchSelection}
            onOpenBatchDryRun={() => setBatchModalOpen(true)}
            hasBlockingModalOpen={
              batchModalOpen ||
              pendingSettingsLeave !== null
            }
            onNotice={rowActions.showFeedbackNotice}
            ignoredPathKeys={rowActions.ignoredPathKeys}
            onOpenInExplorer={rowActions.handleOpenInExplorer}
            onCopyPath={rowActions.handleCopyPath}
            onOpenContextMenu={rowActions.openContextMenu}
          />
        )}
        {activeTab === "governance" && (
          <GovernancePage
            selectedVolume={selectedVolume}
            volumes={activeVolumes}
            quarantinePolicy={quarantinePolicy}
            onChangeQuarantinePolicy={handleChangeQuarantinePolicy}
            initialTab={governanceTab}
            onTabChange={setGovernanceTab}
            initialEnvSubView={governanceEnvSubView}
            onEnvSubViewChange={setGovernanceEnvSubView}
            initialAuditSubView={governanceAuditSubView}
            onAuditSubViewChange={setGovernanceAuditSubView}
            refreshSignal={governanceRevision}
            onGovernanceMutated={handleGovernanceMutated}
            onOpenPlanLaunch={handleOpenNativeRelocationPlan}
            onOpenInExplorer={rowActions.handleOpenInExplorer}
            onCopyPath={rowActions.handleCopyPath}
          />
        )}
        {activeTab === "settings" && (
          <SettingsPage
            selectedVolume={selectedVolume}
            volumes={activeVolumes}
            theme={theme}
            onChangeTheme={(next) => void handleSetTheme(next)}
            themeBusy={themeBusy}
            userPreferences={userPreferences}
            onPreferencesUpdated={handlePreferencesUpdated}
            ignoredEntries={rowActions.ignoredEntries}
            onAddIgnoredPath={(fullPath, note) =>
              rowActions.handleToggleIgnorePath(fullPath, true, note)
            }
            onRestoreIgnoredPath={(fullPath) =>
              rowActions.handleToggleIgnorePath(fullPath, false)
            }
            onOpenInExplorer={rowActions.handleOpenInExplorer}
            rulesRefreshSignal={rulesRevision}
            onRuleDeleted={handleUserRuleDeleted}
            onNotice={rowActions.showFeedbackNotice}
            initialAnchor={settingsAnchor?.section ?? null}
            anchorNonce={settingsAnchor?.nonce ?? 0}
            onDirtyStateChange={handleSettingsDirtyChange}
            sentinelStatus={sentinelStatus}
            usnTelemetry={usnTelemetry}
            onSentinelStatusChanged={handleSentinelStatusChanged}
            onUsnTelemetryChanged={setUsnTelemetry}
            onOpenPlanLaunch={handleOpenNativeRelocationPlan}
            onUsnAdvisoriesChanged={() =>
              void loadUsnAdvisories(activeVolumeRef.current)
            }
            onAutopilotMutated={() => setGovernanceRevision((n) => n + 1)}
            appVersion={bootstrap.app_version}
            appUpdate={appUpdate}
            checkingAppUpdate={checkingAppUpdate}
            appUpdateDownload={appUpdateDownload}
            hasActiveTasks={scanning}
            onCheckAppUpdates={handleCheckAppUpdates}
            onDownloadAppUpdate={handleDownloadAppUpdate}
            onCancelAppUpdateDownload={handleCancelAppUpdateDownload}
            onInstallAppUpdate={handleInstallAppUpdate}
            onUpdateAutoUpdatePrefs={handleUpdateAutoUpdatePrefs}
            onOpenExternalUrl={handleOpenExternalUrl}
          />
        )}

        <InspectorDrawer
          target={inspectedTarget}
          userProfile={bootstrap?.user_profile}
          cleanMode={batchCleanMode}
          onPromoteCleanModeDefault={handleChangeCleanMode}
          hasCrossDriveQuarantineTarget={hasCrossDriveQuarantineTarget}
          quarantinePolicy={quarantinePolicy}
          onPromoteQuarantinePolicyDefault={handleChangeQuarantinePolicy}
          isRemediated={Boolean(
            inspectedTarget &&
              remediatedPaths.has(inspectedTarget.full_path.toLowerCase()),
          )}
          hasBlockingModalOpen={
            batchModalOpen ||
            updateModalOpen ||
            pendingSettingsLeave !== null
          }
          onClose={() => setInspectedTarget(null)}
          onActionCompleted={handleActionCompleted}
          onActionFailed={handleActionFailed}
          onHelperStatusChanged={setHelperStatus}
          onInspectTarget={setInspectedTarget}
          onDrillDownContainer={handleDrillDownContainer}
          onNavigateToGovernance={handleNavigateToGovernance}
          onPlanCompleted={handleSoftwarePlanCompleted}
          rulesRevision={rulesRevision}
          scanRevision={scanRevision}
          scanning={scanning}
          onRescanVolume={() => void executeScan(true)}
        />
      </div>

      <StatusBar
        helperStatus={helperStatus ?? bootstrap.helper_status}
        sentinelStatus={sentinelStatus}
        onReleaseHelper={() => void handleReleaseHelper()}
        onOpenSentinelSettings={() => navigateToSettingsSection("sentinel")}
        releasingHelper={releasingHelper}
        summary={overview?.summary ?? null}
        treeStats={overview?.tree_stats ?? null}
        dataDir={bootstrap.data_dir}
        builtinRuleCount={bootstrap.builtin_rule_count}
        userRuleCount={bootstrap.user_rule_count}
        ignoredPathCount={rowActions.ignoredEntries.length}
        onOpenRulesManager={navigateToSettingsSection}
        onOpenDataDir={handleOpenDataDir}
        appVersion={bootstrap.app_version}
        appUpdate={appUpdate}
        appUpdateDownload={appUpdateDownload}
        onOpenUpdateModal={() => {
          setUpdateModalOpen(true);
          void refreshAppUpdateDownloadState();
          if (!appUpdate) {
            void handleCheckAppUpdates(false);
          }
        }}
      />

      <AppUpdateModal
        open={updateModalOpen}
        appUpdate={appUpdate}
        checking={checkingAppUpdate}
        downloadState={appUpdateDownload}
        skippedVersion={userPreferences?.update_skipped_version ?? null}
        hasActiveTasks={scanning}
        onClose={() => setUpdateModalOpen(false)}
        onRecheck={() => handleCheckAppUpdates(true)}
        onDownload={handleDownloadAppUpdate}
        onCancelDownload={handleCancelAppUpdateDownload}
        onInstall={handleInstallAppUpdate}
        onSetSkippedVersion={(ver) =>
          handleUpdateAutoUpdatePrefs({ update_skipped_version: ver })
        }
        onOpenSettings={() => navigateToSettingsSection("general")}
        onOpenReleaseUrl={handleOpenExternalUrl}
      />

      <BatchCleanModal
        open={batchModalOpen}
        volume={selectedVolume}
        items={batchSelectedItems}
        cleanMode={batchCleanMode}
        onPromoteCleanModeDefault={handleChangeCleanMode}
        hasCrossDriveQuarantineTarget={hasCrossDriveQuarantineTarget}
        quarantinePolicy={quarantinePolicy}
        onPromoteQuarantinePolicyDefault={handleChangeQuarantinePolicy}
        onRemoveItem={handleRemoveBatchItem}
        onClose={() => setBatchModalOpen(false)}
        onCompleted={handleBatchCleanCompleted}
      />

      {pendingSettingsLeave && (
        <div
          className="modal-backdrop"
          role="presentation"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) {
              setPendingSettingsLeave(null);
            }
          }}
        >
          <div
            className="modal-box settings-unsaved-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="settings-unsaved-title"
            data-testid="settings-unsaved-modal"
          >
            <div className="modal-head">
              <div className="modal-title-group">
                <AlertTriangle
                  size={16}
                  color="var(--amber)"
                  aria-hidden="true"
                />
                <h2 id="settings-unsaved-title" className="modal-title">
                  放弃未保存的设置更改？
                </h2>
              </div>
              <button
                type="button"
                className="icon-btn"
                aria-label="留在设置页"
                onClick={() => setPendingSettingsLeave(null)}
              >
                <X size={14} aria-hidden="true" />
              </button>
            </div>
            <div className="modal-body">
              <p>设置页有尚未保存的更改，离开将丢失未保存编辑。</p>
            </div>
            <div className="modal-foot">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setPendingSettingsLeave(null)}
                data-testid="btn-settings-stay"
              >
                留在设置页
              </button>
              <button
                type="button"
                className="btn btn-sm btn-danger"
                onClick={handleConfirmLeaveSettings}
                data-testid="btn-settings-discard-and-leave"
              >
                放弃更改并离开
              </button>
            </div>
          </div>
        </div>
      )}

      <ContextActionMenu
        target={rowActions.contextMenuTarget}
        onClose={rowActions.closeContextMenu}
        onOpenInExplorer={rowActions.handleOpenInExplorer}
        onCopyPath={rowActions.handleCopyPath}
        onToggleIgnore={rowActions.handleToggleIgnorePath}
      />

      <ActionFeedbackToast
        notice={rowActions.feedbackNotice}
        onDismiss={rowActions.dismissFeedbackNotice}
      />
    </div>
  );
}

export default App;
