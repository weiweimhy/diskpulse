import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type MouseEvent as ReactMouseEvent,
} from "react";
import type { ContextMenuTarget } from "../components/ContextActionMenu";
import { getDesktopBridge, normalizeCommandError } from "../services/bridge";
import {
  copyPathToClipboard,
  isPureDriveRoot,
  normalizeIgnorePathKey,
} from "../services/rowActions";
import type { IgnoredPathEntryDto } from "../types/ipc";

export interface ActionFeedbackNotice {
  id: number;
  tone: "info" | "danger";
  message: string;
}

export interface RowActionController {
  contextMenuTarget: ContextMenuTarget | null;
  closeContextMenu: () => void;
  openContextMenu: (
    e: ReactMouseEvent<HTMLElement>,
    target: Omit<ContextMenuTarget, "x" | "y">,
  ) => void;
  ignoredEntries: IgnoredPathEntryDto[];
  ignoredPathKeys: ReadonlySet<string>;
  refreshIgnoredPaths: () => Promise<IgnoredPathEntryDto[]>;
  handleOpenInExplorer: (fullPath: string) => void;
  handleCopyPath: (fullPath: string) => void;
  handleToggleIgnorePath: (
    fullPath: string,
    nextIgnored: boolean,
    note?: string | null,
  ) => Promise<boolean>;
  feedbackNotice: ActionFeedbackNotice | null;
  dismissFeedbackNotice: () => void;
  showFeedbackNotice: (tone: "info" | "danger", message: string) => void;
}

export interface UseRowActionControllerOptions {
  /** Whether to load persisted ignored paths from backend on mount (enabled at App root). */
  autoLoadPersisted?: boolean;
  onPathIgnored?: (normalizedKey: string) => void;
  onIgnoredListChanged?: (entries: IgnoredPathEntryDto[]) => void;
}

export function useRowActionController(
  options?: UseRowActionControllerOptions,
): RowActionController {
  const [contextMenuTarget, setContextMenuTarget] =
    useState<ContextMenuTarget | null>(null);
  const [ignoredEntries, setIgnoredEntries] = useState<IgnoredPathEntryDto[]>(
    [],
  );
  const ignoredEntriesRef = useRef<IgnoredPathEntryDto[]>([]);
  const [feedbackNotice, setFeedbackNotice] =
    useState<ActionFeedbackNotice | null>(null);
  const noticeSeqRef = useRef(0);
  const noticeTimerRef = useRef<number | null>(null);
  const loadSeqRef = useRef(0);

  const ignoredPathKeys = useMemo(
    () => new Set(ignoredEntries.map((entry) => entry.normalized_path)),
    [ignoredEntries],
  );

  const onPathIgnoredRef = useRef(options?.onPathIgnored);
  const onIgnoredListChangedRef = useRef(options?.onIgnoredListChanged);
  useEffect(() => {
    onPathIgnoredRef.current = options?.onPathIgnored;
    onIgnoredListChangedRef.current = options?.onIgnoredListChanged;
  }, [options?.onIgnoredListChanged, options?.onPathIgnored]);

  const showNotice = useCallback((tone: "info" | "danger", message: string) => {
    const id = ++noticeSeqRef.current;
    setFeedbackNotice({ id, tone, message });
    if (noticeTimerRef.current !== null && typeof window !== "undefined") {
      window.clearTimeout(noticeTimerRef.current);
      noticeTimerRef.current = null;
    }
    if (tone === "info" && typeof window !== "undefined") {
      noticeTimerRef.current = window.setTimeout(() => {
        setFeedbackNotice((cur) => (cur?.id === id ? null : cur));
      }, 2800);
    }
  }, []);

  useEffect(() => {
    return () => {
      if (noticeTimerRef.current !== null && typeof window !== "undefined") {
        window.clearTimeout(noticeTimerRef.current);
      }
    };
  }, []);

  const refreshIgnoredPaths = useCallback(async (): Promise<
    IgnoredPathEntryDto[]
  > => {
    const bridge = getDesktopBridge();
    if (typeof bridge.listIgnoredPaths !== "function") {
      return [];
    }
    const seq = ++loadSeqRef.current;
    try {
      const list = await bridge.listIgnoredPaths();
      if (loadSeqRef.current === seq) {
        ignoredEntriesRef.current = list;
        setIgnoredEntries(list);
      }
      return list;
    } catch {
      return ignoredEntriesRef.current;
    }
  }, []);

  useEffect(() => {
    if (!options?.autoLoadPersisted) return;
    void refreshIgnoredPaths();
  }, [options?.autoLoadPersisted, refreshIgnoredPaths]);

  const dismissFeedbackNotice = useCallback(() => {
    setFeedbackNotice(null);
  }, []);

  const closeContextMenu = useCallback(() => {
    setContextMenuTarget(null);
  }, []);

  const openContextMenu = useCallback(
    (
      e: ReactMouseEvent<HTMLElement>,
      target: Omit<ContextMenuTarget, "x" | "y">,
    ) => {
      e.preventDefault();
      e.stopPropagation();
      setContextMenuTarget({
        ...target,
        x: e.clientX,
        y: e.clientY,
      });
    },
    [],
  );

  const handleOpenInExplorer = useCallback(
    (fullPath: string) => {
      void getDesktopBridge()
        .openInExplorer(fullPath)
        .catch((err: unknown) => {
          const norm = normalizeCommandError(err);
          showNotice(
            "danger",
            `在资源管理器中打开失败：${norm.message || fullPath}`,
          );
        });
    },
    [showNotice],
  );

  const handleCopyPath = useCallback(
    (fullPath: string) => {
      void copyPathToClipboard(fullPath)
        .then(() => {
          showNotice("info", `已复制完整路径：${fullPath}`);
        })
        .catch((err: unknown) => {
          const msg =
            err instanceof Error ? err.message : String(err ?? "未知剪贴板错误");
          showNotice("danger", `复制路径失败：${msg}`);
        });
    },
    [showNotice],
  );

  const handleToggleIgnorePath = useCallback(
    async (
      fullPath: string,
      nextIgnored: boolean,
      note?: string | null,
    ): Promise<boolean> => {
      if (isPureDriveRoot(fullPath)) {
        showNotice("danger", "不支持忽略整个磁盘根目录");
        return false;
      }
      const key = normalizeIgnorePathKey(fullPath);
      if (!key) return false;

      const bridge = getDesktopBridge();
      const applyLocal = (persistedEntry?: IgnoredPathEntryDto) => {
        // Compute synchronously from ref instead of inside `setIgnoredEntries(prev => ...)`
        // because React 18/19 automatic batching defers updater callbacks after `await` (R2-010).
        const prev = ignoredEntriesRef.current;
        let next: IgnoredPathEntryDto[];
        if (nextIgnored) {
          const entry: IgnoredPathEntryDto = persistedEntry ?? {
            normalized_path: key,
            display_path: fullPath.trim().replace(/\//g, "\\").replace(/\\+$/, ""),
            volume: `${key[0]?.toUpperCase() ?? "C"}:`,
            note: note?.trim() ? note.trim() : null,
            created_at_ms: Date.now(),
          };
          const filtered = prev.filter((item) => item.normalized_path !== key);
          next = [entry, ...filtered];
        } else {
          next = prev.filter((item) => item.normalized_path !== key);
        }
        ignoredEntriesRef.current = next;
        setIgnoredEntries(next);
        if (nextIgnored) {
          onPathIgnoredRef.current?.(key);
        }
        onIgnoredListChangedRef.current?.(next);
        showNotice(
          "info",
          nextIgnored ? `已忽略路径：${fullPath}` : `已恢复显示：${fullPath}`,
        );
      };

      try {
        if (nextIgnored) {
          if (typeof bridge.addIgnoredPath === "function") {
            const entry = await bridge.addIgnoredPath(fullPath, note ?? null);
            applyLocal(entry);
          } else {
            applyLocal();
          }
        } else {
          if (typeof bridge.removeIgnoredPath === "function") {
            await bridge.removeIgnoredPath(fullPath);
            applyLocal();
          } else {
            applyLocal();
          }
        }
        return true;
      } catch (err: unknown) {
        const norm = normalizeCommandError(err);
        showNotice(
          "danger",
          `${nextIgnored ? "忽略路径" : "恢复路径"}失败：${norm.message}`,
        );
        return false;
      }
    },
    [showNotice],
  );

  return {
    contextMenuTarget,
    closeContextMenu,
    openContextMenu,
    ignoredEntries,
    ignoredPathKeys,
    refreshIgnoredPaths,
    handleOpenInExplorer,
    handleCopyPath,
    handleToggleIgnorePath,
    feedbackNotice,
    dismissFeedbackNotice,
    showFeedbackNotice: showNotice,
  };
}
